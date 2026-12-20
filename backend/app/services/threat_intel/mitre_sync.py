"""
MITRE ATT&CK live sync service.

Pulls the Enterprise ATT&CK STIX bundle (the suite's one source, see
attack_index.py) and stores every technique in Postgres — including revoked
and deprecated ones, flagged, with `revoked_by` pointing at the replacement —
together with the ATT&CK version they came from. Runs daily via Celery Beat so
kill-chain and technique mappings stay current rather than relying on
hardcoded tables.

Until the first successful sync, when the network is unavailable, or when
BULWARK_ATTACK_OFFLINE=1, lookups fall back to the snapshot bundled in the
repository (attack_index.json).
"""
from datetime import datetime
import structlog
from sqlalchemy import select, update
from app.database import AsyncSessionLocal
from app.models import MitreTechnique, ThreatFeedSync
from app.services.threat_intel import attack_index
from app.services.threat_intel.attack_index import BUNDLE_URL as ATTACK_STIX_URL

logger = structlog.get_logger()

# Map ATT&CK tactic shortnames → Lockheed kill chain phases. The shortnames
# are the ones in the current matrix (MITRE retired defense-evasion in favour
# of stealth and defense-impairment); a test checks this table against the
# tactics in the bundled index, so it cannot fall behind unnoticed. Display names always come from the synced
# data, never from this table.
TACTIC_TO_KILLCHAIN = {
    "reconnaissance":         "reconnaissance",
    "resource-development":   "weaponization",
    "initial-access":         "delivery",
    "execution":              "exploitation",
    "persistence":            "installation",
    "privilege-escalation":   "exploitation",
    "stealth":                "exploitation",
    "defense-impairment":     "exploitation",
    "credential-access":      "exploitation",
    "discovery":              "reconnaissance",
    "lateral-movement":       "actions",
    "collection":             "actions",
    "command-and-control":    "command_control",
    "exfiltration":           "actions",
    "impact":                 "actions",
}
# Shortnames retired by MITRE that rows synced before the change still carry.
_RETIRED_TACTICS = {"defense-evasion": "exploitation"}


def killchain_for(tactic_shortnames) -> str:
    first = tactic_shortnames[0] if tactic_shortnames else ""
    return TACTIC_TO_KILLCHAIN.get(first) or _RETIRED_TACTICS.get(first, "reconnaissance")


def technique_rows(index: dict) -> list[dict]:
    """The column values for every technique in a (detailed) index. Pure."""
    names = attack_index.tactic_names(index)
    version = index.get("attack_version") or None
    rows = []
    for tid, t in index["techniques"].items():
        tactics = list(t.get("tactics") or [])
        rows.append({
            "technique_id": tid,
            "name": t["name"],
            "tactic": names.get(tactics[0], tactics[0]) if tactics else None,
            "tactic_ids": tactics,
            "description": t.get("description") or "",
            "platforms": list(t.get("platforms") or []),
            "detection": t.get("detection") or "",
            "url": t.get("url"),
            "is_deprecated": bool(t.get("deprecated")),
            "is_revoked": bool(t.get("revoked")),
            "revoked_by": t.get("revoked_by"),
            "attack_version": version,
        })
    return rows


async def sync_mitre_attack() -> dict:
    """Fetch and store the latest MITRE ATT&CK techniques."""
    if attack_index.offline():
        logger.info("mitre.sync_skipped", reason=f"{attack_index.OFFLINE_ENV} is set")
        return {"status": "skipped", "reason": "offline", "techniques": 0,
                "attack_version": attack_index.snapshot_version()}

    async with AsyncSessionLocal() as db:
        sync = ThreatFeedSync(feed_name="mitre_attack", status="running")
        db.add(sync)
        await db.commit()
        await db.refresh(sync)
        sync_id = sync.id

    count = 0
    try:
        logger.info("mitre.fetch_start", url=ATTACK_STIX_URL)
        bundle = await attack_index.fetch_bundle(ATTACK_STIX_URL)
        stix_version = str(bundle.get("spec_version") or "2.1")[:32]
        index = attack_index.reduce_bundle(bundle, detail=True)
        del bundle
        rows = technique_rows(index)

        async with AsyncSessionLocal() as db:
            # Preload existing rows in one query. The upsert below used to
            # issue a SELECT per technique — roughly 700 sequential round
            # trips on every sync.
            preload = await db.execute(select(MitreTechnique))
            existing_by_id = {t.technique_id: t for t in preload.scalars().all()}

            for values in rows:
                row = existing_by_id.get(values["technique_id"])
                if row:
                    for column, value in values.items():
                        setattr(row, column, value)
                    row.stix_version = stix_version
                    row.synced_at = datetime.utcnow()
                else:
                    row = MitreTechnique(stix_version=stix_version, **values)
                    db.add(row)
                    existing_by_id[values["technique_id"]] = row
                count += 1

                if count % 100 == 0:
                    await db.commit()

            await db.commit()

        async with AsyncSessionLocal() as db:
            await db.execute(
                update(ThreatFeedSync)
                .where(ThreatFeedSync.id == sync_id)
                .values(
                    status="success",
                    records_synced=count,
                    completed_at=datetime.utcnow(),
                )
            )
            await db.commit()

        logger.info("mitre.sync_complete", techniques=count,
                    attack_version=index["attack_version"])
        return {"status": "success", "techniques": count,
                "attack_version": index["attack_version"]}

    except Exception as e:
        logger.error("mitre.sync_failed", error=str(e))
        async with AsyncSessionLocal() as db:
            await db.execute(
                update(ThreatFeedSync)
                .where(ThreatFeedSync.id == sync_id)
                .values(
                    status="failed",
                    error_message=str(e)[:1000],
                    completed_at=datetime.utcnow(),
                )
            )
            await db.commit()
        raise


def _technique_to_dict(t: MitreTechnique) -> dict:
    return {
        "technique_id": t.technique_id,
        "name": t.name,
        "tactic": t.tactic,
        "killchain_phase": killchain_for(t.tactic_ids),
        "description": t.description,
        "detection": t.detection,
        "url": t.url,
        "deprecated": bool(t.is_deprecated),
        "revoked": bool(t.is_revoked),
        "revoked_by": t.revoked_by,
        "attack_version": t.attack_version,
    }


def _snapshot_to_dict(technique_id: str) -> dict | None:
    """The same shape as _technique_to_dict, from the bundled snapshot."""
    entry = attack_index.snapshot_technique(technique_id)
    if entry is None:
        return None
    names = attack_index.tactic_names()
    tactics = entry["tactics"]
    return {
        "technique_id": technique_id,
        "name": entry["name"],
        "tactic": names.get(tactics[0], tactics[0]) if tactics else None,
        "killchain_phase": killchain_for(tactics),
        "description": None,
        "detection": None,
        "url": None,
        "deprecated": entry["deprecated"],
        "revoked": entry["revoked"],
        "revoked_by": entry["revoked_by"],
        "attack_version": entry["attack_version"],
    }


async def get_technique(technique_id: str) -> dict | None:
    """Look up a technique by its Txxxx ID from the synced data."""
    return (await get_techniques([technique_id])).get(technique_id)


async def get_techniques(technique_ids) -> dict[str, dict]:
    """Look up many techniques in one session and one query.

    Callers that enrich a whole scan must use this rather than looping over
    get_technique(): the engine runs with NullPool, so every session is a full
    Postgres connect/auth handshake. A 100-finding scan previously opened 100
    connections in sequence, which dominated scan time and could exhaust
    max_connections.

    IDs the database does not have yet (no sync has succeeded) are answered
    from the bundled snapshot.
    """
    ids = {t for t in technique_ids if t}
    if not ids:
        return {}
    found: dict[str, dict] = {}
    try:
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(MitreTechnique).where(MitreTechnique.technique_id.in_(ids))
            )
            found = {t.technique_id: _technique_to_dict(t) for t in result.scalars().all()}
    except Exception as exc:
        logger.warning("mitre.lookup_failed_using_snapshot", error_type=type(exc).__name__)
    for tid in ids - set(found):
        fallback = _snapshot_to_dict(tid)
        if fallback:
            found[tid] = fallback
    return found


async def current_attack_version() -> str | None:
    """The ATT&CK version of the synced data, else the bundled snapshot's."""
    try:
        async with AsyncSessionLocal() as db:
            row = (await db.execute(
                select(MitreTechnique.attack_version)
                .where(MitreTechnique.attack_version.is_not(None))
                .order_by(MitreTechnique.synced_at.desc())
                .limit(1)
            )).scalar_one_or_none()
        if row:
            return row
    except Exception as exc:
        logger.warning("mitre.version_lookup_failed", error_type=type(exc).__name__)
    return attack_index.snapshot_version()


async def enrich_finding_with_attack(finding: dict) -> dict:
    """Attach live ATT&CK metadata to a finding that has a technique ID."""
    tech_id = finding.get("mitre_technique_id")
    if not tech_id:
        return finding
    technique = await get_technique(tech_id)
    if technique:
        finding["mitre_tactic"] = technique["tactic"]
        finding["mitre_detection"] = technique.get("detection")
        finding["mitre_url"] = technique.get("url")
        # Override killchain phase with live ATT&CK mapping
        if technique.get("killchain_phase"):
            finding["killchain_phase"] = technique["killchain_phase"]
    return finding
