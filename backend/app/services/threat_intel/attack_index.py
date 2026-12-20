"""
The ATT&CK technique list, from MITRE's live Enterprise STIX bundle.

One source for the whole MooseArsenal suite:
https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json

This module is pure apart from `fetch_bundle`, the only function that touches
the network. The bundle is untrusted input: it is fetched over https from that
one host only, never across a redirect, with a timeout and a size cap, parsed
as plain JSON, and every value copied out of it is type-checked and clipped.

`reduce_bundle` turns the bundle into a compact index:

    {attack_version, fetched_at,
     tactics:    [{id, shortname, name}],
     techniques: {ID: {name, tactics: [shortname...], deprecated, revoked,
                       revoked_by}}}

Revoked and deprecated techniques are KEPT (flagged), with `revoked_by` set to
the replacing technique's ID from the STIX `revoked-by` relationship, so an old
ID stored on a finding can still be explained and followed to its successor.

A snapshot of the index ships beside this file (attack_index.json). It is used
until the first successful sync, whenever the network is unavailable, and when
BULWARK_ATTACK_OFFLINE=1 disables fetching. Maintainers refresh it with:

    python -m app.services.threat_intel.attack_index
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

BUNDLE_HOST = "raw.githubusercontent.com"
BUNDLE_URL = (
    f"https://{BUNDLE_HOST}/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
SNAPSHOT_FILE = Path(__file__).resolve().parent / "attack_index.json"

MAX_BUNDLE_BYTES = 120 * 1024 * 1024
MAX_INDEX_BYTES = 4 * 1024 * 1024
FETCH_TIMEOUT_SECONDS = 60
OFFLINE_ENV = "BULWARK_ATTACK_OFFLINE"

_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_TACTIC_RE = re.compile(r"^[a-z][a-z-]{1,40}$")
_VERSION_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){0,2}$")


def offline(environ=None) -> bool:
    """True when BULWARK_ATTACK_OFFLINE disables all fetching."""
    environ = os.environ if environ is None else environ
    return (environ.get(OFFLINE_ENV) or "").strip().lower() in {"1", "true", "yes", "on"}


def check_url(url: str) -> str:
    """Refuse anything but https to the one pinned host."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname != BUNDLE_HOST or parts.port not in (None, 443):
        raise ValueError(f"the ATT&CK bundle is only fetched over https from {BUNDLE_HOST}")
    if parts.username or parts.password:
        raise ValueError("the ATT&CK bundle URL must not carry credentials")
    return url


# ── Reduce a STIX bundle ─────────────────────────────────────────

def _attack_ref(obj: dict) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            ext, url = ref.get("external_id"), ref.get("url")
            return (ext if isinstance(ext, str) else None,
                    url if isinstance(url, str) and url.startswith("https://") else None)
    return None, None


def _clip(value, limit: int) -> str:
    return value[:limit] if isinstance(value, str) else ""


def reduce_bundle(bundle: dict, *, detail: bool = False) -> dict:
    """STIX bundle → the compact index (see module docstring).

    With ``detail=True`` each technique also carries description, platforms,
    detection and url — what the database rows store; the bundled snapshot is
    written without them.
    """
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise ValueError("not a STIX bundle")
    objects = [o for o in bundle["objects"] if isinstance(o, dict)]

    version = ""
    tactic_by_stix: dict[str, dict] = {}
    order: list[str] = []
    by_stix: dict[str, str] = {}
    techniques: dict[str, dict] = {}

    for o in objects:
        kind = o.get("type")
        if kind == "x-mitre-collection":
            v = o.get("x_mitre_version")
            if isinstance(v, str) and _VERSION_RE.match(v):
                version = v
        elif kind == "x-mitre-tactic":
            short, name = o.get("x_mitre_shortname"), o.get("name")
            tid, _ = _attack_ref(o)
            if (isinstance(short, str) and _TACTIC_RE.match(short) and isinstance(name, str)
                    and not o.get("revoked") and not o.get("x_mitre_deprecated")):
                tactic_by_stix[str(o.get("id"))] = {
                    "id": str(tid or "")[:12], "shortname": short, "name": name[:60],
                }
        elif kind == "x-mitre-matrix":
            refs = o.get("tactic_refs")
            if isinstance(refs, list) and not order:
                order = [r for r in refs if isinstance(r, str)]
        elif kind == "attack-pattern":
            tid, url = _attack_ref(o)
            if not tid or not _ID_RE.match(tid) or not isinstance(o.get("name"), str):
                continue
            if "enterprise-attack" not in (o.get("x_mitre_domains") or ["enterprise-attack"]):
                continue
            tactics = []
            for phase in o.get("kill_chain_phases") or []:
                if (isinstance(phase, dict) and phase.get("kill_chain_name") == "mitre-attack"
                        and isinstance(phase.get("phase_name"), str)
                        and _TACTIC_RE.match(phase["phase_name"])
                        and phase["phase_name"] not in tactics):
                    tactics.append(phase["phase_name"])
            by_stix[str(o.get("id"))] = tid
            entry = {
                "name": o["name"][:160],
                "tactics": tactics[:14],
                "deprecated": bool(o.get("x_mitre_deprecated")),
                "revoked": bool(o.get("revoked")),
                "revoked_by": None,
            }
            if detail:
                platforms = o.get("x_mitre_platforms")
                entry.update({
                    "description": _clip(o.get("description"), 20000),
                    "detection": _clip(o.get("x_mitre_detection"), 20000),
                    "platforms": [p[:64] for p in platforms if isinstance(p, str)][:40]
                                 if isinstance(platforms, list) else [],
                    "url": (url or "")[:512] or None,
                })
            # Two objects can carry one id (a revoked one and its successor):
            # keep the live one.
            old = techniques.get(tid)
            if old is None or ((old["revoked"] or old["deprecated"])
                               and not (entry["revoked"] or entry["deprecated"])):
                techniques[tid] = entry

    for o in objects:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            src = by_stix.get(str(o.get("source_ref")))
            dst = by_stix.get(str(o.get("target_ref")))
            if src and dst and src != dst and techniques.get(src, {}).get("revoked"):
                techniques[src]["revoked_by"] = dst

    ordered = [tactic_by_stix[r] for r in order if r in tactic_by_stix]
    ordered += [t for s, t in sorted(tactic_by_stix.items()) if s not in set(order)]
    if not techniques or not ordered:
        raise ValueError("the bundle has no techniques or no tactics")
    return {
        "attack_version": version,
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tactics": ordered,
        "techniques": dict(sorted(techniques.items())),
    }


def validate_index(index: object) -> dict:
    """Check a loaded index has the shape this package relies on."""
    if not isinstance(index, dict):
        raise ValueError("index is not an object")
    techs, tactics = index.get("techniques"), index.get("tactics")
    if not isinstance(techs, dict) or not isinstance(tactics, list) or len(techs) < 100:
        raise ValueError("index is missing techniques or tactics")
    version = index.get("attack_version")
    if not isinstance(version, str) or not _VERSION_RE.match(version):
        raise ValueError("index has no ATT&CK version")
    for t in tactics:
        if not (isinstance(t, dict) and isinstance(t.get("shortname"), str)
                and _TACTIC_RE.match(t["shortname"]) and isinstance(t.get("name"), str)):
            raise ValueError("index has a malformed tactic")
    for tid, t in techs.items():
        if not (isinstance(tid, str) and _ID_RE.match(tid) and isinstance(t, dict)
                and isinstance(t.get("name"), str) and isinstance(t.get("tactics"), list)
                and all(isinstance(x, str) and _TACTIC_RE.match(x) for x in t["tactics"])):
            raise ValueError(f"index has a malformed technique: {str(tid)[:20]}")
        rb = t.get("revoked_by")
        if rb is not None and not (isinstance(rb, str) and _ID_RE.match(rb)):
            raise ValueError("index has a malformed replacement id")
    return index


# ── Bundled snapshot ─────────────────────────────────────────────

@lru_cache(maxsize=1)
def load_snapshot() -> dict:
    """The index shipped in the repository. Read once per process."""
    if SNAPSHOT_FILE.stat().st_size > MAX_INDEX_BYTES:
        raise ValueError("the bundled ATT&CK index is too large")
    with SNAPSHOT_FILE.open(encoding="utf-8") as fh:
        return validate_index(json.load(fh))


def snapshot_version() -> str | None:
    try:
        return load_snapshot()["attack_version"]
    except (OSError, ValueError):
        return None


def tactic_names(index: dict | None = None) -> dict[str, str]:
    """shortname → display name, from the index (never a literal table)."""
    index = index or load_snapshot()
    return {t["shortname"]: t["name"] for t in index["tactics"]}


def resolve(technique_id: str, index: dict | None = None, _depth: int = 0) -> str | None:
    """Follow `revoked_by` to the current technique ID; None if unknown."""
    index = index or load_snapshot()
    entry = index["techniques"].get(technique_id)
    if entry is None:
        return None
    replacement = entry.get("revoked_by")
    if entry.get("revoked") and replacement and _depth < 5:
        return resolve(replacement, index, _depth + 1) or technique_id
    return technique_id


def snapshot_technique(technique_id: str) -> dict | None:
    """One technique from the bundled snapshot, or None."""
    try:
        index = load_snapshot()
    except (OSError, ValueError):
        return None
    entry = index["techniques"].get(technique_id)
    if entry is None:
        return None
    return {
        "technique_id": technique_id,
        "name": entry["name"],
        "tactics": list(entry["tactics"]),
        "deprecated": bool(entry.get("deprecated")),
        "revoked": bool(entry.get("revoked")),
        "revoked_by": entry.get("revoked_by"),
        "attack_version": index["attack_version"],
    }


# ── Fetch (the only network access) ──────────────────────────────

async def fetch_bundle(url: str = BUNDLE_URL, *, timeout: float = FETCH_TIMEOUT_SECONDS,
                       max_bytes: int = MAX_BUNDLE_BYTES, client=None) -> dict:
    """Download and parse the bundle. Raises on anything unexpected."""
    if offline():
        raise RuntimeError(f"{OFFLINE_ENV} is set; the ATT&CK bundle is not fetched")
    check_url(url)
    import httpx

    owns = client is None
    if owns:
        client = httpx.AsyncClient(timeout=timeout, follow_redirects=False)
    try:
        async with client.stream("GET", url, headers={"User-Agent": "attack-index-sync"},
                                 follow_redirects=False) as resp:
            # A redirect is refused outright rather than followed elsewhere.
            if resp.status_code != 200:
                raise ValueError(f"unexpected HTTP status {resp.status_code} for the ATT&CK bundle")
            declared = resp.headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                raise ValueError("the ATT&CK bundle is larger than expected")
            chunks, size = [], 0
            async for chunk in resp.aiter_bytes():
                size += len(chunk)
                if size > max_bytes:
                    raise ValueError("the ATT&CK bundle is larger than expected")
                chunks.append(chunk)
    finally:
        if owns:
            await client.aclose()
    return json.loads(b"".join(chunks).decode("utf-8"))


def write_snapshot(index: dict, path: Path = SNAPSHOT_FILE) -> None:
    """Write the compact index (maintainers; see the module docstring)."""
    compact = {
        "attack_version": index["attack_version"],
        "fetched_at": index["fetched_at"],
        "tactics": index["tactics"],
        "techniques": {
            tid: {k: v for k, v in {
                "name": t["name"], "tactics": t["tactics"],
                "deprecated": t.get("deprecated") or None,
                "revoked": t.get("revoked") or None,
                "revoked_by": t.get("revoked_by"),
            }.items() if v is not None}
            for tid, t in index["techniques"].items()
        },
    }
    validate_index(compact)
    text = json.dumps(compact, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text + "\n")


def _main(argv: list[str]) -> int:   # pragma: no cover - maintainer command
    import asyncio
    index = reduce_bundle(asyncio.run(fetch_bundle()))
    write_snapshot(index)
    print(f"ATT&CK {index['attack_version']}: {len(index['techniques'])} techniques "
          f"written to {SNAPSHOT_FILE}")
    return 0


if __name__ == "__main__":   # pragma: no cover
    sys.exit(_main(sys.argv[1:]))
