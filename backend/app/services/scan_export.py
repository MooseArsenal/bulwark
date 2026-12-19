"""
Dashboard scan export (``bulwark-scan/1``).

Builds the JSON a completed scan is exported as. The shape is a superset of
what the CLI writes with ``--json`` (see standalone_engine.py): a top-level
``target`` and full finding dicts, so one importer (for example Siege Tower's)
reads a dashboard export and a CLI result the same way. The ``scan`` object and
the per-finding ``compliance`` block that earlier consumers relied on are kept.

Pure: takes already-loaded, already-authorised rows and returns plain data.
"""
from datetime import datetime, timezone

from app.services.sarif import finding_location

EXPORT_FORMAT = "bulwark-scan/1"
_SEVERITY_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _value(v):
    """Enum → its value; everything else unchanged."""
    return getattr(v, "value", v)


def _iso(dt) -> str | None:
    if dt is None:
        return None
    if isinstance(dt, datetime):
        return dt.isoformat()
    return str(dt)


def finding_export(f, target: str, asset_id: str | None = None) -> dict:
    """One Finding row as a CLI-compatible dict plus the dashboard's extras."""
    pci, iso = list(f.pci_dss or []), list(f.iso_27001 or [])
    nist, cis = list(f.nist_csf or []), list(getattr(f, "cis_v8", None) or [])
    out = {
        # ── keys the dashboard export has always had ──
        "id": f.id,
        "title": f.title,
        "severity": _value(f.severity),
        "cvss_score": f.cvss_score,
        "cve_id": f.cve_id,
        "owasp_category": f.owasp_category,
        "killchain_phase": f.killchain_phase,
        "remediation": f.remediation,
        "compliance": {"pci_dss": pci, "iso_27001": iso, "nist_csf": nist, "cis_v8": cis},
        # ── keys the CLI emits ──
        "source": f.source,
        "cwe_id": f.cwe_id,
        "description": f.description,
        "evidence": f.evidence,
        "references": [r for r in (f.references or []) if r],
        "epss_score": getattr(f, "epss_score", None),
        "is_in_kev": bool(getattr(f, "is_in_kev", False)),
        "mitre_technique_id": getattr(f, "mitre_technique_id", None),
        "mitre_tactic": getattr(f, "mitre_tactic", None),
        "pci_dss": pci,
        "iso_27001": iso,
        "nist_csf": nist,
        "cis_v8": cis,
        # ── where it is ──
        "target": target,
        "asset": target,
        "asset_id": asset_id,
        # ── tracking ──
        "status": _value(getattr(f, "status", None)),
        "fingerprint": getattr(f, "fingerprint", None),
        "is_new": getattr(f, "is_new", None),
        "first_seen": _iso(getattr(f, "first_seen", None)),
        "last_seen": _iso(getattr(f, "last_seen", None)),
    }
    # The finding's own URL where one is known, else the scan target's.
    out["url"] = finding_location(out, target)
    return out


def summarise(findings: list[dict]) -> dict:
    """Same summary block as the CLI result."""
    counts = {s: 0 for s in _SEVERITY_ORDER}
    highest = "INFO"
    for f in findings:
        sev = str(f.get("severity") or "INFO").upper()
        if sev in counts:
            counts[sev] += 1
            if _SEVERITY_ORDER.index(sev) > _SEVERITY_ORDER.index(highest):
                highest = sev
    return {"total": len(findings), "by_severity": counts, "highest_severity": highest}


def scan_export(scan, findings, *, disclaimer: str = "", now: datetime | None = None) -> dict:
    """The full export document for one scan and its findings."""
    asset_id = getattr(scan, "asset_id", None)
    rows = [finding_export(f, scan.target, asset_id) for f in findings]
    generated = now or datetime.now(timezone.utc)
    return {
        "format": EXPORT_FORMAT,
        "tool": "bulwark",
        "generated_at": generated.isoformat(),
        "target": scan.target,
        "profile": _value(scan.scan_type),
        "started_at": _iso(getattr(scan, "started_at", None)),
        "completed_at": _iso(scan.completed_at),
        "scan": {
            "id": scan.id, "target": scan.target, "scan_type": scan.scan_type,
            "status": scan.status, "risk_score": scan.risk_score,
            "created_at": scan.created_at, "completed_at": scan.completed_at,
            "asset_id": asset_id,
        },
        "findings": rows,
        "summary": summarise(rows),
        "total_findings": len(rows),
        "compliance_disclaimer": disclaimer,
    }
