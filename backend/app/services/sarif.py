"""
SARIF 2.1.0 formatter.

Converts Bulwark findings into the Static Analysis Results Interchange
Format so they render natively in GitHub's Security tab (code scanning
alerts) and GitLab's security dashboard. SARIF is the lingua franca for
CI security tooling — emitting it is what makes Bulwark a first-class
pipeline citizen rather than just log output.

Every result is individually identifiable, so a consumer (GitHub, or an
importer such as Siege Tower's) cannot merge two different findings that
happen to share a rule:

  * ``message.text`` starts with that finding's own title;
  * ``partialFingerprints`` carries a stable hash of source + CWE + title +
    location;
  * the location is the finding's own URL where one is known (a matched URL,
    an exposed path, an open port) and the scan target otherwise.
"""
import hashlib
import json
import re
from urllib.parse import quote, urlsplit

from app import __version__ as _BULWARK_VERSION
from app.services.fingerprint import _normalise

PROJECT_URL = "https://github.com/MooseArsenal/bulwark"
FINGERPRINT_KEY = "bulwarkFindingHash/v1"

# Bulwark severity → SARIF level + security-severity (0-10 for GitHub)
SEVERITY_TO_SARIF = {
    "CRITICAL": ("error", "9.5"),
    "HIGH":     ("error", "8.0"),
    "MEDIUM":   ("warning", "5.5"),
    "LOW":      ("note", "3.0"),
    "INFO":     ("note", "1.0"),
}

_CWE_NUMBER = re.compile(r"(\d{1,7})")
_MATCHED_AT = re.compile(r"Matched at:\s*(\S+)")
# "Sensitive path accessible: /.env", "API key exposed in /config.js"
_TITLE_PATH = re.compile(r"(?::| in)\s+(/[^\s]*)\s*$")
_TITLE_PORT = re.compile(r"\bOpen port (\d{1,5})\b", re.IGNORECASE)
_BARE_HOST = re.compile(r"^[A-Za-z0-9.\-]{1,253}(?::\d{1,5})?(?:/\S*)?$")
_URI_SAFE = "/:?#[]@!$&'()*+,;=%-._~"
_MAX_URI = 2000


def _rule_id(finding: dict) -> str:
    """Stable rule ID per finding type for grouping in the Security tab."""
    source = finding.get("source", "bulwark")
    cwe = finding.get("cwe_id")
    owasp = finding.get("owasp_category")
    if cwe:
        return f"bulwark/{source}/{cwe}"
    if owasp:
        return f"bulwark/{source}/{owasp}"
    return f"bulwark/{source}/finding"


def cwe_number(cwe_id) -> str | None:
    """'CWE-693' / 'cwe-693' / 693 → '693'. None when there is no number."""
    if cwe_id is None:
        return None
    m = _CWE_NUMBER.search(str(cwe_id))
    return str(int(m.group(1))) if m else None


def _clean_uri(uri: str) -> str | None:
    """A printable, bounded http(s) URI, or None."""
    if not isinstance(uri, str):
        return None
    uri = uri.strip()
    if not uri or len(uri) > _MAX_URI or any(ord(c) < 0x20 or ord(c) == 0x7F for c in uri):
        return None
    uri = quote(uri, safe=_URI_SAFE)
    try:
        parts = urlsplit(uri)
        parts.port                      # raises on a non-numeric port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username or parts.password:   # never carry credentials into a report
        return None
    return uri


def _absolute(candidate: str) -> str | None:
    """A scanner-reported locus as an absolute URL, or None if it is not one."""
    if "://" in candidate:
        return candidate
    if _BARE_HOST.match(candidate):
        return _target_uri(candidate)
    return None


def finding_location(finding: dict, target: str = "") -> str:
    """The most specific URL known for a finding; the scan target otherwise.

    Scanners do not all report a URL field, so this also reads the places they
    do put a locus: nuclei's "Matched at:" evidence line, an absolute path at
    the end of a title, and the port of an open-port finding.
    """
    base = _target_uri(target or finding.get("target") or "")

    for key in ("url", "affected_url", "matched_at", "matched-at"):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            candidate = value.strip()
            if candidate.startswith("/"):
                candidate = _join(base, candidate)
            else:
                candidate = _absolute(candidate)
            cleaned = _clean_uri(candidate)
            if cleaned:
                return cleaned

    evidence = finding.get("evidence")
    if isinstance(evidence, str):
        m = _MATCHED_AT.search(evidence)
        if m:
            candidate = m.group(1)
            cleaned = _clean_uri(_absolute(candidate))
            if cleaned:
                return cleaned

    title = finding.get("title") or ""
    path = finding.get("path")
    if not (isinstance(path, str) and path.startswith("/")):
        m = _TITLE_PATH.search(title)
        path = m.group(1) if m else None
    if path:
        cleaned = _clean_uri(_join(base, path))
        if cleaned:
            return cleaned

    port = finding.get("port")
    if port is None:
        m = _TITLE_PORT.search(title)
        port = m.group(1) if m else None
    if port is not None and str(port).isdigit() and 0 < int(port) < 65536:
        host = urlsplit(base).hostname
        if host:
            if ":" in host:          # IPv6 literal
                host = f"[{host}]"
            cleaned = _clean_uri(f"{urlsplit(base).scheme}://{host}:{int(port)}/")
            if cleaned:
                return cleaned

    return _clean_uri(base) or base


def _join(base: str, path: str) -> str:
    parts = urlsplit(base)
    return f"{parts.scheme}://{parts.netloc}{path}"


def result_fingerprint(finding: dict, location: str) -> str:
    """Stable identity for one result: source + CWE + title + location."""
    source = (finding.get("source") or "unknown").strip().lower()
    cwe = cwe_number(finding.get("cwe_id")) or ""
    title = _normalise(finding.get("title") or "")
    raw = "|".join([source, cwe, title, (location or "").strip().lower()])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def to_sarif(result: dict, *, version: str | None = None) -> str:
    """Render a standalone-engine result dict to a SARIF JSON string."""
    version = version or _BULWARK_VERSION
    findings = result.get("findings", [])
    target = result.get("target", "")

    rules: dict[str, dict] = {}
    rule_titles: dict[str, set[str]] = {}
    sarif_results = []
    seen_fingerprints: dict[str, int] = {}

    for f in findings:
        rule_id = _rule_id(f)
        severity = (f.get("severity") or "INFO").upper()
        level, sec_severity = SEVERITY_TO_SARIF.get(severity, ("note", "1.0"))
        title = (f.get("title") or f.get("cve_id") or "Security finding").strip()

        # Register the rule once
        if rule_id not in rules:
            help_parts = []
            if f.get("remediation"):
                help_parts.append(f"**Remediation:** {f['remediation']}")
            if f.get("owasp_category"):
                help_parts.append(f"OWASP: {f['owasp_category']}")
            if f.get("references"):
                refs = "\n".join(f"- {r}" for r in f["references"] if r)
                if refs:
                    help_parts.append(f"**References:**\n{refs}")

            rules[rule_id] = {
                "id": rule_id,
                "name": (f.get("title") or rule_id)[:120].replace(" ", ""),
                "shortDescription": {"text": title[:200]},
                "fullDescription": {"text": (f.get("description") or title)[:1000]},
                "helpUri": _help_uri(f),
                "help": {"text": "\n\n".join(help_parts) or "See finding details."},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "security-severity": sec_severity,
                    "tags": _rule_tags(f),
                },
            }
        rule_titles.setdefault(rule_id, set()).add(title)

        # The finding's own title leads the message; detail follows it.
        message = title
        description = f.get("description")
        if description and description.strip() != title:
            message += f"\n\n{description}"
        if f.get("evidence"):
            message += f"\n\nEvidence: {f['evidence']}"

        location = finding_location(f, target)
        fingerprint = result_fingerprint(f, location)
        # Two results that really are identical in every identifying field
        # still get distinct fingerprints, deterministically by order.
        n = seen_fingerprints.get(fingerprint, 0)
        seen_fingerprints[fingerprint] = n + 1
        if n:
            fingerprint = hashlib.sha256(f"{fingerprint}|{n}".encode()).hexdigest()[:32]

        entry = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message[:2000]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": location},
                    "region": {"startLine": 1},
                }
            }],
            "partialFingerprints": {FINGERPRINT_KEY: fingerprint},
            "properties": {
                "title": title[:512],
                "severity": severity,
                "source": f.get("source"),
                "sources": f.get("sources", [f.get("source")] if f.get("source") else []),
                "corroborated": f.get("corroborated", False),
                "cve_id": f.get("cve_id"),
                "cwe_id": f.get("cwe_id"),
                "owasp_category": f.get("owasp_category"),
                "cvss_score": f.get("cvss_score"),
                "epss_score": f.get("epss_score"),
                "in_kev": f.get("is_in_kev", False),
                "killchain_phase": f.get("killchain_phase"),
                "mitre_technique_id": f.get("mitre_technique_id"),
                "description": (description or "")[:4000] or None,
                "evidence": (f.get("evidence") or "")[:4000] or None,
                "remediation": (f.get("remediation") or "")[:4000] or None,
                "references": [r for r in (f.get("references") or []) if r][:50],
                "target": target,
                # Present only when reconciliation changed the severity, so the
                # calibration is auditable rather than silent.
                "severity_original": f.get("severity_original"),
                "severity_rationale": f.get("severity_rationale"),
            },
        }
        # Bulwark's own stable identity, so GitHub deduplicates alerts across
        # scans by what the finding IS rather than by message text.
        if f.get("fingerprint"):
            entry["partialFingerprints"]["bulwarkFingerprint/v1"] = f["fingerprint"]
        # Baseline diff status (--baseline runs only)
        if f.get("status"):
            entry["properties"]["baseline_status"] = f["status"]
        # A .bulwark.yml suppression renders as a dismissed alert, not an
        # open one — visible with its justification, never gate-failing.
        if f.get("suppressed"):
            entry["suppressions"] = [{
                "kind": "external",
                "justification": f.get("suppressed_reason", ""),
            }]
        sarif_results.append(entry)

    # A rule shared by different findings must not wear the first one's title.
    for rule_id, titles in rule_titles.items():
        if len(titles) > 1:
            label = rule_id.split("/", 2)[-1]
            source = rule_id.split("/")[1] if rule_id.count("/") >= 2 else "bulwark"
            rules[rule_id]["name"] = re.sub(r"[^A-Za-z0-9]", "", f"{source}{label}")[:120]
            rules[rule_id]["shortDescription"] = {
                "text": f"{label} findings from {source} ({len(titles)} distinct)"
            }
            rules[rule_id]["fullDescription"] = {
                "text": "Several distinct findings share this rule; each result's "
                        "message names its own finding."
            }

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Bulwark",
                    "informationUri": PROJECT_URL,
                    "version": version,
                    "rules": list(rules.values()),
                }
            },
            "results": sarif_results,
            "properties": {
                "target": target,
                "profile": result.get("profile"),
                "scanned_at": result.get("completed_at"),
            },
        }],
    }
    return json.dumps(sarif, indent=2)


def _help_uri(finding: dict) -> str:
    for ref in finding.get("references") or []:
        if isinstance(ref, str) and _clean_uri(ref):
            return _clean_uri(ref)
    return PROJECT_URL


def _rule_tags(finding: dict) -> list[str]:
    tags = ["security"]
    if finding.get("owasp_category"):
        tags.append(f"owasp-{finding['owasp_category'].lower()}")
    number = cwe_number(finding.get("cwe_id"))
    if number:
        # GitHub's convention, read by code scanning and by SARIF importers.
        tags.append(f"external/cwe/cwe-{number}")
        tags.append(f"cwe-{number}")
    if finding.get("is_in_kev"):
        tags.append("cisa-kev")
    return tags


def _target_uri(target: str) -> str:
    """SARIF needs a location URI; we use the target as a logical location."""
    if not target.startswith(("http://", "https://")):
        return f"https://{target}/"
    return target
