"""A sample scan, so a new install has something to look at before its first scan.

Bulwark must never present a finding it did not make (see
`scanners/availability.py`). So this sample is kept apart from real results:

  - it is never written to the database, so it cannot appear in the scan
    list, the findings list, the dashboard counts, a report or an alert;
  - it is served only from its own endpoint, and every part is marked
    `sample: true`;
  - its target is a made-up host under `.example`, a name reserved so that it
    can never resolve to a real site.

The findings are written by hand to show what each scanner reports. The risk
score and the counts are not written by hand: they are worked out from the
findings with the same weights a real scan uses, so the page explains itself
the same way a real result would.
"""
from __future__ import annotations

from app.models import Severity
from app.services.analysis import KILL_CHAIN_PHASES, OWASP_CATEGORIES
from app.services.scan_orchestrator import SEVERITY_WEIGHT

TARGET = "https://shop.example"
SAMPLE_ID = "sample"

_FINDINGS: list[dict] = [
    {
        "title": "SQL injection in product search",
        "severity": "CRITICAL", "cvss_score": 9.8, "cve_id": None, "cwe_id": "CWE-89",
        "source": "nuclei", "owasp_category": "A03", "killchain_phase": "exploitation",
        "mitre_technique_id": "T1190",
        "description": "The `q` parameter of /search is placed into a database query unescaped. "
                       "A single quote returns a database error, and a time-delay payload holds the "
                       "response for five seconds.",
        "evidence": "GET /search?q=%27 returned HTTP 500 with a SQL syntax error in the body.",
        "remediation": "Use parameterised queries for every database call, and return a generic "
                       "error page instead of the database's own message.",
    },
    {
        "title": "Orders can be read by any signed-in customer",
        "severity": "HIGH", "cvss_score": 8.1, "cve_id": None, "cwe_id": "CWE-639",
        "source": "api_scanner", "owasp_category": "A01", "killchain_phase": "actions",
        "mitre_technique_id": "T1530",
        "description": "GET /api/orders/{id} returns an order to any signed-in account, not only "
                       "its owner. Changing the number in the address returns another customer's "
                       "name, address and items.",
        "evidence": "Account B received HTTP 200 and account A's order for GET /api/orders/1042.",
        "remediation": "Check on the server that the order belongs to the caller before returning "
                       "it, and answer 404 when it does not.",
    },
    {
        "title": "Web server is out of date and has a known vulnerability",
        "severity": "HIGH", "cvss_score": 7.5, "cve_id": "CVE-2021-41773", "cwe_id": "CWE-22",
        "source": "nmap", "owasp_category": "A06", "killchain_phase": "weaponization",
        "mitre_technique_id": "T1190", "is_in_kev": True, "epss_score": 0.97,
        "description": "The server banner reports Apache httpd 2.4.49. That release has a path "
                       "traversal flaw that is on CISA's list of vulnerabilities known to be "
                       "exploited.",
        "evidence": "443/tcp open https, Server: Apache/2.4.49 (Unix)",
        "remediation": "Upgrade Apache httpd to a supported release, and stop sending the version "
                       "in the Server header.",
    },
    {
        "title": "Missing security header: Content-Security-Policy",
        "severity": "MEDIUM", "cvss_score": 5.4, "cve_id": None, "cwe_id": "CWE-693",
        "source": "header_scanner", "owasp_category": "A05", "killchain_phase": "exploitation",
        "mitre_technique_id": "T1059",
        "description": "No Content-Security-Policy header is sent, so the browser has no rule to "
                       "stop an injected script from running.",
        "evidence": "Response headers for / contain no Content-Security-Policy.",
        "remediation": "Send Content-Security-Policy: default-src 'self', then widen it only for "
                       "the sources the site needs.",
    },
    {
        "title": "TLS 1.0 and 1.1 are still accepted",
        "severity": "MEDIUM", "cvss_score": 5.9, "cve_id": None, "cwe_id": "CWE-326",
        "source": "ssl_scanner", "owasp_category": "A02", "killchain_phase": "delivery",
        "mitre_technique_id": "T1557",
        "description": "The server completes a handshake with TLS 1.0 and TLS 1.1. Both are "
                       "retired and have known weaknesses.",
        "evidence": "Handshake succeeded with TLSv1 and TLSv1.1 on port 443.",
        "remediation": "Allow TLS 1.2 and TLS 1.3 only.",
    },
    {
        "title": "Session cookie is missing the Secure and HttpOnly flags",
        "severity": "MEDIUM", "cvss_score": 5.3, "cve_id": None, "cwe_id": "CWE-614",
        "source": "header_scanner", "owasp_category": "A07", "killchain_phase": "actions",
        "mitre_technique_id": "T1539",
        "description": "The `session` cookie can be read by page script and sent over plain "
                       "HTTP, so a script injection or a downgraded connection exposes it.",
        "evidence": "Set-Cookie: session=...; Path=/",
        "remediation": "Set Secure, HttpOnly and SameSite=Lax on the session cookie.",
    },
    {
        "title": "No DMARC record, so the domain's email can be spoofed",
        "severity": "LOW", "cvss_score": 3.7, "cve_id": None, "cwe_id": "CWE-290",
        "source": "dns_scanner", "owasp_category": "A05", "killchain_phase": "delivery",
        "mitre_technique_id": "T1566",
        "description": "There is no _dmarc TXT record, so receiving mail servers are given no "
                       "policy for messages that falsely claim to come from this domain.",
        "evidence": "No TXT record at _dmarc.shop.example",
        "remediation": "Publish a DMARC record starting at p=none with a reporting address, then "
                       "move to quarantine and reject.",
    },
    {
        "title": "Server information disclosure: X-Powered-By",
        "severity": "LOW", "cvss_score": 2.6, "cve_id": None, "cwe_id": "CWE-200",
        "source": "header_scanner", "owasp_category": "A05", "killchain_phase": "reconnaissance",
        "mitre_technique_id": "T1592",
        "description": "The X-Powered-By header names the framework and its version, which tells "
                       "an attacker which known flaws to try first.",
        "evidence": "X-Powered-By: PHP/8.1.2",
        "remediation": "Remove the X-Powered-By header in the server configuration.",
    },
    {
        "title": "Nikto checks did not run",
        "severity": "INFO", "cvss_score": 0.0, "cve_id": None, "cwe_id": None,
        "source": "nikto", "owasp_category": "A05", "killchain_phase": "reconnaissance",
        "mitre_technique_id": "T1595",
        "description": "A real scan says so when a scanner could not run, instead of leaving a "
                       "gap that reads as clean. This entry shows what that looks like. It adds "
                       "nothing to the risk score.",
        "evidence": "Nikto unavailable in the scanner environment",
        "remediation": "Install the scanner, or use the Docker image, which includes it.",
    },
]


def _findings() -> list[dict]:
    out = []
    for number, finding in enumerate(_FINDINGS, start=1):
        out.append({
            "is_in_kev": False, "epss_score": None, "status": "open", "first_seen": None,
            **finding,
            "id": f"{SAMPLE_ID}-{number}", "sample": True,
        })
    return out


def build() -> dict:
    """The sample as one document: the scan, its findings and two breakdowns."""
    findings = _findings()
    counts = {severity.value: sum(1 for f in findings if f["severity"] == severity.value)
              for severity in Severity}
    weights = {severity.value: weight for severity, weight in SEVERITY_WEIGHT.items()}
    raw = sum(weights[f["severity"]] for f in findings)

    owasp = [
        {"id": code, "name": OWASP_CATEGORIES[code]["name"],
         "count": sum(1 for f in findings if f["owasp_category"] == code)}
        for code in sorted(OWASP_CATEGORIES)
    ]
    killchain = [
        {"id": phase["id"], "name": phase["name"],
         "count": sum(1 for f in findings if f["killchain_phase"] == phase["id"])}
        for phase in KILL_CHAIN_PHASES
    ]
    return {
        "sample": True,
        "notice": ("Sample data. This scan was written for illustration against a made-up "
                   "site. It is not stored, and it does not appear in your scans, findings, "
                   "reports or counts."),
        "scan": {
            "id": SAMPLE_ID, "sample": True, "target": TARGET, "scan_type": "full",
            "status": "completed", "progress": 100, "progress_message": "Scan complete",
            "risk_score": float(min(100, raw)), "finding_counts": counts,
            "error_message": None,
        },
        "risk": {
            "weights": weights, "raw": raw,
            "how": "Each finding adds its severity's weight, and the total is capped at 100.",
        },
        "findings": findings,
        "owasp": [row for row in owasp if row["count"]],
        "killchain": [row for row in killchain if row["count"]],
    }
