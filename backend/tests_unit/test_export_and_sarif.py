"""Dashboard JSON export (bulwark-scan/1) and SARIF result identity."""
import json
from datetime import datetime, timezone

from app.services.sarif import (
    FINGERPRINT_KEY, PROJECT_URL, finding_location, result_fingerprint, to_sarif,
)
from app.services.scan_export import EXPORT_FORMAT, scan_export

from .conftest import finding, ns

T0 = datetime(2026, 12, 1, 12, 0, 0)


def _row(**kw):
    base = dict(
        id="f-1", title="Missing security header: Content-Security-Policy",
        severity=ns(value="MEDIUM"), cvss_score=5.3, cve_id=None, cwe_id="CWE-693",
        source="header_scanner", owasp_category="A05", killchain_phase="exploitation",
        mitre_technique_id="T1059", mitre_tactic="Execution", remediation="Set a CSP.",
        description="No CSP header.", evidence="HTTP/1.1 200 OK",
        references=["https://owasp.org/csp", ""], pci_dss=["6.4.1"], iso_27001=["A.8.26"],
        nist_csf=["PR.DS"], cis_v8=["16.1"], epss_score=None, is_in_kev=False,
        status=ns(value="open"), fingerprint="fp-1", is_new=True, first_seen=T0, last_seen=T0,
    )
    base.update(kw)
    return ns(**base)


def _scan(**kw):
    base = dict(id="s-1", target="app.example.com", scan_type=ns(value="full"),
                status=ns(value="completed"), risk_score=42.0, created_at=T0,
                started_at=T0, completed_at=T0, asset_id="a-1")
    base.update(kw)
    return ns(**base)


# ── Export ───────────────────────────────────────────────────────

def test_export_is_a_superset_of_the_cli_shape():
    doc = scan_export(
        _scan(),
        [_row(), _row(id="f-2", title="Sensitive path accessible: /.env",
                      severity=ns(value="CRITICAL"), cwe_id="CWE-200",
                      source="exposure_scanner")],
        disclaimer="DISCLAIMER", now=datetime(2026, 12, 2, tzinfo=timezone.utc),
    )
    assert doc["format"] == EXPORT_FORMAT == "bulwark-scan/1"
    assert doc["target"] == "app.example.com" and doc["tool"] == "bulwark"
    assert doc["generated_at"] == "2026-12-02T00:00:00+00:00"
    assert doc["summary"] == {
        "total": 2, "highest_severity": "CRITICAL",
        "by_severity": {"INFO": 0, "LOW": 0, "MEDIUM": 1, "HIGH": 0, "CRITICAL": 1},
    }
    f = doc["findings"][0]
    # every field the CLI emits and the model stores
    for key in ("title", "severity", "source", "cve_id", "cwe_id", "cvss_score", "epss_score",
                "is_in_kev", "owasp_category", "killchain_phase", "mitre_technique_id",
                "description", "evidence", "remediation", "references",
                "pci_dss", "iso_27001", "nist_csf", "cis_v8"):
        assert key in f, key
    assert f["cwe_id"] == "CWE-693" and f["source"] == "header_scanner"
    assert f["description"] == "No CSP header." and f["evidence"] == "HTTP/1.1 200 OK"
    assert f["references"] == ["https://owasp.org/csp"]
    assert f["severity"] == "MEDIUM" and f["status"] == "open"
    assert f["target"] == f["asset"] == "app.example.com" and f["asset_id"] == "a-1"
    assert f["url"] == "https://app.example.com/"
    assert doc["findings"][1]["url"] == "https://app.example.com/.env"
    json.dumps(doc, default=str)


def test_export_keeps_every_key_existing_consumers_read():
    doc = scan_export(_scan(), [_row()], disclaimer="DISCLAIMER")
    assert set(doc["scan"]) >= {"id", "target", "scan_type", "status", "risk_score",
                                "created_at", "completed_at"}
    assert doc["total_findings"] == 1 and doc["compliance_disclaimer"] == "DISCLAIMER"
    f = doc["findings"][0]
    for key in ("id", "title", "severity", "cvss_score", "cve_id", "owasp_category",
                "killchain_phase", "remediation", "compliance"):
        assert key in f, key
    assert f["compliance"] == {"pci_dss": ["6.4.1"], "iso_27001": ["A.8.26"],
                               "nist_csf": ["PR.DS"], "cis_v8": ["16.1"]}


def test_export_tolerates_null_columns():
    doc = scan_export(_scan(asset_id=None, completed_at=None),
                      [_row(references=None, pci_dss=None, iso_27001=None, nist_csf=None,
                            cis_v8=None, description=None, evidence=None, cwe_id=None)])
    f = doc["findings"][0]
    assert f["references"] == [] and f["pci_dss"] == [] and f["description"] is None


def test_export_route_filters_scan_and_findings_by_organisation():
    """Tenancy is enforced in the query, on the scan AND on its findings."""
    import inspect
    from app.routers import reports
    source = inspect.getsource(reports.export_json)
    assert "Scan.org_id==org.id" in source
    assert "Finding.org_id==org.id" in source
    assert "get_current_org" in source and "get_current_user" in source


# ── SARIF ────────────────────────────────────────────────────────

def _sarif(findings, target="app.example.com"):
    return json.loads(to_sarif({"target": target, "findings": findings}))


def test_results_sharing_a_rule_stay_individually_identifiable():
    a = finding(title="Missing security header: Content-Security-Policy")
    b = finding(title="Missing security header: X-Frame-Options")
    run = _sarif([a, b])["runs"][0]
    r1, r2 = run["results"]
    assert r1["ruleId"] == r2["ruleId"] == "bulwark/header_scanner/CWE-693"
    assert r1["message"]["text"].splitlines()[0] == a["title"]
    assert r2["message"]["text"].splitlines()[0] == b["title"]
    assert r1["properties"]["title"] == a["title"]
    fp1, fp2 = r1["partialFingerprints"][FINGERPRINT_KEY], r2["partialFingerprints"][FINGERPRINT_KEY]
    assert fp1 != fp2 and len(fp1) == 32
    # the shared rule does not wear the first finding's title
    rule = run["tool"]["driver"]["rules"][0]
    assert a["title"] not in rule["shortDescription"]["text"]


def test_fingerprints_are_stable_and_cover_source_cwe_title_location():
    f = finding()
    again = _sarif([f])["runs"][0]["results"][0]["partialFingerprints"][FINGERPRINT_KEY]
    assert again == _sarif([dict(f)])["runs"][0]["results"][0]["partialFingerprints"][FINGERPRINT_KEY]
    base = result_fingerprint(f, "https://app.example.com/")
    assert base == again
    assert result_fingerprint({**f, "source": "nikto"}, "https://app.example.com/") != base
    assert result_fingerprint({**f, "cwe_id": "CWE-16"}, "https://app.example.com/") != base
    assert result_fingerprint({**f, "title": "Other"}, "https://app.example.com/") != base
    assert result_fingerprint(f, "https://app.example.com/login") != base
    # evidence is not part of identity: it changes between scans
    assert result_fingerprint({**f, "evidence": "different"}, "https://app.example.com/") == base


def test_exact_duplicates_still_get_distinct_fingerprints():
    results = _sarif([finding(), finding()])["runs"][0]["results"]
    assert (results[0]["partialFingerprints"][FINGERPRINT_KEY]
            != results[1]["partialFingerprints"][FINGERPRINT_KEY])


def test_each_result_has_its_own_location_where_known():
    t = "app.example.com"
    assert finding_location(finding(), t) == "https://app.example.com/"
    assert finding_location({"title": "Sensitive path accessible: /.git/HEAD"}, t) \
        == "https://app.example.com/.git/HEAD"
    assert finding_location({"title": "AWS key exposed in /config.js"}, t) \
        == "https://app.example.com/config.js"
    assert finding_location({"title": "Open port 3306: MySQL"}, t) == "https://app.example.com:3306/"
    assert finding_location(
        {"title": "Nuclei: x", "evidence": "Matched at: https://app.example.com/admin?x=1\nmore"}, t
    ) == "https://app.example.com/admin?x=1"
    assert finding_location({"title": "x", "url": "/login"}, "http://localhost:3000") \
        == "http://localhost:3000/login"
    # hostile or unusable values fall back to the target
    assert finding_location({"title": "x", "url": "javascript:alert(1)"}, t) \
        == "https://app.example.com/"
    assert finding_location({"title": "x", "url": "https://a.example/\x00\r\nX: y"}, t) \
        == "https://app.example.com/"
    assert " " not in finding_location({"title": "Directory listing enabled: /my dir/"}, t)

    results = _sarif([{"title": "Sensitive path accessible: /.env", "source": "exposure_scanner"},
                      {"title": "Open port 22: SSH", "source": "nmap"}])["runs"][0]["results"]
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results]
    assert uris == ["https://app.example.com/.env", "https://app.example.com:22/"]


def test_cwe_is_tagged_the_github_way_and_kept_in_the_rule_id():
    rule = _sarif([finding()])["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["id"] == "bulwark/header_scanner/CWE-693"
    assert "external/cwe/cwe-693" in rule["properties"]["tags"]
    no_cwe = _sarif([finding(cwe_id=None)])["runs"][0]["tool"]["driver"]["rules"][0]
    assert not [t for t in no_cwe["properties"]["tags"] if t.startswith("external/cwe/")]


def test_document_is_sarif_2_1_0_and_points_at_the_organisation():
    doc = _sarif([finding(references=[])])
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "Bulwark"
    assert driver["informationUri"] == PROJECT_URL == "https://github.com/MooseArsenal/bulwark"
    assert driver["rules"][0]["helpUri"] == PROJECT_URL
    result = doc["runs"][0]["results"][0]
    assert result["level"] == "warning" and result["locations"][0]["physicalLocation"]
    assert ("moose" + "11b") not in json.dumps(doc).lower()
    assert _sarif([])["runs"][0]["results"] == []
