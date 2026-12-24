"""The sample scan is for looking at, and must never be mistaken for a result."""
from app.services import sample_scan
from app.services.scan_orchestrator import SEVERITY_WEIGHT


def test_the_sample_is_marked_and_targets_a_reserved_name():
    doc = sample_scan.build()
    assert doc["sample"] is True and doc["scan"]["sample"] is True
    assert all(f["sample"] is True and f["id"].startswith("sample-") for f in doc["findings"])
    # .example is reserved (RFC 2606), so the sample can never name a real site.
    assert doc["scan"]["target"].endswith(".example")
    assert "not stored" in doc["notice"]


def test_the_score_and_counts_come_from_the_findings():
    doc = sample_scan.build()
    findings = doc["findings"]
    weights = {severity.value: weight for severity, weight in SEVERITY_WEIGHT.items()}
    expected = min(100, sum(weights[f["severity"]] for f in findings))
    assert doc["scan"]["risk_score"] == expected
    assert sum(doc["scan"]["finding_counts"].values()) == len(findings)
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        assert doc["scan"]["finding_counts"][severity] >= 1, severity
    assert sum(row["count"] for row in doc["owasp"]) == len(findings)
    assert sum(row["count"] for row in doc["killchain"]) == len(findings)


async def test_the_sample_needs_a_session(anon_client):
    assert (await anon_client.get("/api/sample")).status_code in (401, 403)


async def test_the_sample_never_reaches_real_results(client):
    before_scans = (await client.get("/api/scans")).json()
    before_findings = (await client.get("/api/findings")).json()

    response = await client.get("/api/sample")
    assert response.status_code == 200
    assert response.json()["scan"]["id"] == "sample"

    assert (await client.get("/api/scans")).json() == before_scans
    assert (await client.get("/api/findings")).json() == before_findings
    # It is not a scan: the scan endpoints do not know it.
    assert (await client.get("/api/scans/sample")).status_code == 404
    assert (await client.get("/api/scans/sample/findings")).status_code == 404
