"""
PDF reports, with no database and no external service.

Two layers:

  * the HTML the report is built from: what goes into an executive and a full
    report, and that text a scanner collected from a target is shown as text
    and never becomes markup;
  * the real WeasyPrint turning that HTML into a PDF, so an upgrade of the
    library that breaks rendering fails here instead of in production.

WeasyPrint needs system libraries (Pango) that a developer machine may not
have, so the rendering tests skip there. They may not skip inside the
application's container image, which is where reports are really made.
"""
import datetime
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import database
from app.services import report_generator

SCAN_ID = "scan-0001"
TARGET = "shop.example.com"


def shows(page: str, text: str) -> bool:
    """Is this text printed in the report? (A count, not a URL check.)"""
    return page.count(text) > 0
IN_CONTAINER = Path("/.dockerenv").exists()


def _weasyprint_error():
    try:
        from weasyprint import HTML
        HTML(string="<p>probe</p>").write_pdf()
    except Exception as exc:  # noqa: BLE001 - ImportError without the package, OSError without Pango
        return f"{type(exc).__name__}: {exc}"
    return None


WEASYPRINT_ERROR = _weasyprint_error()
needs_weasyprint = pytest.mark.skipif(
    WEASYPRINT_ERROR is not None and not IN_CONTAINER,
    reason=f"WeasyPrint cannot render on this machine ({WEASYPRINT_ERROR})")


def make_scan(**overrides):
    start = datetime.datetime(2026, 12, 1, 9, 0, 0)
    values = dict(id=SCAN_ID, target=TARGET, scan_type=SimpleNamespace(value="full"),
                  risk_score=81.6, created_at=start, started_at=start,
                  completed_at=start + datetime.timedelta(minutes=3, seconds=7))
    values.update(overrides)
    return SimpleNamespace(**values)


def make_finding(n, title, severity, **overrides):
    values = dict(id=f"f-{n}", scan_id=SCAN_ID, title=title, severity=SimpleNamespace(value=severity),
                  cve_id=None, cwe_id="CWE-89", source="nuclei", cvss_score=7.5, epss_score=0.12,
                  is_in_kev=False, owasp_category="A03", killchain_phase="exploitation",
                  pci_dss=["6.2.4"], iso_27001=["A.8.28"], nist_csf=["PR.DS-1"], cis_v8=["16.1"],
                  description=f"Description of {title}", evidence=f"Evidence for {title}",
                  remediation=f"Fix for {title}")
    values.update(overrides)
    return SimpleNamespace(**values)


FINDINGS = [
    make_finding(1, "Missing security headers", "LOW"),
    make_finding(2, "SQL injection in /search", "CRITICAL", cve_id="CVE-2026-0001", is_in_kev=True),
    make_finding(3, "TLS 1.0 enabled", "MEDIUM", cvss_score=None, pci_dss=None),
    make_finding(4, "Outdated jQuery", "HIGH"),
]


class _Result:
    def __init__(self, rows):
        self.rows = rows

    def scalar_one_or_none(self):
        return self.rows[0] if self.rows else None

    def scalars(self):
        return SimpleNamespace(all=lambda: list(self.rows))


def use_database(monkeypatch, scan, findings):
    """generate() runs two queries: the scan, then its findings."""
    class Session:
        def __init__(self):
            self.answers = [[scan] if scan else [], list(findings)]

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def execute(self, statement):
            return _Result(self.answers.pop(0))

    monkeypatch.setattr(database, "AsyncSessionLocal", Session)


@pytest.fixture
def reports(monkeypatch, tmp_path):
    monkeypatch.setattr(report_generator, "REPORTS_DIR", tmp_path)
    return tmp_path


@pytest.fixture
def html(monkeypatch, reports):
    """Capture the HTML instead of rendering it."""
    captured = {}

    def keep(html_text, output_path):
        captured["html"], captured["path"] = html_text, output_path

    monkeypatch.setattr(report_generator, "_render_pdf", keep)
    return captured


# ── what goes into a report ───────────────────────────────────────

async def test_a_full_report_carries_every_finding_worst_first(monkeypatch, html, reports):
    use_database(monkeypatch, make_scan(), FINDINGS)
    result = await report_generator.generate(SCAN_ID, "full")
    assert result == {"scan_id": SCAN_ID, "report_type": "full", "path": str(reports / f"{SCAN_ID}.pdf"),
                      "findings": 4, "risk_score": 82}
    page = html["html"]
    assert shows(page, TARGET) and "3m 7s" in page and "01 Dec 2026 09:00 UTC" in page
    order = [page.index(title) for title in ("SQL injection in /search", "Outdated jQuery",
                                             "TLS 1.0 enabled", "Missing security headers")]
    assert order == sorted(order), "findings are listed from most to least severe"
    for f in FINDINGS:
        assert f.evidence in page and f.remediation in page
    assert "CVE-2026-0001" in page


async def test_an_executive_report_leaves_out_the_evidence(monkeypatch, html):
    use_database(monkeypatch, make_scan(), FINDINGS)
    result = await report_generator.generate(SCAN_ID, "executive")
    assert result["report_type"] == "executive" and result["findings"] == 4
    page = html["html"]
    assert "SQL injection in /search" in page, "the summary still names the top findings"
    assert not any(f.evidence in page for f in FINDINGS)
    assert not any(f.remediation in page for f in FINDINGS)


async def test_text_from_a_target_never_becomes_markup(monkeypatch, html):
    """Titles and evidence come from whatever the scanned site returned."""
    hostile = [make_finding(
        1, '<script>alert("title")</script>', "HIGH",
        description='<img src="file:///etc/passwd">',
        evidence='"><link rel="stylesheet" href="http://169.254.169.254/latest/meta-data/">',
        remediation="<iframe src='file:///app/.env'></iframe>")]
    use_database(monkeypatch, make_scan(target="<b>shop</b>.example.com"), hostile)
    await report_generator.generate(SCAN_ID, "full")
    page = html["html"]
    for raw in ("<script>alert", '<img src="file:', "<link rel=", "<iframe", "<b>shop</b>"):
        assert raw not in page, raw
    assert "&lt;script&gt;alert" in page and "&lt;iframe" in page and "&lt;b&gt;shop&lt;/b&gt;" in page


async def test_a_scan_with_no_findings_still_makes_a_report(monkeypatch, html):
    use_database(monkeypatch, make_scan(risk_score=None, started_at=None, completed_at=None), [])
    result = await report_generator.generate(SCAN_ID, "full")
    assert result["findings"] == 0 and result["risk_score"] == 0
    assert shows(html["html"], TARGET)


async def test_an_unknown_scan_is_an_error_and_writes_nothing(monkeypatch, html, reports):
    use_database(monkeypatch, None, [])
    with pytest.raises(ValueError, match="not found"):
        await report_generator.generate("no-such-scan", "full")
    assert "html" not in html and list(reports.iterdir()) == []


def test_without_weasyprint_the_html_is_kept_and_the_error_says_why(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "weasyprint", None)      # makes `import weasyprint` fail
    target = tmp_path / "r.pdf"
    with pytest.raises(RuntimeError, match="WeasyPrint is not available"):
        report_generator._render_pdf("<p>kept</p>", str(target))
    assert not target.exists()
    assert (tmp_path / "r.html").read_text() == "<p>kept</p>"


# ── the real renderer ─────────────────────────────────────────────

def test_the_container_image_can_render_pdfs():
    """Reports are made inside the image, so there WeasyPrint must work."""
    if not IN_CONTAINER:
        pytest.skip("only meaningful inside the application's container image")
    assert WEASYPRINT_ERROR is None, WEASYPRINT_ERROR


def _is_pdf(path: Path) -> bool:
    data = path.read_bytes()
    return data.startswith(b"%PDF-") and b"%%EOF" in data[-1024:] and len(data) > 5_000


@needs_weasyprint
@pytest.mark.parametrize("report_type", ["full", "executive"])
async def test_a_real_pdf_is_written(monkeypatch, reports, report_type):
    use_database(monkeypatch, make_scan(), FINDINGS)
    result = await report_generator.generate(SCAN_ID, report_type)
    pdf = Path(result["path"])
    assert pdf == reports / f"{SCAN_ID}.pdf" and _is_pdf(pdf)
    assert [p.name for p in reports.iterdir()] == [f"{SCAN_ID}.pdf"], "no HTML fallback was written"


@needs_weasyprint
async def test_a_full_report_is_longer_than_an_executive_one(monkeypatch, html):
    from weasyprint import HTML
    pages = {}
    for report_type in ("executive", "full"):
        use_database(monkeypatch, make_scan(), FINDINGS * 6)
        await report_generator.generate(SCAN_ID, report_type)
        pages[report_type] = len(HTML(string=html["html"]).render().pages)
    assert pages["executive"] >= 2, "cover plus summary"
    assert pages["full"] > pages["executive"]


@needs_weasyprint
async def test_a_hostile_finding_makes_the_renderer_fetch_nothing(monkeypatch, html):
    """Escaping is what keeps the renderer away from local files and internal
    addresses; this checks the result where it matters, in the renderer."""
    from weasyprint import HTML
    hostile = [make_finding(
        1, "Reflected input", "HIGH",
        description='<img src="file:///etc/passwd"><link rel="stylesheet" href="http://169.254.169.254/x.css">',
        evidence="<style>@import url('http://169.254.169.254/y.css');</style>")]
    use_database(monkeypatch, make_scan(), hostile)
    await report_generator.generate(SCAN_ID, "full")
    fetched = []

    def refuse(url, *args, **kwargs):
        fetched.append(url)
        raise ValueError("no fetching in tests")

    HTML(string=html["html"], url_fetcher=refuse).write_pdf()
    assert not [u for u in fetched if "passwd" in u or "169.254" in u], fetched
