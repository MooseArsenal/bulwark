"""The CLI flag and the GitHub Action input: opt-in, isolated from the gate."""
import copy
import json
import re
from pathlib import Path

import pytest

from app import cli

REPO = Path(__file__).resolve().parents[2]
_ACTION_PATH = REPO / "action.yml"
# The backend image used for CI's backend tests holds only backend/, so the
# Action file is absent there; those checks run wherever the full repo is.
ACTION = _ACTION_PATH.read_text(encoding="utf-8") if _ACTION_PATH.is_file() else ""
needs_action = pytest.mark.skipif(not ACTION, reason="action.yml not present in this environment")

SCAN_RESULT = {
    "target": "app.example.com", "pinned_ip": "203.0.113.10", "profile": "web",
    "started_at": "2026-12-16T10:00:00+00:00", "completed_at": "2026-12-16T10:00:09+00:00",
    "duration_seconds": 9.0, "tool": "bulwark",
    "findings": [
        {"title": "Missing security header: X-Frame-Options @octocat", "severity": "HIGH",
         "source": "header_scanner",
         "evidence": "Server: nginx/1.18.0\nCookie: sid=CLICOOKIESECRET123"},
        {"title": "Server banner", "severity": "INFO", "source": "header_scanner"},
    ],
    "summary": {"total": 2, "highest_severity": "HIGH",
                "by_severity": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 1}},
}
FIX_OK = {"suggestions": [{
    "finding_ref": "F1", "summary": "Send X-Frame-Options. ![x](https://evil.example/p) @octocat",
    "steps": ["Edit the server block"], "example_language": "nginx",
    "example_code": "add_header X-Frame-Options DENY;", "caveats": "Check embeds.",
}]}


@pytest.fixture
def scan(monkeypatch, tmp_path):
    """Run the CLI against a canned scan result. Returns (exit_code, json, summary)."""
    from app.services import standalone_engine

    async def fake_scan(self, target, profile="web"):
        return copy.deepcopy(SCAN_RESULT)

    monkeypatch.setattr(standalone_engine.StandaloneScanEngine, "scan", fake_scan)
    monkeypatch.delenv("BULWARK_TOKEN", raising=False)

    def run(*extra, fail_on="high"):
        out_json, out_md = tmp_path / "r.json", tmp_path / "s.md"
        code = cli.main(["scan", "app.example.com", "--quiet", "--fail-on", fail_on,
                         "--json", str(out_json), *extra,
                         *(["--summary-md", str(out_md)] if "--ai-fixes" in extra else [])])
        summary = out_md.read_text(encoding="utf-8") if out_md.exists() else None
        return code, json.loads(out_json.read_text(encoding="utf-8")), summary
    return run


def test_without_the_flag_nothing_is_sent_even_if_configured(scan, ai_on):
    code, result, summary = scan()
    assert code == 1                                 # HIGH finding fails the gate
    assert ai_on.requests == []
    assert "ai_assist" not in result and summary is None
    assert result == SCAN_RESULT


def test_flag_without_configuration_is_a_notice_not_a_failure(scan, ai_off, capsys):
    code, result, summary = scan("--ai-fixes")
    assert code == 1
    assert ai_off.requests == []
    assert result["ai_assist"]["fix_suggestions"] is None
    assert "AI assist not configured" in result["ai_assist"]["notice"]
    assert "AI assist not configured" in capsys.readouterr().err
    assert "AI assist not configured" in summary


def test_ai_fixes_are_added_beside_the_findings(scan, ai_on):
    ai_on.respond(FIX_OK)
    code, result, summary = scan("--ai-fixes")
    assert code == 1                                 # advice does not move the gate
    # Scanner output is exactly what the scanners produced.
    assert result["findings"] == SCAN_RESULT["findings"]
    assert result["summary"] == SCAN_RESULT["summary"]
    fixes = result["ai_assist"]["fix_suggestions"]
    assert fixes["ai_generated"] is True
    assert fixes["result"]["suggestions"][0]["finding_id"] == "finding-1"
    # Only LOW+ findings were sent, redacted.
    assert "Server banner" not in ai_on.last_raw
    assert "CLICOOKIESECRET123" not in ai_on.last_raw
    assert "tools" not in ai_on.last

    assert "### AI fix suggestions" in summary and "AI-generated advice" in summary
    assert "```nginx\nadd_header X-Frame-Options DENY;\n```" in summary
    # Hostile text from the model and from the scanned site sits inside code.
    from tests_unit.test_ai_markdown import _assert_inert
    _assert_inert(summary)
    assert "#### HIGH: ` Missing security header: X-Frame-Options @octocat `" in summary


def test_gate_result_is_identical_with_and_without_ai(scan, ai_on):
    ai_on.respond(FIX_OK)
    for fail_on, expected in (("high", 1), ("critical", 0), ("never", 0)):
        assert scan(fail_on=fail_on)[0] == expected
        assert scan("--ai-fixes", fail_on=fail_on)[0] == expected


@pytest.mark.parametrize("how", ["500", "refusal", "explode"])
def test_ai_failure_never_changes_the_scan_or_exit_code(scan, ai_on, monkeypatch, how):
    if how == "500":
        ai_on.respond({"type": "error", "error": {"type": "api_error", "message": "x"}}, status=500)
    elif how == "refusal":
        ai_on.respond("", stop_reason="refusal")
    else:
        from app.services.ai import features

        async def boom(*a, **k):
            raise RuntimeError("unexpected bug")
        monkeypatch.setattr(features, "suggest_fixes", boom)

    code, result, summary = scan("--ai-fixes")
    assert code == 1
    assert result["findings"] == SCAN_RESULT["findings"]
    assert result["ai_assist"]["fix_suggestions"] is None
    assert "AI assist unavailable" in result["ai_assist"]["notice"]
    assert "Scan results are unaffected" in summary


def test_cli_output_of_model_text_cannot_start_a_line(capsys):
    result = copy.deepcopy(SCAN_RESULT)
    cli._print_ai_fixes(
        {"result": {"suggestions": [{"finding_id": "finding-1",
                                     "summary": "ok\n::error::injected\n::add-mask::x"}]}},
        result,
    )
    for line in capsys.readouterr().out.splitlines():
        assert not line.lstrip().startswith("::"), line


# ── action.yml ───────────────────────────────────────────────────

def _run_blocks(text: str) -> list[str]:
    """The body of every `run: |` script in the action."""
    blocks, lines, i = [], text.split("\n"), 0
    while i < len(lines):
        m = re.match(r"^(\s*)run:\s*\|\s*$", lines[i])
        if not m:
            i += 1
            continue
        indent, body = len(m.group(1)), []
        i += 1
        while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent):
            body.append(lines[i])
            i += 1
        blocks.append("\n".join(body))
    return blocks


def _input_default(name: str) -> str:
    m = re.search(rf"^  {re.escape(name)}:\n(?:    .*\n)*?    default: '([^']*)'", ACTION, re.M)
    assert m, name
    return m.group(1)


@needs_action
def test_action_ai_input_is_off_by_default():
    assert _input_default("ai-fix-suggestions") == "false"
    assert _input_default("anthropic-api-key") == ""


@needs_action
def test_no_expression_is_interpolated_into_a_script():
    blocks = _run_blocks(ACTION)
    assert len(blocks) == 2
    for block in blocks:
        assert "${{" not in block, "expression interpolated into a run: script"


@needs_action
def test_action_passes_the_key_only_when_opted_in_and_never_on_argv():
    script = _run_blocks(ACTION)[0]
    gate = script.index('if [ "$BW_AI_FIXES" = "true" ]; then')
    for token in ("--ai-fixes", "-e ANTHROPIC_API_KEY", "BULWARK_AI_ENABLED=true"):
        assert script.count(token) == 1 and script.index(token) > gate, token
    # Passed by name; its value never appears in a command line.
    assert "$ANTHROPIC_API_KEY" not in script and "${ANTHROPIC_API_KEY" not in script
    # Inputs reach the script only through env.
    for name in ("ai-fix-suggestions", "anthropic-api-key", "ai-model"):
        assert re.search(rf"^\s+[A-Z_]+: \$\{{\{{ inputs\.{name} \}}\}}$", ACTION, re.M), name


@needs_action
def test_action_summary_comes_from_outside_the_checkout_and_cannot_fail_the_gate():
    script = _run_blocks(ACTION)[0]
    assert 'mktemp -d "${RUNNER_TEMP:-/tmp}/bulwark-summary.XXXXXX"' in script
    assert "/workspace/bulwark-summary" not in script
    append = [l for l in script.splitlines() if "GITHUB_STEP_SUMMARY" in l]
    assert len(append) == 1 and append[0].rstrip().endswith("|| true")
    # One guarded append serves both files: the scan verdict, then AI advice.
    assert "for NAME in verdict.md summary.md; do" in script
    assert '[ -f "$SUMMARY_DIR/$NAME" ] && [ ! -L "$SUMMARY_DIR/$NAME" ]' in script
    assert "--markdown /bulwark-summary/verdict.md" in script
    # The exit code is recorded before the summary is touched.
    assert script.index('echo "exit_code=$CODE"') < script.index("GITHUB_STEP_SUMMARY")
