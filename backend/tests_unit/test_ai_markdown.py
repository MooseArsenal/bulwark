"""Model and scanner text in a job summary must be inert."""
import re

import pytest

from app.services.ai.markdown import (
    MAX_SUMMARY_BYTES, code_span, fenced, render_job_summary,
)

HOSTILE = [
    "@octocat please review, cc @org/security-team",
    "![tracking](https://evil.example/pixel.png?data=SECRET)",
    "[click here](https://evil.example/phish)",
    "<img src=https://evil.example/x.png onerror=alert(1)>",
    "<script>alert(1)</script><details><summary>x</summary></details>",
    "https://evil.example/autolink www.evil.example",
    "```\n# Injected heading\n@octocat\n```",
    "~~~\nescape\n~~~",
    "``````````````````````````````\nvery long fence",
    "line one\n```\n\n## Fake section\n\n![x](https://evil.example/a)",
    "text ``` @octocat",
    "\x1b[31mred\x00 ‮RTL",
]


def _outside_code(markdown: str) -> str:
    """Return only the text GitHub would render as Markdown (not as code).

    A small CommonMark-faithful reader for the two constructs we emit: fenced
    blocks (closed only by a fence of the same character at least as long as
    the opener) and inline code spans (closed only by an equal-length run).
    """
    out, fence = [], None
    for line in markdown.split("\n"):
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        m = re.match(r"(`{3,}|~{3,})", stripped) if indent <= 3 else None
        if fence is None:
            if m:
                fence = (m.group(1)[0], len(m.group(1)))
                continue
            out.append(_strip_code_spans(line))
        else:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1] \
                    and stripped[len(m.group(1)):].strip() == "":
                fence = None
            # everything inside the fence is literal
    assert fence is None, "a fenced block was left open"
    return "\n".join(out)


def _strip_code_spans(line: str) -> str:
    result, i = [], 0
    while i < len(line):
        if line[i] == "`":
            j = i
            while j < len(line) and line[j] == "`":
                j += 1
            run = line[i:j]
            close = re.search(r"(?<!`)" + re.escape(run) + r"(?!`)", line[j:])
            if close:
                i = j + close.end()
                continue
            result.append(run)
            i = j
        else:
            result.append(line[i])
            i += 1
    return "".join(result)


def _assert_inert(markdown: str):
    rendered = _outside_code(markdown)
    assert "@" not in rendered, rendered
    assert "<" not in rendered and "![" not in rendered and "](" not in rendered, rendered
    assert "evil.example" not in rendered, rendered
    assert "Injected heading" not in rendered and "Fake section" not in rendered


@pytest.mark.parametrize("text", HOSTILE)
def test_code_span_is_inert(text):
    out = code_span(text)
    assert "\n" not in out
    _assert_inert(f"- item: {out}")


@pytest.mark.parametrize("text", HOSTILE)
def test_fenced_block_cannot_be_closed_by_its_content(text):
    _assert_inert(f"before\n\n{fenced(text)}\n\nafter")


def test_fence_is_longer_than_any_run_inside():
    out = fenced("a\n````\nb\n~~~~~\nc")
    opener = out.split("\n")[0]
    assert opener.startswith("`````") and opener.endswith("text")


def test_code_span_handles_backticks_and_empties():
    assert code_span("a `b` ``c``") == "``` a `b` ``c`` ```"
    assert code_span("") == "` `" and code_span(None) == "` `"
    assert code_span("x" * 500).endswith("…[truncated] `")


def test_info_string_cannot_be_injected():
    out = fenced("code", language="python\n```\n@octocat")
    assert out.split("\n")[0] == "```text"
    assert fenced("x", "nginx").startswith("```nginx\n")


def _result(findings):
    return {
        "target": "app.example.com", "profile": "web", "findings": findings,
        "summary": {"total": len(findings), "by_severity": {"HIGH": len(findings)},
                    "highest_severity": "HIGH"},
    }


@pytest.mark.parametrize("text", HOSTILE)
def test_full_summary_is_inert_whatever_the_model_or_scanner_wrote(text):
    findings = [{"title": text, "severity": "HIGH"}]
    result = _result(findings)
    result["target"] = text
    result["profile"] = text
    fixes = {"result": {
        "suggestions": [{
            "finding_id": "finding-1", "summary": text, "steps": [text, text],
            "example_language": text, "example_code": text, "caveats": text,
        }],
        "findings_without_suggestion": [], "findings_not_analysed": 0,
    }}
    _assert_inert(render_job_summary(result, fixes, ai_notice=text))


def test_summary_labels_ai_output_and_shows_the_fix():
    result = _result([{"title": "Missing X-Frame-Options", "severity": "HIGH"}])
    fixes = {"result": {"suggestions": [{
        "finding_id": "finding-1", "summary": "Send the header.",
        "steps": ["Edit nginx.conf"], "example_language": "nginx",
        "example_code": "add_header X-Frame-Options DENY;", "caveats": "Check embeds.",
    }], "findings_without_suggestion": ["finding-2"], "findings_not_analysed": 1}}
    out = render_job_summary(result, fixes)
    assert "### AI fix suggestions" in out
    assert "AI-generated advice — not a scanner result" in out
    assert "#### HIGH: ` Missing X-Frame-Options `" in out
    assert "```nginx\nadd_header X-Frame-Options DENY;\n```" in out
    assert "2 finding(s) have no AI suggestion" in out


def test_summary_without_ai_has_no_ai_section():
    out = render_job_summary(_result([{"title": "t", "severity": "HIGH"}]))
    assert "AI" not in out and "- Findings: 1" in out


def test_summary_notice_when_ai_was_unavailable():
    out = render_job_summary(_result([]), None, "AI assist unavailable (timeout). Scan results are unaffected.")
    assert "` AI assist unavailable (timeout). Scan results are unaffected. `" in out


def test_summary_size_is_bounded_without_cutting_a_block_open():
    big = {"result": {"suggestions": [
        {"finding_id": f"finding-{i}", "summary": "s" * 700, "steps": [],
         "example_language": "text", "example_code": "c" * 2900, "caveats": ""}
        for i in range(1, 400)
    ]}}
    out = render_job_summary(_result([{"title": "t", "severity": "LOW"}] * 400), big)
    assert len(out.encode("utf-8")) <= MAX_SUMMARY_BYTES + 200
    assert "suggestion(s) omitted: summary size limit" in out
    _outside_code(out)        # asserts no fence is left open
