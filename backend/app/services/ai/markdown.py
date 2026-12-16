"""
Safe Markdown for the CI job summary.

A job summary is rendered as GitHub-flavoured Markdown. Two kinds of text in
it are not ours: scanner output (controlled by the scanned site) and model
output (steerable by the scanned site). Rendered naively, either could ping
users with @-mentions, embed an image whose URL leaks data to a third party,
plant a convincing link, or inject HTML.

So no untrusted text is ever emitted as Markdown prose. Every piece goes into
a code construct, where GitHub renders characters literally — no mentions, no
autolinks, no images, no HTML:

  * short values  -> an inline code span (code_span)
  * longer text   -> a fenced block (fenced)

The one way out of a code construct is its own delimiter, so both helpers
size the delimiter to be longer than any backtick or tilde run in the content.
"""
import re

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Unicode line/paragraph separators and bidi/zero-width controls: they can end
# a line in some renderers or visually reorder text.
_UNICODE_TRICKS = re.compile(
    "[\u0085  ​-‏‪-‮⁠-⁩﻿]"
)
_BACKTICK_RUN = re.compile(r"`+")
_FENCE_RUN = re.compile(r"[`~]+")
_INFO_STRING = re.compile(r"^[a-z0-9+#.\-]{1,20}$")

_MAX_DELIMITER_RUN = 8

# GitHub rejects a step summary over 1 MiB; stay far below it.
MAX_SUMMARY_BYTES = 200_000


def _clean(text) -> str:
    text = "" if text is None else str(text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _CONTROL_CHARS.sub("", text)
    return _UNICODE_TRICKS.sub("", text)


def code_span(text, max_chars: int = 200) -> str:
    """Render `text` as a single-line inline code span."""
    cleaned = " ".join(_clean(text).split())
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars].rstrip() + " …[truncated]"
    if not cleaned:
        return "` `"
    cleaned = _BACKTICK_RUN.sub(lambda m: m.group(0)[:_MAX_DELIMITER_RUN], cleaned)
    longest = max((len(run) for run in _BACKTICK_RUN.findall(cleaned)), default=0)
    ticks = "`" * (longest + 1)
    # The padding spaces keep a leading/trailing backtick in the content from
    # merging with the delimiter.
    return f"{ticks} {cleaned} {ticks}"


def fenced(text, language: str = "text", max_chars: int = 4000) -> str:
    """Render `text` as a fenced code block that its content cannot close."""
    cleaned = _clean(text).strip("\n")
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars].rstrip() + "\n…[truncated]"
    # Nothing legitimate needs a long run of fence characters; collapsing
    # them keeps the enclosing fence short however hostile the content.
    cleaned = _FENCE_RUN.sub(lambda m: m.group(0)[:_MAX_DELIMITER_RUN], cleaned)
    longest = max((len(run) for run in _FENCE_RUN.findall(cleaned)), default=0)
    fence = "`" * max(3, longest + 1)
    info = language if isinstance(language, str) and _INFO_STRING.match(language) else "text"
    return f"{fence}{info}\n{cleaned}\n{fence}"


def _numbered(items) -> str:
    return "\n".join(f"{i}. {item}" for i, item in enumerate(items, start=1))


def render_job_summary(result: dict, ai_fixes: dict | None = None,
                       ai_notice: str | None = None) -> str:
    """Build the Markdown job summary for one CLI scan.

    `result` is the scan result; `ai_fixes` is the fix-suggestion annotation
    (or None); `ai_notice` is a one-line status shown when AI assist was
    requested but produced nothing.
    """
    summary = result.get("summary") or {}
    by_severity = summary.get("by_severity") or {}
    findings = result.get("findings") or []

    lines = [
        "## Bulwark scan",
        "",
        f"- Target: {code_span(result.get('target'))}",
        f"- Profile: {code_span(result.get('profile'))}",
        f"- Findings: {int(summary.get('total') or 0)}",
    ]
    counts = [
        f"{int(by_severity.get(sev) or 0)} {sev.lower()}"
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        if by_severity.get(sev)
    ]
    if counts:
        lines.append(f"- By severity: {', '.join(counts)}")

    if ai_fixes or ai_notice:
        lines += ["", "### AI fix suggestions", ""]
    if ai_notice:
        lines.append(code_span(ai_notice, 300))
    if ai_fixes:
        payload = ai_fixes.get("result") or {}
        # CLI findings carry no id; suggestions then refer to them by position.
        by_id = {
            str(f.get("id") or f"finding-{i}"): f for i, f in enumerate(findings, start=1)
        }
        lines += [
            "> AI-generated advice — not a scanner result. Verify before applying. "
            "Scanner findings, severities and the gate decision are unchanged.",
            "",
        ]
        suggestions = payload.get("suggestions") or []
        used = len("\n".join(lines).encode("utf-8"))
        shown = 0
        for s in suggestions:
            block = _suggestion_block(s, by_id.get(str(s.get("finding_id")), {}))
            size = len(block.encode("utf-8")) + 1
            # Whole suggestions or none: a block is never cut part-way, so a
            # size limit can never leave a code fence open.
            if used + size > MAX_SUMMARY_BYTES:
                break
            lines.append(block)
            used += size
            shown += 1
        if shown < len(suggestions):
            lines.append(
                f"_[{len(suggestions) - shown} suggestion(s) omitted: summary size limit]_"
            )
        skipped = len(payload.get("findings_without_suggestion") or []) + int(
            payload.get("findings_not_analysed") or 0
        )
        if skipped:
            lines.append(f"_{skipped} finding(s) have no AI suggestion._")

    return "\n".join(lines).rstrip() + "\n"


def _suggestion_block(s: dict, finding: dict) -> str:
    severity = str(finding.get("severity") or "INFO").upper()
    if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        severity = "INFO"
    lines = [
        f"#### {severity}: {code_span(finding.get('title') or 'Finding', 160)}",
        "",
        fenced(s.get("summary"), "text", 800),
        "",
    ]
    steps = [code_span(step, 400) for step in (s.get("steps") or [])[:8]]
    if steps:
        lines += [_numbered(steps), ""]
    if s.get("example_code"):
        lines += [fenced(s.get("example_code"), s.get("example_language") or "text", 3000), ""]
    if s.get("caveats"):
        lines += ["Caveats:", "", fenced(s.get("caveats"), "text", 800), ""]
    return "\n".join(lines)
