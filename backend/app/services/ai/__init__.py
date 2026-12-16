"""
AI assist — optional, advisory LLM features layered on top of scan results.

Design rules that every module in this package follows:

  * Off by default. Nothing here contacts Anthropic unless ANTHROPIC_API_KEY is
    set AND BULWARK_AI_ENABLED is true. The `anthropic` package is imported
    lazily, so the app starts and scans normally without it installed.
  * The scanner is the source of truth. AI output is an annotation stored
    beside findings; no code in this package writes to a finding.
  * Scan output is attacker-controlled. It is redacted, size-capped, placed in
    a delimited data block in the user turn, and the model is given no tools.
  * Model output is untrusted. It is schema-constrained, re-validated against
    the real finding ids, length-bounded, stored as plain data and never
    rendered as HTML or markup.
"""

AI_DISCLAIMER = (
    "AI-generated advice. This is not a scanner result: verify before acting. "
    "Scanner findings and their severities are unchanged."
)
