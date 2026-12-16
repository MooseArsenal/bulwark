"""
Output schemas the model is constrained to.

These are the wire shapes handed to the API as a strict JSON schema. Verdicts
and confidences are enums, so the model cannot invent a state; there is no
severity field anywhere, so there is no channel through which model output
could restate — let alone change — a scanner severity.

String length bounds are deliberately NOT expressed here: they are enforced in
code after the response arrives (see features._clip), where an overlong value
is clipped with a visible marker instead of failing the whole response.
"""
from typing import Literal

from pydantic import BaseModel, ConfigDict

Verdict = Literal["likely_true_positive", "likely_false_positive", "needs_review"]
Confidence = Literal["low", "medium", "high"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ── Triage ───────────────────────────────────────────────────────

class TriageGroup(_Strict):
    finding_refs: list[str]
    root_cause: str
    impact_note: str
    verdict: Verdict
    verdict_reason: str
    confidence: Confidence


class TriageOutput(_Strict):
    groups: list[TriageGroup]


# ── Fix suggestions ──────────────────────────────────────────────

class FixSuggestion(_Strict):
    finding_ref: str
    summary: str
    steps: list[str]
    example_language: str
    example_code: str
    caveats: str


class FixOutput(_Strict):
    suggestions: list[FixSuggestion]


# ── Scan-diff narrative ──────────────────────────────────────────

class DiffNarrativeOutput(_Strict):
    headline: str
    narrative: str


# ── Authenticated-scan helper ────────────────────────────────────

class AuthProposalOutput(_Strict):
    # "unsupported" is a first-class answer: Bulwark replays one static
    # credential and cannot drive a login form, MFA or a token refresh.
    auth_type: Literal["cookie", "bearer", "header", "unsupported"]
    # Only meaningful for auth_type "header"; empty string otherwise.
    header_name: str
    # Names of the cookies that carry the session, for auth_type "cookie".
    cookie_names: list[str]
    how_to_obtain_value: list[str]
    caveats: list[str]
    explanation: str
    confidence: Confidence
