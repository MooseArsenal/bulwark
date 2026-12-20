"""The Siege Tower adapter: validation, mapping, serialisation, scan context."""
import json

import pytest
from pydantic import ValidationError

from app.services import siege_adapter as sa
from app.services.siege_adapter import InvalidEngagement, PlanRequest

from .conftest import ns


def _req(**kw):
    base = dict(objective="domain_admin", box_type="grey")
    base.update(kw)
    return PlanRequest(**base)


# ── Request bounds (no engine needed) ────────────────────────────

def test_request_rejects_unknown_fields_and_oversized_input():
    with pytest.raises(ValidationError):
        PlanRequest(objective="domain_admin", run_tools=True)
    with pytest.raises(ValidationError):
        PlanRequest(objective="x" * 65)
    with pytest.raises(ValidationError):
        _req(scope_platforms=["web"] * 33)
    with pytest.raises(ValidationError):
        _req(forbidden_technique_ids=["T1190"] * 201)
    with pytest.raises(ValidationError):
        _req(objective_note="n" * 2001)
    with pytest.raises(ValidationError):
        _req(max_plans=50)
    with pytest.raises(ValidationError):
        _req(time_budget_hours=-1)
    with pytest.raises(ValidationError):
        PlanRequest()


# ── Engine missing ───────────────────────────────────────────────

def test_without_engine_everything_reports_unavailable(no_siege_engine):
    assert sa.engine_available() is False
    assert sa.reference_catalog()["engine_available"] is False
    with pytest.raises(sa.EngineUnavailable):
        sa.generate_plans(_req())
    with pytest.raises(sa.EngineUnavailable):
        sa.build_engagement_input(_req())


def test_explicit_path_must_exist_and_contain_the_package(tmp_path):
    assert sa.load_engine({sa.PATH_ENV: str(tmp_path / "missing")}) is None
    assert sa.load_engine({sa.PATH_ENV: str(tmp_path)}) is None      # no package inside
    with pytest.raises(sa.EngineUnavailable):
        sa._path_from_env({sa.PATH_ENV: str(tmp_path)})
    assert sa._path_from_env({}) is None


# ── Mapping against the real engine ──────────────────────────────

def test_maps_request_to_engagement_input(siege_engine):
    inp = sa.build_engagement_input(_req(
        scope_platforms=["web", "active_directory", "web"],
        provided_access=["internal_network"],
        restrictions=["no_phishing", "no_denial_of_service"],
        forbidden_technique_ids=["t1190", "T1558.003"],
        forbidden_tactics=["impact"],
        time_budget_hours=40, allow_evidence_removal=False,
        emulate_adversary="APT29", max_plans=3, objective_note="note",
    ))
    assert inp.objective.value == "domain_admin" and inp.box_type.value == "grey"
    assert [p.value for p in inp.scope_platforms] == ["web", "active_directory"]
    assert inp.provided_access == ["internal_network"]
    assert [r.value for r in inp.restrictions] == ["no_phishing", "no_denial_of_service"]
    assert inp.forbidden_technique_ids == ["T1190", "T1558.003"]
    assert [t.value for t in inp.forbidden_tactics] == ["impact"]
    assert inp.time_budget_hours == 40 and inp.max_plans == 3
    assert inp.emulate_adversary == "APT29" and inp.objective_note == "note"


@pytest.mark.parametrize("kw", [
    {"objective": "world_domination"},
    {"box_type": "plaid"},
    {"scope_platforms": ["web", "mainframe"]},
    {"restrictions": ["no_rules"]},
    {"forbidden_tactics": ["not-a-tactic"]},
    {"provided_access": ["root_everywhere"]},
    {"forbidden_technique_ids": ["T1190; rm -rf /"]},
    {"forbidden_technique_ids": ["1190"]},
    {"emulate_adversary": "APT29<script>"},
])
def test_unknown_values_are_rejected_not_dropped(siege_engine, kw):
    with pytest.raises(InvalidEngagement):
        sa.build_engagement_input(_req(**kw))


def test_plans_are_json_safe_and_deterministic(siege_engine):
    first = sa.generate_plans(_req())
    second = sa.generate_plans(_req())
    assert json.loads(json.dumps(first)) == first          # plain JSON types only
    assert first == second                                  # same RoE, same plans
    result = first["result"]
    assert result["objective"] == "domain_admin"
    assert result["options"], "a grey-box domain-admin engagement has a legal path"
    step = result["options"][0]["steps"][0]
    assert step["technique_id"].startswith("T") and isinstance(step["steps"], list)
    assert first["engine_version"] == sa.ENGINE_VERSION


def test_restrictions_reach_the_engine(siege_engine):
    result = sa.generate_plans(_req(
        objective="initial_foothold", box_type="black", restrictions=["no_phishing"],
    ))["result"]
    assert any("no_phishing" in line for line in result["excluded_by_constraints"])


def test_reference_catalog_lists_engine_vocabulary(siege_engine):
    ref = sa.reference_catalog()
    assert ref["engine_available"] is True and ref["engine_version"]
    assert "domain_admin" in {o["value"] for o in ref["objectives"]}
    assert {"black", "grey", "white"} == {o["value"] for o in ref["box_types"]}
    assert "internal_network" in {c["value"] for c in ref["capabilities"]}
    assert ref["limits"]["max_plans"] == 5
    json.dumps(ref)


def test_adapter_has_no_way_to_execute_anything():
    """The invariant in the module docstring, checked against the code itself."""
    import ast
    import inspect
    from app.routers import siege as siege_router

    forbidden_modules = {"subprocess", "socket", "httpx", "requests", "urllib", "http",
                         "asyncio", "shutil", "ctypes", "multiprocessing", "pty"}
    forbidden_calls = {"eval", "exec", "system", "popen", "Popen", "spawn", "run_tool"}
    for module in (sa, siege_router):
        tree = ast.parse(inspect.getsource(module))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots = {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                roots = {(node.module or "").split(".")[0]}
            else:
                roots = set()
            assert not roots & forbidden_modules, (module.__name__, roots)
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                assert name not in forbidden_calls, (module.__name__, name)


# ── Scan context (pure) ──────────────────────────────────────────

def _findings():
    return [
        ns(id="f1", title="Sensitive path accessible: /.env", severity="CRITICAL",
           source="exposure_scanner", cwe_id="CWE-200", cve_id=None, mitre_technique_id="T1552"),
        ns(id="f2", title="Open port 3306: MySQL", severity=ns(value="HIGH"),
           source="nmap", cwe_id=None, cve_id=None, mitre_technique_id="T1595"),
        ns(id="f3", title="Missing security header: CSP", severity="MEDIUM",
           source="header_scanner", cwe_id="CWE-693", cve_id=None, mitre_technique_id="T1552"),
        ns(id="f4", title="No technique", severity="LOW", source="odd",
           cwe_id=None, cve_id=None, mitre_technique_id="not-an-id"),
    ]


def test_scan_context_summarises_findings():
    ctx = sa.scan_context(ns(id="s1", target="app.example.com"), _findings())
    assert ctx["scan_id"] == "s1" and ctx["target"] == "app.example.com"
    assert ctx["finding_count"] == 4
    assert ctx["by_severity"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 1, "INFO": 0}
    assert [t["technique_id"] for t in ctx["techniques"]] == ["T1552", "T1595"]
    t1552 = ctx["techniques"][0]
    assert t1552["finding_count"] == 2 and t1552["highest_severity"] == "CRITICAL"
    assert ctx["top_findings"][0]["id"] == "f1"            # most severe first
    assert set(ctx["suggested_scope_platforms"]) <= {"web", "network"}
    json.dumps(ctx)


def test_annotate_marks_steps_that_share_a_technique():
    ctx = sa.scan_context(ns(id="s1", target="t"), _findings())
    plan = {"result": {"options": [{"steps": [
        {"technique_id": "T1552.001"}, {"technique_id": "T1595"}, {"technique_id": "T1003"},
    ]}]}}
    out = sa.annotate_with_scan(plan, ctx)
    steps = out["result"]["options"][0]["steps"]
    assert {f["id"] for f in steps[0]["scan_findings"]} == {"f1", "f3"}   # parent technique
    assert [f["id"] for f in steps[1]["scan_findings"]] == ["f2"]
    assert steps[2]["scan_findings"] == []
    assert out["result"]["options"][0]["steps_supported_by_scan"] == 2
    assert out["engine_uses_findings"] is False and "scan_note" in out
    assert out["scan_context"] is ctx
