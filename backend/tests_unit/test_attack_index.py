"""ATT&CK data: the bundled snapshot, the STIX reducer, and the fetch guards."""
import json
import re
from pathlib import Path

import httpx
import pytest

from app.services.threat_intel import attack_index as ai
from app.services.threat_intel.mitre_sync import (
    TACTIC_TO_KILLCHAIN, _snapshot_to_dict, killchain_for, technique_rows,
)

APP_DIR = Path(__file__).resolve().parents[1] / "app"
_ID = re.compile(r"""["'](T\d{4}(?:\.\d{3})?)["']""")


def _hard_coded_ids() -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for path in APP_DIR.rglob("*.py"):
        for tid in _ID.findall(path.read_text(encoding="utf-8")):
            found.setdefault(tid, set()).add(path.relative_to(APP_DIR).as_posix())
    return found


# ── Bundled snapshot and the IDs Bulwark hard-codes ──────────────

def test_snapshot_loads_and_states_its_attack_version():
    index = ai.load_snapshot()
    assert re.match(r"^\d+(\.\d+)*$", index["attack_version"])
    assert len(index["techniques"]) > 500 and len(index["tactics"]) >= 14
    assert ai.snapshot_version() == index["attack_version"]


def test_every_hard_coded_technique_id_is_current():
    """Fails when a scanner maps findings to a revoked/deprecated/unknown ID."""
    techniques = ai.load_snapshot()["techniques"]
    ids = _hard_coded_ids()
    assert len(ids) >= 10, "expected to find the scanners' technique mappings"
    problems = []
    for tid, files in sorted(ids.items()):
        entry = techniques.get(tid)
        if entry is None:
            problems.append(f"{tid} is not in ATT&CK ({sorted(files)})")
        elif entry.get("revoked"):
            problems.append(f"{tid} is revoked; use {entry.get('revoked_by')} ({sorted(files)})")
        elif entry.get("deprecated"):
            problems.append(f"{tid} is deprecated ({sorted(files)})")
    assert not problems, "\n".join(problems)


def test_kill_chain_table_covers_exactly_the_current_tactics():
    current = {t["shortname"] for t in ai.load_snapshot()["tactics"]}
    assert current - set(TACTIC_TO_KILLCHAIN) == set()
    assert set(TACTIC_TO_KILLCHAIN) - current == set()       # no retired tactic in the live table
    assert killchain_for(["stealth"]) == "exploitation"
    assert killchain_for(["defense-evasion"]) == "exploitation"   # rows synced before the split
    assert killchain_for([]) == "reconnaissance"


def test_no_retired_tactic_name_is_hard_coded_for_display():
    for path in APP_DIR.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "Defense Evasion\"" not in text and "'Defense Evasion'" not in text, path


def test_snapshot_lookup_and_resolution_of_revoked_ids():
    t = _snapshot_to_dict("T1190")
    assert t["name"] == "Exploit Public-Facing Application"
    assert t["tactic"] == "Initial Access" and t["killchain_phase"] == "delivery"
    assert t["revoked"] is False and t["attack_version"] == ai.snapshot_version()
    assert _snapshot_to_dict("T9999") is None
    revoked = next(tid for tid, v in ai.load_snapshot()["techniques"].items()
                   if v.get("revoked") and v.get("revoked_by"))
    current = ai.resolve(revoked)
    assert current != revoked and not ai.load_snapshot()["techniques"][current].get("revoked")
    assert ai.resolve("T1190") == "T1190" and ai.resolve("T9999") is None


# ── Reducer ──────────────────────────────────────────────────────

def _ref(ext):
    return [{"source_name": "mitre-attack", "external_id": ext,
             "url": f"https://attack.mitre.org/techniques/{ext}"}]


def _bundle():
    def tech(stix, ext, name, tactic, **kw):
        return {"type": "attack-pattern", "id": stix, "name": name,
                "external_references": _ref(ext), "x_mitre_domains": ["enterprise-attack"],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": tactic}],
                "description": "d", "x_mitre_platforms": ["Linux"], **kw}
    return {"type": "bundle", "spec_version": "2.1", "objects": [
        {"type": "x-mitre-collection", "x_mitre_version": "20.1"},
        {"type": "x-mitre-matrix", "tactic_refs": ["tac-2", "tac-1"]},
        {"type": "x-mitre-tactic", "id": "tac-1", "name": "Stealth",
         "x_mitre_shortname": "stealth", "external_references": _ref("TA0005")},
        {"type": "x-mitre-tactic", "id": "tac-2", "name": "Initial Access",
         "x_mitre_shortname": "initial-access", "external_references": _ref("TA0001")},
        tech("ap-1", "T1190", "Exploit Public-Facing Application", "initial-access"),
        tech("ap-2", "T1009", "Binary Padding", "stealth", revoked=True),
        tech("ap-3", "T1027.001", "Binary Padding (sub)", "stealth"),
        tech("ap-4", "T1064", "Scripting", "stealth", x_mitre_deprecated=True),
        tech("ap-5", "T7000", "Mobile only", "stealth", x_mitre_domains=["mobile-attack"]),
        tech("ap-6", "not-an-id", "Bad", "stealth"),
        {"type": "relationship", "relationship_type": "revoked-by",
         "source_ref": "ap-2", "target_ref": "ap-3"},
        "junk", {"type": "attack-pattern"},
    ]}


def test_reduce_keeps_revoked_and_deprecated_with_replacement():
    index = ai.reduce_bundle(_bundle())
    assert index["attack_version"] == "20.1"
    assert [t["shortname"] for t in index["tactics"]] == ["initial-access", "stealth"]
    assert index["tactics"][1] == {"id": "TA0005", "shortname": "stealth", "name": "Stealth"}
    t = index["techniques"]
    assert set(t) == {"T1190", "T1009", "T1027.001", "T1064"}
    assert t["T1190"] == {"name": "Exploit Public-Facing Application",
                          "tactics": ["initial-access"], "deprecated": False,
                          "revoked": False, "revoked_by": None}
    assert t["T1009"]["revoked"] is True and t["T1009"]["revoked_by"] == "T1027.001"
    assert t["T1064"]["deprecated"] is True and t["T1064"]["revoked"] is False


def test_reduce_rejects_what_is_not_a_bundle():
    for bad in ({}, {"objects": "x"}, [], {"objects": []}):
        with pytest.raises(ValueError):
            ai.reduce_bundle(bad)


def test_rows_for_the_database_carry_flags_and_version():
    rows = {r["technique_id"]: r for r in technique_rows(ai.reduce_bundle(_bundle(), detail=True))}
    assert rows["T1009"]["is_revoked"] is True and rows["T1009"]["revoked_by"] == "T1027.001"
    assert rows["T1009"]["tactic"] == "Stealth" and rows["T1009"]["tactic_ids"] == ["stealth"]
    assert rows["T1064"]["is_deprecated"] is True
    assert rows["T1190"]["attack_version"] == "20.1"
    assert rows["T1190"]["url"] == "https://attack.mitre.org/techniques/T1190"
    assert rows["T1190"]["platforms"] == ["Linux"]


def test_model_stores_revoked_replacement_and_version():
    from app.models import MitreTechnique
    columns = set(MitreTechnique.__table__.columns.keys())
    assert {"is_revoked", "revoked_by", "is_deprecated", "attack_version"} <= columns


# ── Fetch guards ─────────────────────────────────────────────────

def test_source_is_the_suite_bundle_over_https():
    assert ai.BUNDLE_URL == ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
                             "master/enterprise-attack/enterprise-attack.json")
    assert ai.MAX_BUNDLE_BYTES == 120 * 1024 * 1024 and 0 < ai.FETCH_TIMEOUT_SECONDS <= 120


@pytest.mark.parametrize("url", [
    "http://raw.githubusercontent.com/mitre-attack/x.json",
    "https://example.com/enterprise-attack.json",
    "https://raw.githubusercontent.com.evil.test/x.json",
    "https://raw.githubusercontent.com:8443/x.json",
    "https://user:pw@raw.githubusercontent.com/x.json",
    "file:///etc/passwd",
])
def test_only_https_to_the_pinned_host(url):
    with pytest.raises(ValueError):
        ai.check_url(url)


def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_fetch_parses_a_good_response(monkeypatch):
    monkeypatch.delenv(ai.OFFLINE_ENV, raising=False)
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, content=json.dumps(_bundle()).encode())

    async with _client(handler) as client:
        bundle = await ai.fetch_bundle(client=client)
    assert seen == [ai.BUNDLE_URL] and ai.reduce_bundle(bundle)["attack_version"] == "20.1"


async def test_fetch_refuses_redirects_oversize_and_other_hosts(monkeypatch):
    monkeypatch.delenv(ai.OFFLINE_ENV, raising=False)
    calls = []

    def redirect(request):
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://evil.test/bundle.json"})

    async with _client(redirect) as client:
        with pytest.raises(ValueError, match="302"):
            await ai.fetch_bundle(client=client)
    assert calls == [ai.BUNDLE_URL]                       # the redirect was not followed

    async with _client(lambda r: httpx.Response(200, content=b"x" * 5000)) as client:
        with pytest.raises(ValueError, match="larger than expected"):
            await ai.fetch_bundle(client=client, max_bytes=1000)

    async with _client(lambda r: httpx.Response(200, content=b"{}")) as client:
        with pytest.raises(ValueError):
            await ai.fetch_bundle("https://example.com/x.json", client=client)


async def test_offline_switch_disables_fetching(monkeypatch):
    monkeypatch.setenv(ai.OFFLINE_ENV, "1")
    assert ai.offline() is True
    called = []
    async with _client(lambda r: called.append(1) or httpx.Response(200, content=b"{}")) as client:
        with pytest.raises(RuntimeError):
            await ai.fetch_bundle(client=client)
    assert called == []

    from app.services.threat_intel.mitre_sync import sync_mitre_attack
    result = await sync_mitre_attack()                    # touches neither network nor database
    assert result["status"] == "skipped" and result["attack_version"] == ai.snapshot_version()
    monkeypatch.setenv(ai.OFFLINE_ENV, "0")
    assert ai.offline() is False
