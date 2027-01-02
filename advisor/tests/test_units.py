"""Units (D6, D11, D12) on a trimmed real triage.json. Fingerprints and waiver data must not reach payloads."""

import json
from pathlib import Path

import pytest

from advisor.units import InputError, build_units, load_triage, split_package

FIXTURES = Path(__file__).parent / "fixtures"
APP = Path(__file__).parent / "no-app-here"  # code context is tested in test_context.py


@pytest.fixture
def triage():
    return load_triage(FIXTURES / "triage.json")


@pytest.fixture
def units(triage):
    return build_units(triage, APP)


def _by_tool(units, tool):
    return [u for u in units if u.tool == tool]


def test_every_finding_lands_in_exactly_one_unit(triage, units):
    members = sum(u.active + u.waived for u in units)
    assert members == len(triage["findings"]) + len(triage["waived"])


def test_unit_ids_are_sequential_and_deterministic(triage, units):
    assert [u.unit_id for u in units] == [f"U{i:03d}" for i in range(1, len(units) + 1)]
    assert [u.payload for u in build_units(triage, APP)] == [u.payload for u in units]


def test_trivy_members_of_one_package_and_source_form_one_unit(units):
    trivy = [u for u in _by_tool(units, "trivy") if u.payload["package"] == "undici"]
    assert len(trivy) == 1
    unit = trivy[0]
    assert unit.payload["version"] == "7.29.0"
    assert unit.payload["sources"] == ["trivy-fs:app/frontend/package-lock.json"]
    assert len(unit.payload["vulnerabilities"]) == 3
    assert unit.active == 3 and unit.waived == 0


def test_waived_and_active_members_share_a_trivy_unit(units):
    trivy = [u for u in _by_tool(units, "trivy") if u.payload["package"] == "base64url"]
    assert len(trivy) == 1
    unit = trivy[0]
    assert unit.active == 1 and unit.waived == 2  # waived members join the group; they are never sent
    assert len(unit.fingerprints) == 3
    assert len(unit.payload["vulnerabilities"]) == 3


def test_waiver_data_and_triage_verdict_never_reach_payloads(units):
    blob = json.dumps([u.payload for u in units])
    for forbidden in ('"verdict"', '"waiver"', '"reason"', '"owner"', '"blocking"', '"expires"'):
        assert forbidden not in blob
    assert "waived" not in blob


def test_fingerprints_stay_local(triage, units):
    blob = json.dumps([u.payload for u in units])
    for finding in triage["findings"]:
        assert finding["fingerprint"] not in blob
    assert all(u.fingerprints for u in units)


def test_gitleaks_payload_is_path_rule_and_line_only(units):
    gitleaks = _by_tool(units, "gitleaks")
    assert gitleaks, "fixture should contain gitleaks findings"
    for unit in gitleaks:
        assert set(unit.payload) == {"tool", "rule_id", "category", "severity", "location"}
        assert unit.payload["location"].count(":") == 1  # path:line, no content


def test_code_tools_carry_a_code_context_key(units):
    for unit in _by_tool(units, "semgrep") + _by_tool(units, "checkov"):
        assert "code_context" in unit.payload
    for unit in _by_tool(units, "zap") + _by_tool(units, "trivy"):
        assert "code_context" not in unit.payload


def test_zap_instances_are_capped_with_a_count(triage):
    finding = next(f for f in triage["findings"] if f["tool"] == "zap")
    finding["instances"] = [f"/p{i} [param=x]" for i in range(25)]
    unit = next(u for u in build_units(triage, APP) if u.tool == "zap" and u.fingerprints == (finding["fingerprint"],))
    assert len(unit.payload["instances"]) == 10
    assert unit.payload["instance_count"] == 25


def test_triage_json_errors_are_input_errors(tmp_path):
    missing = tmp_path / "nope" / "triage.json"
    with pytest.raises(InputError):
        load_triage(missing)
    bad_json = tmp_path / "triage.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(InputError):
        load_triage(bad_json)
    bad_shape = tmp_path / "shape.json"
    bad_shape.write_text(json.dumps({"findings": [], "waived": [{"waiver": {}}]}), encoding="utf-8")
    with pytest.raises(InputError):
        load_triage(bad_shape)
    not_dict = tmp_path / "list.json"
    not_dict.write_text("[]", encoding="utf-8")
    with pytest.raises(InputError):
        load_triage(not_dict)


@pytest.mark.parametrize(
    "location, expected",
    [
        ("undici@7.29.0", ("undici", "7.29.0")),
        ("@angular/core@19.0.0", ("@angular/core", "19.0.0")),
        ("bare-name", ("bare-name", "")),
    ],
)
def test_split_package(location, expected):
    assert split_package(location) == expected
