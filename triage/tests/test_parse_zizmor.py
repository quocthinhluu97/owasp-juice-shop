"""zizmor parser (D9, D16): one Finding per finding, Primary location only, 1-based lines, ignored entries kept."""

import copy
import json
from pathlib import Path

import pytest

from triage.model import ParseError, UnknownSeverityError
from triage.parsers.zizmor import parse_zizmor
from triage.policy import evaluate

FIXTURE = Path(__file__).parent / "fixtures" / "zizmor" / "zizmor.json"


def _raw():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _write(tmp_path, doc):
    p = tmp_path / "zizmor.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def _one(tmp_path, entry):
    return parse_zizmor(_write(tmp_path, [entry]))


def _unpinned():
    return next(e for e in _raw() if e["ident"] == "unpinned-uses")


def _primary(entry):
    return next(loc for loc in entry["locations"] if loc["symbolic"]["kind"] == "Primary")


def test_fixture_gives_one_finding_per_entry():
    findings = parse_zizmor(FIXTURE)
    assert len(findings) == len(_raw()) == 5
    assert sorted(f.rule_id for f in findings) == ["artipacked", "artipacked", "unpinned-uses",
                                                   "unpinned-uses", "unpinned-uses"]


def test_tool_category_and_sources():
    for f in parse_zizmor(FIXTURE):
        assert f.tool == "zizmor" and f.category == "iac"
        assert f.tools == ["zizmor"] and f.sources == ["zizmor"]


def test_fingerprint_uses_ident_repo_relative_file_and_one_based_line():
    by = {f.fingerprint: f for f in parse_zizmor(FIXTURE)}
    # The Primary row of the first unpinned-uses is 28 (0-based), so line 29.
    key = "iac:zizmor:unpinned-uses:.github/workflows/security.yml:29"
    assert key in by
    assert by[key].location == ".github/workflows/security.yml:29"
    assert all(f.fingerprint.startswith("iac:zizmor:") for f in by.values())


def test_severity_map_for_fixture_values():
    by_rule = {}
    for f in parse_zizmor(FIXTURE):
        by_rule.setdefault(f.rule_id, set()).add(f.severity)
    assert by_rule == {"unpinned-uses": {"high"}, "artipacked": {"low"}}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("High", "high"), ("Medium", "medium"), ("Low", "low"), ("Informational", "info")],
)
def test_each_mapped_severity(tmp_path, raw, expected):
    entry = copy.deepcopy(_raw()[0])
    entry["determinations"]["severity"] = raw
    (f,) = _one(tmp_path, entry)
    assert f.severity == expected


@pytest.mark.parametrize("raw", ["Unknown", "high", "CRITICAL", ""])
def test_unmapped_severity_raises(tmp_path, raw):
    entry = copy.deepcopy(_raw()[0])
    entry["determinations"]["severity"] = raw
    with pytest.raises(UnknownSeverityError, match="zizmor"):
        _one(tmp_path, entry)


def test_line_is_row_plus_one(tmp_path):
    entry = copy.deepcopy(_raw()[0])
    _primary(entry)["concrete"]["location"]["start_point"]["row"] = 0
    (f,) = _one(tmp_path, entry)
    assert f.fingerprint.endswith(":.github/workflows/security.yml:1")
    assert f.location == ".github/workflows/security.yml:1"


def test_primary_location_is_used_not_a_hidden_one_before_it(tmp_path):
    entry = copy.deepcopy(_raw()[0])
    primary = _primary(entry)
    hidden = copy.deepcopy(primary)
    hidden["symbolic"]["kind"] = "Hidden"
    hidden["concrete"]["location"]["start_point"]["row"] = 3
    primary["concrete"]["location"]["start_point"]["row"] = 9
    entry["locations"] = [hidden, primary]
    (f,) = _one(tmp_path, entry)
    assert f.location == ".github/workflows/security.yml:10"  # row 9 of the Primary, not row 3 of the Hidden


def test_entry_with_no_primary_location_is_parse_error(tmp_path):
    entry = copy.deepcopy(_raw()[0])
    _primary(entry)["symbolic"]["kind"] = "Hidden"
    with pytest.raises(ParseError, match="exactly one Primary"):
        _one(tmp_path, entry)


def test_entry_with_two_primary_locations_is_parse_error(tmp_path):
    entry = copy.deepcopy(_raw()[0])
    entry["locations"].append(copy.deepcopy(_primary(entry)))
    with pytest.raises(ParseError, match="exactly one Primary"):
        _one(tmp_path, entry)


def test_primary_without_local_path_is_parse_error(tmp_path):
    entry = copy.deepcopy(_raw()[0])
    _primary(entry)["symbolic"]["key"] = {"Remote": {"url": "https://example.invalid/x.yml"}}
    with pytest.raises(ParseError, match="verbatim_path"):
        _one(tmp_path, entry)


@pytest.mark.parametrize(
    ("container_path", "expected"),
    [
        ("/repo/.github/workflows/security.yml", ".github/workflows/security.yml"),
        (".github/workflows/security.yml", ".github/workflows/security.yml"),
    ],
)
def test_path_is_normalised_to_repo_relative(tmp_path, container_path, expected):
    entry = copy.deepcopy(_unpinned())
    _primary(entry)["symbolic"]["key"]["Local"]["verbatim_path"] = container_path
    (f,) = _one(tmp_path, entry)
    assert f.location == f"{expected}:29"
    assert f.fingerprint == f"iac:zizmor:unpinned-uses:{expected}:29"


def test_path_outside_repo_workflows_is_parse_error_not_guessed(tmp_path):
    entry = copy.deepcopy(_raw()[0])
    _primary(entry)["symbolic"]["key"]["Local"]["verbatim_path"] = "/somewhere/else/security.yml"
    with pytest.raises(ParseError, match="unexpected zizmor path"):
        _one(tmp_path, entry)


def test_ignored_entry_is_a_normal_finding_and_rule7_still_blocks(tmp_path):
    # D16: zizmor's own ignore is not an exception here. The entry is parsed like any other, and rule 7
    # blocks it because its ident is listed. Only triage/waivers.yaml can let it through.
    ignored = copy.deepcopy(_unpinned())
    ignored["ignored"] = True
    (f,) = parse_zizmor(_write(tmp_path, [ignored]))
    assert f.rule_id == "unpinned-uses" and f.fingerprint == "iac:zizmor:unpinned-uses:.github/workflows/security.yml:29"
    ((_, verdict),) = evaluate([f], {})
    assert verdict.blocking and verdict.rule == "rule 7"


def test_ignored_false_is_kept(tmp_path):
    entry = copy.deepcopy(_raw()[0])
    entry["ignored"] = False
    assert len(_one(tmp_path, entry)) == 1


def test_empty_array_is_zero_findings(tmp_path):
    assert parse_zizmor(_write(tmp_path, [])) == []


def test_not_an_array_is_parse_error(tmp_path):
    with pytest.raises(ParseError, match="JSON array"):
        parse_zizmor(_write(tmp_path, {"findings": []}))


def test_entry_without_determinations_is_parse_error(tmp_path):
    entry = copy.deepcopy(_raw()[0])
    del entry["determinations"]
    with pytest.raises(ParseError, match="determinations"):
        _one(tmp_path, entry)


def test_missing_file_is_parse_error(tmp_path):
    with pytest.raises(ParseError):
        parse_zizmor(tmp_path / "missing.json")
