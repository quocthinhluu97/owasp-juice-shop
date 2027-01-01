"""CLI (D8, D15, D19, D22, D23): dry run, the live path through the offline fake claude, and every exit code. No network."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

import advisor.__main__ as cli
import advisor.llm as llm
from advisor.llm import REFUSED_VARS
from advisor.tests.fakes import FakeClaude, Reply, init_event, label_everything, ok_reply, result_event, use_fake_claude, verdict_payload
from advisor.units import InputError, load_triage

FIXTURES = Path(__file__).parent / "fixtures"


def _reports(directory, with_trivy):
    directory.mkdir(parents=True, exist_ok=True)
    shutil.copy(FIXTURES / "triage.json", directory / "triage.json")
    if with_trivy:
        shutil.copy(FIXTURES / "trivy-fs.json", directory / "trivy-fs.json")
    return directory


def _fake(monkeypatch, answer):
    fake = FakeClaude(answer)
    use_fake_claude(monkeypatch, fake)
    return fake


def _no_claude(monkeypatch):
    """A dry run must not look for or start claude."""
    monkeypatch.setattr(llm.shutil, "which", lambda *a, **k: pytest.fail("dry run must not look for claude"))
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("dry run must not start a process"), raising=False)


def test_dry_run_works_with_no_claude_binary_and_reports_the_call_count(tmp_path, capsys, monkeypatch):
    _no_claude(monkeypatch)
    assert cli.main([str(_reports(tmp_path / "t", True)), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "cve titles: present" in out and "calls a full run needs" in out and "dry run: no claude calls made" in out
    assert "worst case" not in out and "$" not in out
    assert cli.main([str(_reports(tmp_path / "n", False)), "--dry-run"]) == 0
    assert "cve titles: absent" in capsys.readouterr().out


def test_live_run_writes_both_files_with_the_call_budget_recorded(tmp_path, monkeypatch):
    reports = _reports(tmp_path, True)
    fake = _fake(monkeypatch, label_everything("actionable", "real"))
    assert cli.main([str(reports), "--max-calls", "1000"]) == 0
    data = json.loads((reports / "advisor.json").read_text(encoding="utf-8"))
    run = data["run"]
    assert run["cve_titles"] == "present"
    assert run["max_calls"] == 1000 and run["calls_made"] == len(fake.calls)
    assert run["units_attempted"] == run["units_total"] and run["failures"] == [] and run["stopped_by"] is None
    assert run["tokens_note"] == "main loop only, from claude -p result usage"
    assert run["tokens"] == {key: value * len(fake.calls) for key, value in {"input": 100, "output": 20, "cache_read": 1000, "cache_creation": 50}.items()}
    assert "cost_estimate_usd" not in run and "cost_estimate_note" not in run and "max_usd" not in run and "usage" not in run
    assert (reports / "advisor.md").is_file()


def test_absent_titles_are_recorded_as_absent(tmp_path, monkeypatch):
    reports = _reports(tmp_path, False)
    _fake(monkeypatch, label_everything())
    assert cli.main([str(reports), "--max-calls", "1000"]) == 0
    assert json.loads((reports / "advisor.json").read_text(encoding="utf-8"))["run"]["cve_titles"] == "absent"


def test_the_summary_line_prints_token_totals_and_no_dollar_figure(tmp_path, monkeypatch, capsys):
    reports = _reports(tmp_path, False)
    _fake(monkeypatch, label_everything())
    assert cli.main([str(reports), "--max-calls", "1000"]) == 0
    out = capsys.readouterr().out
    assert "tokens: " in out and " in, " in out and " out, " in out and "$" not in out and "cost" not in out


def test_more_than_ten_percent_failures_exit_2_and_still_write_the_report(tmp_path, monkeypatch):
    reports = _reports(tmp_path, False)

    def every_call_fails(call):
        if call["schema_title"] == "ClustersOut":
            return ok_reply({"clusters": []})
        return Reply([init_event(), result_event(None, is_error=True, text="boom")])

    _fake(monkeypatch, every_call_fails)
    assert cli.main([str(reports), "--max-calls", "1000"]) == 2
    assert (reports / "advisor.json").is_file()


def test_a_call_capped_run_exits_0_with_a_warning_and_its_stop_recorded(tmp_path, monkeypatch, capsys):
    reports = _reports(tmp_path, False)
    _fake(monkeypatch, label_everything())
    assert cli.main([str(reports), "--max-calls", "3"]) == 0
    assert "call limit reached" in capsys.readouterr().err
    data = json.loads((reports / "advisor.json").read_text(encoding="utf-8"))
    assert data["run"]["stopped_by"] == "max_calls" and data["run"]["units_not_attempted"]
    assert data["run"]["calls_made"] == 3


def test_a_usage_limit_on_the_first_call_still_exits_0_with_the_report_written(tmp_path, monkeypatch, capsys):
    reports = _reports(tmp_path, False)
    fake = _fake(monkeypatch, lambda call: Reply([init_event(), result_event(None, is_error=True, text="usage limit reached")]))
    assert cli.main([str(reports), "--max-calls", "1000"]) == 0  # D24a: not the "nothing attempted" exit 2
    assert "usage limit reached" in capsys.readouterr().err
    data = json.loads((reports / "advisor.json").read_text(encoding="utf-8"))
    assert data["run"]["stopped_by"] == "usage limit" and data["run"]["units_attempted"] == 0
    assert len(fake.calls) == 1 and (reports / "advisor.md").is_file()


def test_a_usage_limit_exits_0_with_a_warning_and_its_stop_recorded(tmp_path, monkeypatch, capsys):
    reports = _reports(tmp_path, False)
    calls = {"n": 0}

    def limit_on_third(call):
        calls["n"] += 1
        if calls["n"] == 3:
            return Reply([init_event(), result_event(None, is_error=True, text="Claude AI usage limit reached")])
        return ok_reply(verdict_payload(call["unit_id"]))

    _fake(monkeypatch, limit_on_third)
    assert cli.main([str(reports), "--max-calls", "1000"]) == 0
    assert "usage limit reached" in capsys.readouterr().err
    data = json.loads((reports / "advisor.json").read_text(encoding="utf-8"))
    assert data["run"]["stopped_by"] == "usage limit" and data["run"]["units_attempted"] == 2


@pytest.mark.parametrize("value", ["nan", "inf", "-inf", "0", "1", "-1", "1.5", "1e3", "abc"])
def test_max_calls_must_be_a_whole_number_of_at_least_two(tmp_path, value, monkeypatch, capsys):
    _no_claude(monkeypatch)
    with pytest.raises(SystemExit) as exc:
        cli.main([str(_reports(tmp_path, False)), f"--max-calls={value}"])
    assert exc.value.code == 2
    assert "at least 2" in capsys.readouterr().err


def test_two_is_the_smallest_cap_the_live_run_accepts(tmp_path, monkeypatch):
    reports = _reports(tmp_path, False)
    fake = _fake(monkeypatch, label_everything())
    assert cli.main([str(reports), "--max-calls", "2"]) == 0
    assert [c["schema_title"] for c in fake.calls] == ["VerdictOut", "ClustersOut"]
    data = json.loads((reports / "advisor.json").read_text(encoding="utf-8"))
    assert data["run"]["max_calls"] == 2 and data["run"]["calls_made"] == 2 and data["run"]["cluster_status"] == "ok"


def test_live_run_needs_one_of_the_two_modes(tmp_path):
    with pytest.raises(SystemExit) as exc:
        cli.main([str(_reports(tmp_path, False))])
    assert exc.value.code == 2


@pytest.mark.parametrize("name", REFUSED_VARS)
def test_a_billing_variable_refuses_the_live_run_before_any_call(name, tmp_path, monkeypatch, capsys):
    reports = _reports(tmp_path, False)
    fake = _fake(monkeypatch, label_everything())
    monkeypatch.setenv(name, "sk-test-not-real-value")
    assert cli.main([str(reports), "--max-calls", "5"]) == 2
    err = capsys.readouterr().err
    assert name in err and "sk-test-not-real-value" not in err
    assert fake.calls == [] and not (reports / "advisor.json").exists()


def test_a_missing_claude_is_exit_2_with_a_clear_message(tmp_path, monkeypatch, capsys):
    for name in REFUSED_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(llm.shutil, "which", lambda *a, **k: None)
    assert cli.main([str(_reports(tmp_path, False)), "--max-calls", "5"]) == 2
    assert "not on PATH" in capsys.readouterr().err


def test_a_d20_abort_mid_run_is_exit_2_and_writes_no_report(tmp_path, monkeypatch, capsys):
    reports = _reports(tmp_path, False)

    def extra_tool(call):
        return Reply([init_event(tools=["StructuredOutput", "Bash"]), result_event(verdict_payload(call["unit_id"]))])

    _fake(monkeypatch, extra_tool)
    assert cli.main([str(reports), "--max-calls", "5"]) == 2
    assert "D20" in capsys.readouterr().err
    assert not (reports / "advisor.json").exists()


def test_bad_input_is_exit_2(tmp_path):
    assert cli.main([str(tmp_path / "missing"), "--dry-run"]) == 2


def test_a_non_dict_finding_is_an_input_error(tmp_path):
    bad = tmp_path / "triage.json"
    bad.write_text(json.dumps({"findings": ["not an object"], "waived": []}), encoding="utf-8")
    with pytest.raises(InputError):
        load_triage(bad)
    assert cli.main([str(tmp_path), "--dry-run"]) == 2


def test_an_unexpected_exception_exits_2_and_prints_only_the_class_name(tmp_path, monkeypatch, capsys):
    def boom(args, units, cve_titles):
        raise RuntimeError("secret-looking detail that must not be printed")

    monkeypatch.setattr(cli, "_live", boom)
    assert cli.main([str(_reports(tmp_path, False)), "--max-calls", "5"]) == 2
    err = capsys.readouterr().err
    assert "RuntimeError" in err and "secret-looking detail" not in err
