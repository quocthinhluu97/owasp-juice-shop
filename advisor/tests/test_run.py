"""The advisor run (D13, D15, D23, D24) through the offline fake claude runner. No spend."""

from pathlib import Path

import pytest

from advisor.cluster import cluster_rows
from advisor.llm import Claude, Fatal
from advisor.run import MAX_FAILURE_RATE, cited_ok, run_advisor
from advisor.tests.fakes import DEFAULT_USAGE, FakeClaude, Reply, init_event, label_everything, ok_reply, result_event, verdict_payload
from advisor.units import Unit, build_units, load_triage

FIXTURES = Path(__file__).parent / "fixtures"
APP = Path(__file__).parent / "no-app-here"


def _units():
    return build_units(load_triage(FIXTURES / "triage.json"), APP)


def _claude(answer):
    fake = FakeClaude(answer)
    return Claude("/opt/advisor-test/claude", runner=fake), fake


def _with_cluster_reply(reply, verdicts=None):
    """Verdicts from `verdicts` (default: all actionable); the cluster call gets reply(call)."""
    base = verdicts or label_everything()

    def answer(call):
        if call["schema_title"] == "ClustersOut":
            return reply(call)
        return base(call)

    return answer


def _unit_answer(overrides):
    """Per-unit replies: overrides maps a unit id to a Reply factory; every other unit is actionable."""

    def answer(call):
        if call["schema_title"] == "ClustersOut":
            return ok_reply({"clusters": []})
        if call["unit_id"] in overrides:
            return overrides[call["unit_id"]](call)
        return ok_reply(verdict_payload(call["unit_id"]))

    return answer


def test_happy_path_labels_every_unit_and_keeps_valid_clusters():
    units = _units()
    claude, fake = _claude(label_everything("actionable", "real issue"))
    out = run_advisor(claude, units, max_calls=1000)
    assert set(out.verdicts) == {u.unit_id for u in units}
    assert all(v.label == "actionable" for v in out.verdicts.values())
    assert out.failures == [] and out.attempted == len(units) and out.not_attempted == []
    assert out.cluster_status == "ok" and out.stopped_by is None
    assert [c.member_ids for c in out.clusters] == [("U001",)]  # U999 is not a unit, so it's dropped
    assert len(fake.calls) == len(units) + 1
    assert [c["unit_id"] for c in fake.calls[:-1]] == [u.unit_id for u in units]  # one at a time, in order


def test_the_token_totals_are_the_sum_over_the_verdict_and_cluster_calls():
    units = _units()
    per_call = {"input_tokens": 2, "output_tokens": 3, "cache_read_input_tokens": 5, "cache_creation_input_tokens": 7}
    claude, fake = _claude(label_everything(usage=per_call))
    out = run_advisor(claude, units, max_calls=1000)
    calls = len(units) + 1  # D23b: clustering's call is in the totals too
    assert out.tokens == {"input": 2 * calls, "output": 3 * calls, "cache_read": 5 * calls, "cache_creation": 7 * calls}
    assert out.calls_made == len(units) + 1


def test_a_call_with_no_usage_adds_zero_and_the_other_calls_still_sum():
    units = _units()

    def no_usage(call):
        event = result_event(verdict_payload(call["unit_id"]))
        del event["usage"]
        return Reply([init_event(), event])

    claude, fake = _claude(_unit_answer({units[0].unit_id: no_usage}))
    out = run_advisor(claude, units, max_calls=1000)
    # the first verdict adds nothing; the other len(units) - 1 verdicts and the cluster call add DEFAULT_USAGE each
    assert out.tokens["input"] == DEFAULT_USAGE["input_tokens"] * len(units)
    assert out.tokens["cache_read"] == DEFAULT_USAGE["cache_read_input_tokens"] * len(units)


def test_refusal_and_output_limit_are_unsure_and_not_failures():
    units = _units()
    refused, truncated = units[1].unit_id, units[2].unit_id
    claude, _ = _claude(
        _unit_answer(
            {
                refused: lambda c: Reply([init_event(), result_event(None, stop_reason="refusal", text="I can't help")]),
                truncated: lambda c: Reply([init_event(), result_event(None, stop_reason="max_tokens")]),
            }
        )
    )
    out = run_advisor(claude, units, max_calls=1000)
    assert out.verdicts[refused].label == "unsure" and "refusal" in out.verdicts[refused].reason
    assert out.verdicts[truncated].label == "unsure" and "max_tokens" in out.verdicts[truncated].reason
    assert out.failures == []


def test_turn_limit_stop_is_unsure_with_its_reason():
    units = _units()
    claude, _ = _claude(_unit_answer({units[1].unit_id: lambda c: Reply([init_event(), result_event(None, subtype="error_max_turns", stop_reason="tool_use")])}))
    out = run_advisor(claude, units, max_calls=1000)
    assert out.verdicts[units[1].unit_id].label == "unsure" and "error_max_turns" in out.verdicts[units[1].unit_id].reason


def test_invalid_structured_output_is_a_failure_for_that_unit():
    units = _units()
    bad = units[1].unit_id
    claude, _ = _claude(_unit_answer({bad: lambda c: ok_reply({"unit_id": bad, "label": "maybe", "reason": "x", "cited": ""})}))
    out = run_advisor(claude, units, max_calls=1000)
    assert [(f.unit_id, f.error) for f in out.failures] == [(bad, "invalid structured output")]
    assert bad not in out.verdicts


def test_call_errors_fail_only_their_unit_and_keep_the_error_label():
    units = _units()
    targets = {
        units[1].unit_id: lambda c: Reply([init_event(), result_event(None, is_error=True, text="boom")]),
        units[2].unit_id: lambda c: Reply(timeout=True),
        units[3].unit_id: lambda c: Reply([init_event(), result_event(verdict_payload(c["unit_id"]))], returncode=1),
    }
    claude, _ = _claude(_unit_answer(targets))
    out = run_advisor(claude, units, max_calls=1000)
    assert {f.unit_id: f.error for f in out.failures} == {
        units[1].unit_id: "is_error",
        units[2].unit_id: "timeout",
        units[3].unit_id: "exit code 1",
    }
    assert len(out.verdicts) == len(units) - 3
    assert out.failure_rate == 3 / len(units)


def test_the_max_calls_cap_stops_the_verdicts_and_lists_what_was_not_attempted():
    units = _units()
    claude, fake = _claude(label_everything())
    out = run_advisor(claude, units, max_calls=3)
    assert out.stopped_by == "max_calls"
    assert out.attempted == 2 and len(out.verdicts) == 2  # D23a: one call of the cap is kept for clustering
    assert out.not_attempted == [u.unit_id for u in units[2:]]
    assert out.cluster_status == "ok"  # the kept slot runs the clustering call
    assert out.calls_made == 3 and len(fake.calls) == 3
    assert fake.calls[-1]["schema_title"] == "ClustersOut"


def test_clustering_is_one_call_inside_the_cap():
    units = _units()
    claude, fake = _claude(label_everything())
    out = run_advisor(claude, units, max_calls=len(units) + 1)
    assert out.cluster_status == "ok" and out.stopped_by is None
    assert len(fake.calls) == len(units) + 1


def test_verdicts_stop_one_short_of_the_cap_and_clustering_runs_in_the_last_slot():
    units = _units()
    claude, fake = _claude(label_everything())
    out = run_advisor(claude, units, max_calls=len(units))
    assert out.attempted == len(units) - 1 and out.not_attempted == [units[-1].unit_id]
    assert out.cluster_status == "ok" and out.stopped_by == "max_calls"
    assert len(fake.calls_for("ClustersOut")) == 1
    assert out.calls_made == len(units)


def test_a_two_call_cap_gives_one_verdict_then_the_clustering_call():
    claude, fake = _claude(label_everything())
    out = run_advisor(claude, _units(), max_calls=2)
    assert out.attempted == 1 and len(out.verdicts) == 1
    assert out.cluster_status == "ok" and out.stopped_by == "max_calls"
    assert [c["schema_title"] for c in fake.calls] == ["VerdictOut", "ClustersOut"]
    assert out.calls_made == 2


def test_a_usage_limit_stops_the_run_with_no_retry_and_no_clustering():
    units = _units()
    limited = units[2].unit_id
    claude, fake = _claude(
        _unit_answer({limited: lambda c: Reply([init_event(), result_event(None, is_error=True, text="usage limit reached")])})
    )
    out = run_advisor(claude, units, max_calls=1000)
    assert out.stopped_by == "usage limit"
    assert out.attempted == 2 and len(out.verdicts) == 2
    assert out.not_attempted == [u.unit_id for u in units[2:]]
    assert len(fake.calls) == 3  # no retry of the limited call
    assert out.cluster_status == "not run: usage limit"
    assert fake.calls_for("ClustersOut") == []


def test_the_d20_abort_is_raised_out_of_the_run():
    units = _units()

    def answer(call):
        return Reply([init_event(tools=["StructuredOutput", "Bash"]), result_event(verdict_payload(call["unit_id"]))])

    claude, _ = _claude(answer)
    with pytest.raises(Fatal):
        run_advisor(claude, units, max_calls=1000)


def test_no_labelled_units_means_no_clustering_call():
    units = _units()

    def fail_every_verdict(call):
        assert call["schema_title"] != "ClustersOut", "no clustering call expected"
        return Reply([init_event(), result_event(None, is_error=True, text="x")])

    claude, fake = _claude(fail_every_verdict)
    out = run_advisor(claude, units, max_calls=1000)
    assert out.verdicts == {} and len(out.failures) == len(units)
    assert out.cluster_status == "no labelled units"
    assert out.failure_rate == 1.0
    assert fake.calls_for("ClustersOut") == []


def test_clustering_each_failure_shape_is_recorded_not_raised():
    units = _units()
    cases = {
        "stopped: refusal": lambda c: Reply([init_event(), result_event(None, stop_reason="refusal")]),
        "stopped: max_tokens": lambda c: Reply([init_event(), result_event(None, stop_reason="max_tokens")]),
        "failed: invalid structured output": lambda c: ok_reply({"clusters": "not a list"}),
        "failed: timeout": lambda c: Reply(timeout=True),
        "failed: usage limit": lambda c: Reply([init_event(), result_event(None, is_error=True, text="usage limit reached")]),
    }
    for expected, reply in cases.items():
        claude, _ = _claude(_with_cluster_reply(reply))
        out = run_advisor(claude, units, max_calls=1000)
        assert out.cluster_status == expected, expected
        assert out.clusters == []
        assert out.failures == [] and len(out.verdicts) == len(units)


def test_the_failure_limit_is_ten_percent():
    assert MAX_FAILURE_RATE == 0.10


def test_cited_ok_accepts_only_lines_the_model_was_shown():
    payload = {
        "tool": "semgrep",
        "code_context": {"file": "app/a.ts", "line": 3, "lines": [{"n": 2, "text": "x"}, {"n": 3, "text": "y"}]},
    }
    assert cited_ok(payload, "app/a.ts:3")
    assert cited_ok(payload, "/app/a.ts:2")
    assert not cited_ok(payload, "app/a.ts:40")
    assert not cited_ok(payload, "app/b.ts:3")
    assert not cited_ok({"tool": "semgrep", "code_context": None}, "app/a.ts:3")
    assert not cited_ok(payload, "")


def test_a_cited_line_outside_the_context_is_dropped_from_the_verdict():
    unit = Unit(
        unit_id="U001",
        tool="semgrep",
        fingerprints=("fp:1",),
        active=1,
        waived=0,
        payload={"tool": "semgrep", "code_context": {"file": "app/a.ts", "line": 2, "lines": [{"n": 1, "text": "one"}, {"n": 2, "text": "two"}]}},
    )
    claude, _ = _claude(label_everything("actionable", "real", cited="app/a.ts:99"))
    out = run_advisor(claude, [unit], max_calls=1000)
    assert out.verdicts["U001"].cited == ""


def test_cluster_rows_are_not_affected_by_the_run():
    assert cluster_rows([]) == []
