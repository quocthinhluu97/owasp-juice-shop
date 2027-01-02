"""Eval (S7, D28, D29) on a toy set: agreement and kappa, the per-label table, unlabeled counts, adjudication, the join check, malformed labels, and the readable blocks."""

import json
from pathlib import Path

import pytest

from advisor.eval.__main__ import main as eval_main
from advisor.eval.score import Gold, LabelError, check_join, kappa_band, load_labels, predicted_labels, render, render_details, render_missed, score


def _gold():
    return [
        Gold("fp:a", "actionable", "t"),
        Gold("fp:b", "actionable", "t"),
        Gold("fp:c", "false-positive", "t"),
        Gold("fp:d", "deliberate-or-accepted", "t"),
        Gold("fp:e", "not-reachable", "t"),
    ]


def test_metrics_on_a_toy_set():
    predicted = {"fp:a": "actionable", "fp:b": "unsure", "fp:c": "false-positive", "fp:d": "actionable", "fp:e": "not-reachable"}
    result = score(_gold(), predicted)
    assert result.scored == 5 and result.unpredicted == []
    assert result.confusion["actionable"] == {"actionable": 1, "unsure": 1}
    assert result.agreed == 3  # fp:a, fp:c, fp:e
    assert result.kappa == pytest.approx(9 / 19)  # n=5, agreed=3, chance S = 2*2 (act) + 1*1 (fp) + 1*1 (nr) = 6
    assert result.both["actionable"] == 1 and result.you["actionable"] == 2 and result.advisor["actionable"] == 2
    assert result.both["unsure"] == 0 and result.you["unsure"] == 0 and result.advisor["unsure"] == 1


def test_actionable_missed_lists_gold_actionable_predicted_otherwise():
    predicted = {"fp:a": "actionable", "fp:b": "not-reachable", "fp:c": "actionable", "fp:d": "unsure", "fp:e": "unsure"}
    result = score(_gold(), predicted)
    assert result.actionable_missed == ["fp:b"]  # fp:c is a false-positive gold, not an actionable miss


def test_unpredicted_labels_are_counted_not_scored():
    result = score(_gold(), {"fp:a": "actionable"})
    assert result.scored == 1
    assert sorted(result.unpredicted) == ["fp:b", "fp:c", "fp:d", "fp:e"]


def test_load_labels_accepts_a_good_file(tmp_path):
    path = tmp_path / "labels.yaml"
    path.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n', encoding="utf-8")
    assert load_labels(path) == [Gold("fp:a", "actionable", "x")]


@pytest.mark.parametrize(
    "body",
    [
        "labels: nope\n",
        'labels:\n  - fingerprint: "fp:a"\n    label: fine\n    source: "x"\n',
        'labels:\n  - fingerprint: "fp:a"\n    label: actionable\n',
        'labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n  - fingerprint: "fp:a"\n    label: unsure\n    source: "y"\n',
        ": : not yaml [",
    ],
)
def test_malformed_labels_are_errors(tmp_path, body):
    path = tmp_path / "labels.yaml"
    path.write_text(body, encoding="utf-8")
    with pytest.raises(LabelError):
        load_labels(path)


def test_check_join_reports_missing_fingerprints():
    assert check_join(_gold(), {"fp:a", "fp:b", "fp:c", "fp:d"}) == ["fp:e"]


def test_render_has_confusion_and_metrics():
    text = render(score(_gold(), {"fp:a": "actionable", "fp:b": "actionable"}))
    assert "you said actionable, advisor didn't: 0" in text and "Agreement" in text and "you \\ advisor" in text
    assert "precision" not in text and "recall" not in text


def test_cli_exit_codes_and_output(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}], "waived": [{"finding": {"fingerprint": "fp:b"}}]}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "not-reachable"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n  - fingerprint: "fp:b"\n    label: unsure\n    source: "y"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 0
    out = capsys.readouterr().out
    assert "you said actionable, advisor didn't: 1" in out and "fp:a" in out

    labels.write_text('labels:\n  - fingerprint: "fp:zzz"\n    label: unsure\n    source: "y"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 2


def test_gold_actionable_without_a_prediction_is_listed_separately():
    gold = [Gold("fp:a", "actionable", "t"), Gold("fp:b", "actionable", "t"), Gold("fp:c", "false-positive", "t")]
    result = score(gold, {"fp:a": "actionable"})
    assert result.actionable_unpredicted == ["fp:b"]
    assert result.actionable_missed == []
    assert "you said actionable, advisor unanswered: 1" in render(result)


def test_cli_exits_2_when_a_gold_actionable_has_no_prediction(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}, {"fingerprint": "fp:b"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "actionable"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n  - fingerprint: "fp:b"\n    label: actionable\n    source: "y"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 2
    assert "fp:b" in capsys.readouterr().out


def test_missed_block_shows_both_labels_and_the_reason():
    gold = [Gold("fp:a", "actionable", "labels.yaml note")]
    entries = {"fp:a": {"label": "not-reachable", "reason": "only used in tests", "cited": "app/x.ts:3"}}
    result = score(gold, {"fp:a": "not-reachable"}, entries)
    text = render_missed(result, {"fp:a": ("semgrep:rule.x", "app/x.ts:3")})
    assert "fp:a" in text and "rule: semgrep:rule.x   location: app/x.ts:3" in text
    assert "you: actionable (labels.yaml note)" in text and "advisor: not-reachable" in text
    assert "why: only used in tests" in text and "cited: app/x.ts:3" in text
    assert render_missed(score(gold, {"fp:a": "actionable"}, entries), {}) == ""


def test_details_lists_other_disagreements_and_default_does_not(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:c", "rule_id": "R1", "location": "app/c.ts:1"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:c": {"label": "actionable", "reason": "real sink", "cited": ""}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:c"\n    label: false-positive\n    source: "manual"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 0
    out = capsys.readouterr().out
    assert "fp:c" not in out and "you: false-positive" not in out

    assert eval_main([str(reports), "--labels", str(labels), "--details"]) == 0
    out = capsys.readouterr().out
    assert "false-positive -> actionable (1)" in out
    assert "fp:c" in out and "rule: R1   location: app/c.ts:1" in out
    assert "you: false-positive (manual)" in out and "advisor: actionable" in out and "why: real sink" in out


def test_reason_with_ansi_escape_and_carriage_return_prints_clean(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a", "rule_id": "R1", "location": "x:1"}], "waived": []}), encoding="utf-8")
    evil = "\x1b[2J\x1b[31mcleared\rover\nwritten\x7f\x9b\x85"
    cited = "x\x1b]0;t\x07:1\x1b]8;;http://e.example\x07y\x1b]8;;\x07"
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "unsure", "reason": evil, "cited": cited}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels), "--details"]) == 0
    out = capsys.readouterr().out
    assert "clearedover written" in out
    assert "\x1b" not in out and "\r" not in out and "\x7f" not in out and "\x9b" not in out and "\x85" not in out
    assert "[2J" not in out and "[31m" not in out
    assert "\x07" not in out and "]0;" not in out and "]8;;" not in out
    assert "cited: x:1y" in out


def test_details_does_not_repeat_an_actionable_missed_finding(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a", "rule_id": "R1", "location": "x:1"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "not-reachable", "reason": "tests only", "cited": ""}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels), "--details"]) == 0
    out = capsys.readouterr().out
    assert "you said actionable, advisor didn't:" in out and out.count("fp:a") == 1


def test_advisor_json_that_is_not_an_object_exits_2_with_a_message(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text("[]", encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 2
    captured = capsys.readouterr()
    assert "advisor.eval:" in captured.err and "findings" in captured.err
    assert "Traceback" not in captured.err


@pytest.mark.parametrize("label", [5, "bogus"])
def test_advisor_label_outside_labels_exits_2_with_a_message(tmp_path, capsys, label):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": label}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 2
    captured = capsys.readouterr()
    assert "advisor.eval:" in captured.err and "fp:a" in captured.err
    assert "Traceback" not in captured.err


def test_non_string_rule_id_prints_without_crashing(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a", "rule_id": 7, "location": "x:1"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "not-reachable"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 0
    out = capsys.readouterr().out
    assert "rule: 7   location: x:1" in out


def test_missing_reason_and_missing_rule_fall_back(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "unsure"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 0
    out = capsys.readouterr().out
    assert "rule: ?   location: ?" in out and "why: (no reason)" in out


def _row(text, label):
    """The per-label table row for label (after the "label ... Both ..." header), split on whitespace."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("label ") and "Both" in line)
    return next(line.split() for line in lines[start:] if line.startswith(label + " "))


def _pairs(*pairs):
    """Scored findings from (you, advisor) label pairs, with fake fingerprints fp:0, fp:1, ..."""
    gold = [Gold(f"fp:{i}", you, "t") for i, (you, _) in enumerate(pairs)]
    predicted = {f"fp:{i}": adv for i, (_, adv) in enumerate(pairs)}
    return gold, predicted


# Hand-computed: 10 compared findings, agreed 7. you: actionable 5, not-reachable 3, false-positive 2.
# advisor: actionable 5, unsure 1, not-reachable 3, false-positive 1. chance S = 25 + 9 + 2 = 36.
# kappa = (n*A - S) / (n*n - S) = (70 - 36) / (100 - 36) = 34 / 64.
HAND_PAIRS = (
    [("actionable", "actionable")] * 4
    + [("actionable", "unsure")]
    + [("not-reachable", "not-reachable")] * 2
    + [("not-reachable", "actionable")]
    + [("false-positive", "false-positive")]
    + [("false-positive", "not-reachable")]
)


def test_agreement_and_kappa_on_a_hand_computed_matrix():
    gold, predicted = _pairs(*HAND_PAIRS)
    result = score(gold, predicted)
    assert result.scored == 10 and result.agreed == 7
    assert result.kappa == pytest.approx(34 / 64)
    text = render(result)
    assert "agreement: 7 / 10 = 0.70    Cohen's kappa: 0.53 (moderate)" in text
    # Jaccard per label: Both / (You + Advisor - Both), printed with the fraction.
    assert _row(text, "actionable") == ["actionable", "4", "5", "5", "0", "4", "/", "6", "=", "0.67"]
    assert _row(text, "not-reachable") == ["not-reachable", "2", "3", "3", "0", "2", "/", "4", "=", "0.50"]
    assert _row(text, "false-positive") == ["false-positive", "1", "2", "1", "0", "1", "/", "2", "=", "0.50"]


@pytest.mark.parametrize(
    ("kappa", "band"),
    [
        (-0.3, "poor"), (-0.1, "poor"), (-0.004, "slight"), (0.0, "slight"), (0.20, "slight"), (0.201, "slight"), (0.2049, "slight"),
        (0.21, "fair"), (0.40, "fair"), (0.405, "moderate"), (0.42, "moderate"), (0.60, "moderate"), (0.6001, "moderate"),
        (0.61, "substantial"), (0.80, "substantial"), (0.81, "almost perfect"), (1.0, "almost perfect"),
    ],  # values are rounded to 2 decimals first (D29a), so 0.2049 is 0.20 (slight) and 0.6001 is 0.60 (moderate)
)
def test_kappa_bands(kappa, band):
    assert kappa_band(kappa) == band


def test_printed_kappa_and_band_agree_at_a_boundary():
    gold, predicted = _pairs(*([("actionable", "actionable")] * 2 + [("unsure", "actionable")] * 6 + [("unsure", "unsure")] * 5))
    result = score(gold, predicted)
    assert result.kappa == pytest.approx(0.2041, abs=1e-4)  # raw 0.2041 used to print "0.20 (fair)"
    assert "Cohen's kappa: 0.20 (slight)" in render(result)


def test_negative_kappa_renders_as_poor():
    gold, predicted = _pairs(("actionable", "unsure"), ("unsure", "actionable"))
    result = score(gold, predicted)
    assert result.kappa == pytest.approx(-1.0)
    assert "Cohen's kappa: -1.00 (poor)" in render(result)


def test_kappa_just_below_zero_prints_without_a_minus_sign():
    gold, predicted = _pairs(*([("actionable", "actionable")] * 3 + [("actionable", "unsure")] * 1 + [("unsure", "actionable")] * 16 + [("unsure", "unsure")] * 5))
    result = score(gold, predicted)
    assert -0.005 < result.kappa < 0
    assert "Cohen's kappa: 0.00 (slight)" in render(result)
    # no adjudications here, so final pairs equal the original pairs; final kappa is also just below zero (-0.0047)
    assert "agreement with the final labels: 8 / 25 = 0.32  kappa: 0.00" in render(result)


def test_kappa_is_n_a_when_chance_agreement_is_one():
    gold, predicted = _pairs(("actionable", "actionable"), ("actionable", "actionable"))
    result = score(gold, predicted)
    assert result.agreed == 2 and result.kappa is None
    text = render(result)
    assert "agreement: 2 / 2 = 1.00    Cohen's kappa: n/a" in text
    assert "agreement with the final labels: 2 / 2 = 1.00  kappa: n/a" in text


def test_zero_compared_prints_n_a_everywhere():
    result = score([Gold("fp:a", "actionable", "t")], {})
    assert result.scored == 0 and result.kappa is None
    text = render(result)
    assert "compared: 0" in text and "agreement: 0 / 0 = n/a    Cohen's kappa: n/a" in text
    assert _row(text, "actionable") == ["actionable", "0", "0", "0", "0", "0", "/", "0", "=", "n/a"]


def test_unlabeled_counts_by_advisor_label():
    gold = [Gold("fp:a", "actionable", "t")]
    predicted = {"fp:a": "actionable", "fp:u1": "unsure", "fp:u2": "actionable", "fp:u3": "not-reachable", "fp:x": "unsure"}
    findings = {"fp:a", "fp:u1", "fp:u2", "fp:u3", "fp:none"}  # fp:x is not in triage.json, so it isn't counted
    result = score(gold, predicted, findings=findings)
    assert result.findings == 5 and result.unlabeled == 4
    assert result.unlabeled_by_label["actionable"] == 1 and result.unlabeled_by_label["unsure"] == 1
    assert result.unlabeled_by_label["not-reachable"] == 1 and result.unlabeled_by_label["false-positive"] == 0
    assert "findings: 5  compared: 1  unlabeled: 4  unanswered (advisor): 0" in render(result)


def test_adjudication_values_load(tmp_path):
    path = tmp_path / "labels.yaml"
    path.write_text(
        'labels:\n'
        '  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: you\n'
        '  - fingerprint: "fp:b"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: advisor\n'
        '  - fingerprint: "fp:c"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: neither\n    final: false-positive\n    note: "both wrong"\n',
        encoding="utf-8",
    )
    assert load_labels(path) == [
        Gold("fp:a", "actionable", "x", "you", advisor_label="unsure"),
        Gold("fp:b", "actionable", "x", "advisor", advisor_label="unsure"),
        Gold("fp:c", "actionable", "x", "neither", "false-positive", advisor_label="unsure"),
    ]


@pytest.mark.parametrize(
    "extra",
    [
        '    adjudication: bogus\n    advisor_label: unsure\n',  # not a known value
        '    adjudication: 5\n    advisor_label: unsure\n',
        '    adjudication: neither\n    advisor_label: unsure\n',  # neither needs a final
        '    adjudication: neither\n    final: bogus\n    advisor_label: unsure\n',  # final must be in LABELS
        '    adjudication: neither\n    final: actionable\n    advisor_label: unsure\n',  # final must differ from the label
        '    adjudication: neither\n    final: unsure\n    advisor_label: unsure\n',  # D29g: final must differ from advisor_label (use advisor)
        '    adjudication: advisor\n    final: unsure\n    advisor_label: unsure\n',  # final is forbidden unless neither
        '    final: unsure\n',  # final without an adjudication
    ],
)
def test_bad_adjudication_is_an_error(tmp_path, extra):
    path = tmp_path / "labels.yaml"
    path.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n' + extra, encoding="utf-8")
    with pytest.raises(LabelError):
        load_labels(path)


@pytest.mark.parametrize(
    "extra",
    [
        '    adjudication: advisor\n',  # D29f: an adjudication needs advisor_label
        '    adjudication: you\n',
        '    adjudication: neither\n    final: unsure\n',
        '    advisor_label: unsure\n',  # advisor_label without an adjudication
        '    adjudication: advisor\n    advisor_label: actionable\n',  # advisor_label equal to label
        '    adjudication: you\n    advisor_label: bogus\n',  # advisor_label not in LABELS
        '    adjudication: you\n    advisor_label: 5\n',
    ],
)
def test_advisor_label_rules_are_errors(tmp_path, extra):
    path = tmp_path / "labels.yaml"
    path.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n' + extra, encoding="utf-8")
    with pytest.raises(LabelError):
        load_labels(path)


def test_adjudication_counts_and_final_agreement():
    gold = [
        Gold("fp:1", "actionable", "t", "you", advisor_label="not-reachable", ruling_reason="r"),  # you were right: final actionable
        Gold("fp:2", "not-reachable", "t", "advisor", advisor_label="actionable", ruling_reason="r"),  # advisor was right: final = advisor_label
        Gold("fp:3", "unsure", "t", "neither", "actionable", advisor_label="false-positive", ruling_reason="r"),  # neither: final actionable (differs from both)
        Gold("fp:4", "actionable", "t"),  # not yet adjudicated: final = yours
    ]
    predicted = {"fp:1": "not-reachable", "fp:2": "actionable", "fp:3": "false-positive", "fp:4": "unsure"}
    result = score(gold, predicted)
    assert result.disagreements == 4 and result.adjudicated == 3 and result.stale == []
    assert (result.you_right, result.advisor_right, result.neither) == (1, 1, 1)
    assert result.adjudication_ignored == []
    # final labels: fp:1 actionable (vs not-reachable: no), fp:2 actionable (vs actionable: yes), fp:3 actionable (vs false-positive: no),
    # fp:4 actionable (vs unsure: no)
    assert result.final_agreed == 1
    # final kappa on (final, advisor): final actionable 4; advisor not-reachable 1, actionable 1, false-positive 1, unsure 1.
    # n=4, agreed=1, chance S = 4*1 (actionable) = 4
    # kappa = (n*A - S) / (n*n - S) = (4 - 4) / (16 - 4) = 0 / 12 = 0
    assert result.final_kappa == pytest.approx(0)
    text = render(result)
    assert "disagreements: 4  adjudicated: 3  not yet: 1" in text
    assert "you were right: 1  advisor was right: 1  neither: 1" in text
    assert "agreement with the final labels: 1 / 4 = 0.25  kappa: 0.00  (partial: 1 not adjudicated)" in text


def test_adjudication_on_an_unanswered_finding_is_listed_as_ignored():
    gold = [Gold("fp:a", "actionable", "t", "advisor", advisor_label="unsure")]
    result = score(gold, {})
    assert result.unpredicted == ["fp:a"] and result.adjudicated == 0
    assert result.adjudication_ignored == [("fp:a", "no advisor answer")]
    assert "adjudication ignored: no advisor answer:\n  fp:a" in render(result)


def test_adjudication_is_stale_when_the_advisor_answer_changed():
    # D29f: an adjudication on an agreeing label is stale too: the advisor's answer no longer matches advisor_label.
    gold = [Gold("fp:a", "actionable", "t", "advisor", advisor_label="unsure"), Gold("fp:b", "unsure", "t", "you", advisor_label="actionable")]
    result = score(gold, {"fp:a": "actionable", "fp:b": "unsure"})
    assert result.stale == [("fp:a", "unsure", "actionable", "actionable"), ("fp:b", "actionable", "unsure", "unsure")]
    assert result.adjudication_ignored == []
    # D29g: the new answer equals label, so the labels agree: no disagreement, nothing adjudicated, nothing "not yet".
    assert result.disagreements == 0 and result.adjudicated == 0
    assert (result.you_right, result.advisor_right, result.neither) == (0, 0, 0)


def test_stale_adjudication_with_a_third_label_is_not_counted():
    # D29g: the advisor now says not-reachable, not the advisor_label it ruled on (unsure). The ruling doesn't count: it's a
    # disagreement not yet adjudicated, its final label is yours (actionable), and stdout says so.
    gold = [Gold("fp:a", "actionable", "t", "advisor", advisor_label="unsure")]
    result = score(gold, {"fp:a": "not-reachable"})
    assert result.stale == [("fp:a", "unsure", "not-reachable", "actionable")]
    assert result.disagreements == 1 and result.adjudicated == 0
    assert (result.you_right, result.advisor_right, result.neither) == (0, 0, 0)
    assert result.rows[0].final == "actionable"
    text = render(result)
    assert "disagreements: 1  adjudicated: 0  not yet: 1" in text
    # final pair (actionable, not-reachable): A=0, chance S=1*0=0, kappa = (1*0 - 0) / (1 - 0) = 0
    assert "agreement with the final labels: 0 / 1 = 0.00  kappa: 0.00  (partial: 1 not adjudicated)" in text
    assert "stale adjudications (not counted): 1" in text


def test_cli_stale_third_label_prints_the_stale_line_and_exits_2(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "not-reachable"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: advisor\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 2
    captured = capsys.readouterr()
    assert "stale adjudications (not counted): 1" in captured.out and "adjudicated: 0  not yet: 1" in captured.out
    assert "stale adjudication fp:a: advisor_label unsure, advisor now says not-reachable" in captured.err
    assert "re-adjudicate" in captured.err and "labels now agree" not in captured.err


def test_cli_stale_adjudication_whose_answer_now_agrees_says_remove_it(tmp_path, capsys):
    # D29g: the advisor now says actionable, which is the label. Re-adjudicating is impossible (advisor_label == label), so the message says to remove the ruling.
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "actionable"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: advisor\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 2
    captured = capsys.readouterr()
    assert "not yet: 0" in captured.out and "stale adjudications (not counted): 1" in captured.out
    assert "partial" not in captured.out
    assert "stale adjudication fp:a: advisor_label unsure, advisor now says actionable; labels now agree: remove adjudication and advisor_label" in captured.err
    assert "re-adjudicate" not in captured.err


def test_join_error_prints_label_fingerprints_cleaned(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:\\x1b[2Jzzz\\nx"\n    label: unsure\n    source: "y"\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 2
    err = capsys.readouterr().err
    assert "labels that don't join to triage.json: fp:zzz x" in err
    assert "\x1b" not in err and "\n" not in err.rstrip("\n")


def test_fully_adjudicated_has_no_partial_marker():
    gold = [Gold("fp:1", "actionable", "t", "you", advisor_label="unsure", ruling_reason="r")]
    text = render(score(gold, {"fp:1": "unsure"}))
    assert "disagreements: 1  adjudicated: 1  not yet: 0" in text and "partial" not in text


def test_cli_adjudication_exit_codes_and_ignored_listing(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}, {"fingerprint": "fp:c"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "unsure"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text(
        'labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: advisor\n    ruling_reason: "r"\n'
        '  - fingerprint: "fp:c"\n    label: unsure\n    source: "y"\n    advisor_label: actionable\n    adjudication: you\n',
        encoding="utf-8",
    )
    assert eval_main([str(reports), "--labels", str(labels)]) == 0
    out = capsys.readouterr().out
    assert "disagreements: 1  adjudicated: 1  not yet: 0" in out and "advisor was right: 1" in out
    assert "adjudication ignored: no advisor answer:\n  fp:c" in out
    assert "partial" not in out

    labels.write_text(
        'labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n'
        '  - fingerprint: "fp:c"\n    label: unsure\n    source: "y"\n    adjudication: neither\n',
        encoding="utf-8",
    )
    assert eval_main([str(reports), "--labels", str(labels)]) == 2  # neither without final: LabelError, exit 2
    assert "advisor.eval:" in capsys.readouterr().err


def test_cli_stale_adjudication_exits_2_naming_both_labels(tmp_path, capsys):
    # D29f: the advisor now says actionable for fp:a, which the ruling never saw (it ruled unsure). Exit 2 names it.
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:\x1b[2Jone"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:\x1b[2Jone": {"label": "actionable"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text(
        'labels:\n  - fingerprint: "fp:\\x1b[2Jone"\n    label: not-reachable\n    source: "x"\n    advisor_label: unsure\n    adjudication: advisor\n',
        encoding="utf-8",
    )
    assert eval_main([str(reports), "--labels", str(labels)]) == 2
    err = capsys.readouterr().err
    assert "stale adjudication fp:one: advisor_label unsure, advisor now says actionable; re-adjudicate" in err
    assert "\x1b" not in err


def test_old_reference_adjudication_is_rejected_by_the_cli(tmp_path, capsys):
    # D29e: `reference` was renamed to `you`. The old value is a LabelError (exit 2) that names the allowed values.
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "unsure"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n    adjudication: reference\n', encoding="utf-8")
    assert eval_main([str(reports), "--labels", str(labels)]) == 2
    err = capsys.readouterr().err
    assert "'reference'" in err and "not one of ('you', 'advisor', 'neither')" in err


def test_reason_fields_load_and_round_trip_quoting(tmp_path):
    # D29h: advisor_reason and ruling_reason load as text; a single-quoted scalar keeps its apostrophes.
    path = tmp_path / "labels.yaml"
    path.write_text(
        'labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: you\n'
        "    advisor_reason: 'it''s the advisor''s reason'\n    ruling_reason: \"my reason\"\n",
        encoding="utf-8",
    )
    assert load_labels(path) == [Gold("fp:a", "actionable", "x", "you", advisor_label="unsure", advisor_reason="it's the advisor's reason", ruling_reason="my reason")]


@pytest.mark.parametrize("extra", ['    advisor_reason: "r"\n', '    ruling_reason: "r"\n'])
def test_reason_fields_need_an_adjudication(tmp_path, extra):
    path = tmp_path / "labels.yaml"
    path.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n' + extra, encoding="utf-8")
    with pytest.raises(LabelError, match="only allowed with an adjudication"):
        load_labels(path)


@pytest.mark.parametrize(
    "extra",
    [
        '    ruling_reason: ""\n',  # empty
        '    ruling_reason: "   "\n',  # blank
        "    ruling_reason:\n",  # no value (null)
        "    ruling_reason: 5\n",  # not a string
        "    ruling_reason: [a]\n",
        '    advisor_reason: ""\n',
        "    advisor_reason: 7\n",
        '    advisor_reason: "\\x07"\n',  # only a control character: empty after clean()
        '    ruling_reason: "\\x07"\n',
        '    advisor_reason: "\\x1b[2J"\n',  # only an ANSI escape: empty after clean()
        '    ruling_reason: "\\x1b[2J"\n',
    ],
)
def test_reason_fields_must_be_non_empty_strings(tmp_path, extra):
    path = tmp_path / "labels.yaml"
    path.write_text('labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: you\n' + extra, encoding="utf-8")
    with pytest.raises(LabelError, match="non-empty string"):
        load_labels(path)


def _settled_case():
    """Disagreements for each listing rule (D29i): settled you / advisor (hidden), neither, unadjudicated and stale (listed), other disagreements."""
    gold = [
        Gold("fp:s1", "actionable", "t", "you", advisor_label="unsure", ruling_reason="checked the sink"),  # settled
        Gold("fp:s2", "actionable", "t", "advisor", advisor_label="not-reachable"),  # settled, no ruling_reason
        Gold("fp:n1", "actionable", "t", "neither", "false-positive", advisor_label="unsure"),  # neither: listed
        Gold("fp:u1", "actionable", "t"),  # unadjudicated: listed
        Gold("fp:st", "actionable", "t", "you", advisor_label="unsure"),  # stale (advisor now says not-reachable): listed
        Gold("fp:o1", "false-positive", "t", "advisor", advisor_label="actionable"),  # settled other disagreement: hidden from details
        Gold("fp:o2", "unsure", "t"),  # unadjudicated other disagreement: listed in details
    ]
    predicted = {"fp:s1": "unsure", "fp:s2": "not-reachable", "fp:n1": "unsure", "fp:u1": "unsure", "fp:st": "not-reachable", "fp:o1": "actionable", "fp:o2": "false-positive"}
    return gold, predicted


def test_summary_counts_settled_in_the_missed_list():
    gold, predicted = _settled_case()
    result = score(gold, predicted)
    assert result.actionable_missed == ["fp:s1", "fp:s2", "fp:n1", "fp:u1", "fp:st"]
    assert result.settled == {"fp:s1", "fp:s2", "fp:o1"}
    text = render(result)
    # 5 you-said-actionable misses, 2 settled (fp:s1, fp:s2)
    assert "you said actionable, advisor didn't: 5 (settled: 2)    you said actionable, advisor unanswered: 0" in text
    # 7 disagreements: 4 adjudicated (s1 you, s2 advisor, n1 neither, o1 advisor), 3 not yet (u1, st, o2)
    assert "disagreements: 7  adjudicated: 4  not yet: 3" in text
    assert "you were right: 1  advisor was right: 2  neither: 1" in text
    assert "(partial: 3 not adjudicated)" in text


def test_missed_list_hides_settled_and_keeps_neither_stale_and_unadjudicated():
    gold, predicted = _settled_case()
    text = render_missed(score(gold, predicted), {})
    assert text.startswith("you said actionable, advisor didn't:\n")
    assert text.count("\n  fp:") == 3
    assert "\n  fp:n1\n" in text and "\n  fp:u1\n" in text and "\n  fp:st\n" in text
    assert "fp:s1" not in text and "fp:s2" not in text
    assert text.endswith("  settled (hidden): 2\n")


def test_details_hides_settled_other_disagreements_with_a_count():
    gold, predicted = _settled_case()
    text = render_details(score(gold, predicted), {})
    assert "unsure -> false-positive (1):" in text and "\n  fp:o2\n" in text
    assert "fp:o1" not in text and "fp:n1" not in text and "fp:s1" not in text
    assert text.endswith("  settled (hidden): 1\n")


def test_all_settled_headings_and_the_none_line():
    gold = [
        Gold("fp:s1", "actionable", "t", "you", advisor_label="unsure"),
        Gold("fp:o1", "false-positive", "t", "advisor", advisor_label="actionable"),
    ]
    result = score(gold, {"fp:s1": "unsure", "fp:o1": "actionable"})
    assert render_missed(result, {}) == "you said actionable, advisor didn't: all settled (1 hidden)\n"
    assert render_details(result, {}) == "other disagreements: all settled (1 hidden)\n"
    assert "you said actionable, advisor didn't: 1 (settled: 1)    " in render(result)
    assert render_missed(score([Gold("fp:c", "unsure", "t")], {"fp:c": "unsure"}), {}) == ""
    assert render_details(score([Gold("fp:c", "unsure", "t")], {"fp:c": "unsure"}), {}) == "other disagreements: none\n"


def test_cli_settled_findings_are_hidden_and_exit_codes_hold(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:s1", "rule_id": "R1", "location": "x:1"}, {"fingerprint": "fp:o1"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:s1": {"label": "unsure", "reason": "r"}, "fp:o1": {"label": "actionable", "reason": "r"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text(
        'labels:\n  - fingerprint: "fp:s1"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: you\n'
        '  - fingerprint: "fp:o1"\n    label: false-positive\n    source: "y"\n    advisor_label: actionable\n    adjudication: advisor\n',
        encoding="utf-8",
    )
    assert eval_main([str(reports), "--labels", str(labels)]) == 0
    captured = capsys.readouterr()
    assert "you said actionable, advisor didn't: 1 (settled: 1)" in captured.out
    assert "you said actionable, advisor didn't: all settled (1 hidden)" in captured.out
    assert "fp:s1" not in captured.out and "other disagreements" not in captured.out
    assert captured.err == ""
    assert eval_main([str(reports), "--labels", str(labels), "--details"]) == 0
    captured = capsys.readouterr()
    assert "other disagreements: all settled (1 hidden)" in captured.out and "fp:o1" not in captured.out
    assert captured.err == ""


def test_cli_stale_ruling_stays_listed_and_exits_2_beside_settled(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:s1"}, {"fingerprint": "fp:st"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:s1": {"label": "unsure"}, "fp:st": {"label": "not-reachable"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text(
        'labels:\n  - fingerprint: "fp:s1"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: you\n'
        '  - fingerprint: "fp:st"\n    label: actionable\n    source: "y"\n    advisor_label: unsure\n    adjudication: you\n',
        encoding="utf-8",
    )
    assert eval_main([str(reports), "--labels", str(labels)]) == 2
    captured = capsys.readouterr()
    assert "you said actionable, advisor didn't: 2 (settled: 1)" in captured.out
    assert "\n  fp:st\n" in captured.out and "fp:s1" not in captured.out
    assert "  settled (hidden): 1" in captured.out
    assert "stale adjudication fp:st" in captured.err


@pytest.mark.parametrize("adjudication", ["you", "advisor"])
def test_ruling_without_ruling_reason_counts(adjudication):
    # D29i (a): ruling_reason is optional. The ruling counts as it does with one: no partial marker, no "not counted" line.
    gold = [Gold("fp:a", "actionable", "t", adjudication, advisor_label="unsure")]
    result = score(gold, {"fp:a": "unsure"})
    assert result.disagreements == 1 and result.adjudicated == 1 and result.stale == [] and result.settled == {"fp:a"}
    assert (result.you_right, result.advisor_right, result.neither) == ((1, 0, 0) if adjudication == "you" else (0, 1, 0))
    assert result.rows[0].final == ("actionable" if adjudication == "you" else "unsure")
    text = render(result)
    assert "disagreements: 1  adjudicated: 1  not yet: 0" in text
    assert "partial" not in text and "not counted" not in text


def test_neither_without_ruling_reason_counts_with_its_final_label():
    gold = [Gold("fp:a", "actionable", "t", "neither", "false-positive", advisor_label="unsure")]
    result = score(gold, {"fp:a": "unsure"})
    assert result.rows[0].final == "false-positive"
    assert result.neither == 1 and result.adjudicated == 1 and result.disagreements == 1
    assert result.settled == set()  # neither is never settled: it stays listed (D29i (b))
    assert "partial" not in render(result)


def test_ruling_with_ruling_reason_counts_as_before():
    gold = [Gold("fp:a", "actionable", "t", "advisor", advisor_label="unsure", ruling_reason="checked the code")]
    result = score(gold, {"fp:a": "unsure"})
    assert result.adjudicated == 1 and result.advisor_right == 1 and result.settled == {"fp:a"}
    text = render(result)
    assert "disagreements: 1  adjudicated: 1  not yet: 0" in text and "partial" not in text
    # final pair (unsure, unsure): A=1, chance S=1, kappa = (1*1 - 1) / (1 - 1) is n/a; agreement is 1 / 1
    assert "agreement with the final labels: 1 / 1 = 1.00  kappa: n/a" in text


def test_stale_ruling_without_ruling_reason_is_listed_and_not_yet():
    # D29g (a): a stale ruling is not counted and is in not yet, with or without a ruling_reason.
    gold = [Gold("fp:a", "actionable", "t", "advisor", advisor_label="unsure")]
    result = score(gold, {"fp:a": "not-reachable"})
    assert result.stale and result.adjudicated == 0 and result.settled == set()
    text = render(result)
    assert "disagreements: 1  adjudicated: 0  not yet: 1" in text
    assert "stale adjudications (not counted): 1" in text


def test_cli_ruling_without_ruling_reason_counts_and_is_hidden(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "triage.json").write_text(json.dumps({"findings": [{"fingerprint": "fp:a"}], "waived": []}), encoding="utf-8")
    (reports / "advisor.json").write_text(json.dumps({"findings": {"fp:a": {"label": "unsure", "reason": "r"}}}), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text(
        'labels:\n  - fingerprint: "fp:a"\n    label: actionable\n    source: "x"\n    advisor_label: unsure\n    adjudication: advisor\n'
        "    advisor_reason: 'r'\n",
        encoding="utf-8",
    )
    assert eval_main([str(reports), "--labels", str(labels)]) == 0
    captured = capsys.readouterr()
    assert "disagreements: 1  adjudicated: 1  not yet: 0" in captured.out
    assert "partial" not in captured.out and "not counted" not in captured.out
    assert "you said actionable, advisor didn't: 1 (settled: 1)" in captured.out
    assert "you said actionable, advisor didn't: all settled (1 hidden)" in captured.out
    assert captured.err == ""
