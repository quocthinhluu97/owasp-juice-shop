"""Scoring (phase 10 S7, D28, D29): agreement between you and the advisor, not accuracy.

labels.yaml isn't ground truth (D29), so the eval measures agreement: observed agreement, Cohen's kappa, and a
per-label Both / You / Advisor / Unlabeled / Agreement table. Disagreements can be adjudicated in labels.yaml (D29d).

Gold labels are keyed by fingerprint (D4 labels). The advisor label for a fingerprint comes from advisor.json.
A labelled fingerprint with no advisor answer is counted as unanswered, not scored as a disagreement.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from advisor.verdict import LABELS

# OSC sequences (ESC ] ... BEL or ESC \, e.g. a window title or an OSC 8 hyperlink) go first, whole, so no fragment is left.
# Then CSI sequences (ESC [ ... final byte), so no ESC byte survives; then C0, DEL and C1 controls.
_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
ADJUDICATIONS = ("you", "advisor", "neither")  # D29d: you were right, advisor was right, neither


def clean(text: object) -> str:
    """Make model or scanner text safe to print (D10/D28): newlines and tabs become spaces, escapes and controls go."""
    text = "" if text is None else str(text)
    text = text.replace("\n", " ").replace("\t", " ")
    return _CONTROL.sub("", _CSI.sub("", _OSC.sub("", text)))


class LabelError(Exception):
    """labels.yaml is malformed, or a label doesn't join to the triage output. The CLI exits 2."""


@dataclass(frozen=True)
class Gold:
    fingerprint: str
    label: str
    source: str
    adjudication: str | None = None  # D29d: you | advisor | neither
    final: str | None = None  # D29d: required when adjudication is neither
    advisor_label: str | None = None  # D29f: the advisor's label at the time of the ruling; required with adjudication
    advisor_reason: str | None = None  # D29h: the advisor's reason for advisor_label (a snapshot, never compared with advisor.json)
    ruling_reason: str | None = None  # D29h/D29i: your reason for the ruling; optional, the ruling counts without it


@dataclass(frozen=True)
class Row:
    """One compared finding: your label and source, the advisor's label, its reason and cited location, and the final label."""

    fingerprint: str
    gold: str
    source: str
    predicted: str
    reason: str
    cited: str
    final: str


@dataclass
class Result:
    scored: int = 0  # compared: labelled and answered
    findings: int = 0  # every fingerprint in triage.json (findings + waived)
    unlabeled: int = 0  # findings not in labels.yaml
    unlabeled_by_label: dict[str, int] = field(default_factory=dict)  # unlabeled findings, counted by advisor label
    unpredicted: list[str] = field(default_factory=list)  # labelled, no advisor answer
    confusion: dict[str, dict[str, int]] = field(default_factory=dict)  # you -> advisor -> count
    both: dict[str, int] = field(default_factory=dict)
    you: dict[str, int] = field(default_factory=dict)
    advisor: dict[str, int] = field(default_factory=dict)
    agreed: int = 0
    kappa: float | None = None
    actionable_missed: list[str] = field(default_factory=list)  # you said actionable, advisor said otherwise
    actionable_unpredicted: list[str] = field(default_factory=list)  # you said actionable, advisor unanswered
    rows: list[Row] = field(default_factory=list)  # every compared finding, in labels.yaml order
    disagreements: int = 0
    adjudicated: int = 0
    you_right: int = 0
    advisor_right: int = 0
    neither: int = 0
    settled: set[str] = field(default_factory=set)  # D29i: adjudicated you or advisor and not stale; hidden from the listings
    final_agreed: int = 0
    final_kappa: float | None = None
    adjudication_ignored: list[tuple[str, str]] = field(default_factory=list)  # (fingerprint, reason)
    stale: list[tuple[str, str, str, str]] = field(default_factory=list)  # (fingerprint, advisor_label, advisor's current label, label), D29f


def _check_label(path: Path, i: int, value: object, name: str) -> None:
    if value not in LABELS:
        raise LabelError(f"{path}: entry {i} has {name} {clean(repr(value))}, not one of {LABELS}")


def load_labels(path: Path) -> list[Gold]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise LabelError(f"cannot read {path}: {exc}") from exc
    entries = data.get("labels") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise LabelError(f"{path}: expected a top-level 'labels' list")
    gold, seen = [], set()
    for i, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) for k in ("fingerprint", "label", "source")):
            raise LabelError(f"{path}: entry {i} needs string fields fingerprint, label, source")
        _check_label(path, i, entry["label"], "label")
        if entry["fingerprint"] in seen:
            raise LabelError(f"{path}: entry {i} repeats fingerprint {clean(entry['fingerprint'])}")
        seen.add(entry["fingerprint"])
        adjudication, final, advisor_label = entry.get("adjudication"), entry.get("final"), entry.get("advisor_label")
        if adjudication is not None and adjudication not in ADJUDICATIONS:
            raise LabelError(f"{path}: entry {i} has adjudication {clean(repr(adjudication))}, not one of {ADJUDICATIONS}")
        if adjudication == "neither":
            if final is None:
                raise LabelError(f"{path}: entry {i} has adjudication neither and needs a final label")
            _check_label(path, i, final, "final")
            if final == entry["label"]:
                raise LabelError(f"{path}: entry {i} has final {clean(repr(final))}, which must differ from its label")
            if final == advisor_label:
                # D29g: a final equal to the advisor's label is the advisor's ruling, which is adjudication: advisor.
                raise LabelError(f"{path}: entry {i} has final {clean(repr(final))}, which must differ from advisor_label; use adjudication: advisor")
        elif final is not None:
            raise LabelError(f"{path}: entry {i} has a final label, which is only allowed with adjudication: neither")
        # D29f: an adjudication carries the advisor's label at the time of the ruling, and only an adjudication does.
        if adjudication is None and advisor_label is not None:
            raise LabelError(f"{path}: entry {i} has advisor_label, which is only allowed with an adjudication")
        if adjudication is not None and advisor_label is None:
            raise LabelError(f"{path}: entry {i} has an adjudication and needs advisor_label (the advisor's label when you ruled)")
        if advisor_label is not None:
            _check_label(path, i, advisor_label, "advisor_label")
            if advisor_label == entry["label"]:
                raise LabelError(f"{path}: entry {i} has advisor_label {clean(repr(advisor_label))}, which must differ from its label")
        # D29h: the two reason fields exist only on an adjudication, and when present they're non-empty text (a key with no value is an error).
        for name in ("advisor_reason", "ruling_reason"):
            if name not in entry:
                continue
            if adjudication is None:
                raise LabelError(f"{path}: entry {i} has {name}, which is only allowed with an adjudication")
            if not isinstance(entry[name], str) or not clean(entry[name]).strip():
                raise LabelError(f"{path}: entry {i} has {name} that isn't a non-empty string")
        gold.append(Gold(entry["fingerprint"], entry["label"], entry["source"], adjudication, final, advisor_label, entry.get("advisor_reason"), entry.get("ruling_reason")))
    return gold


def check_join(gold: list[Gold], triage_fingerprints: set[str]) -> list[str]:
    """Return the labelled fingerprints that don't exist in the triage output (S6 check)."""
    return [g.fingerprint for g in gold if g.fingerprint not in triage_fingerprints]


def _agreement(pairs: list[tuple[str, str]]) -> tuple[int, float | None]:
    """Agreed count and Cohen's kappa over (you, advisor) pairs, in integers: kappa = (n*A - S) / (n*n - S).

    A = agreements, S = sum over labels of you_count * advisor_count (chance agreement is S / n^2).
    kappa is None when there are no pairs or chance agreement is 1.
    """
    n = len(pairs)
    agreed = sum(1 for you, adv in pairs if you == adv)
    if n == 0:
        return 0, None
    you_counts, adv_counts = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    chance = sum(you_counts[label] * adv_counts[label] for label in you_counts)
    if n * n - chance == 0:
        return agreed, None
    return agreed, (n * agreed - chance) / (n * n - chance)


def _round_kappa(kappa: float) -> float:
    """Kappa rounded once to 2 decimals (D29a): the value the band and the printed number both use. + 0.0 turns -0.0 into 0.0."""
    return round(kappa, 2) + 0.0


def kappa_band(kappa: float) -> str:
    """Landis and Koch bands (D29a), on kappa rounded to 2 decimals so the band matches the printed number."""
    kappa = _round_kappa(kappa)
    if kappa < 0:
        return "poor"
    if kappa <= 0.20:
        return "slight"
    if kappa <= 0.40:
        return "fair"
    if kappa <= 0.60:
        return "moderate"
    if kappa <= 0.80:
        return "substantial"
    return "almost perfect"


def _counts(g: Gold, predicted: str) -> bool:
    """A ruling counts (D29g (a), D29i (a)) when it's an adjudication and not stale (the advisor's answer still equals advisor_label). ruling_reason is optional."""
    return bool(g.adjudication) and predicted == g.advisor_label


def _final_label(g: Gold, predicted: str) -> str:
    """The label that counts after adjudication (D29d, D29f, D29g, D29i): yours unless a counted ruling says otherwise.

    A stale ruling doesn't count, so it's yours.
    """
    if g.label == predicted or g.adjudication in (None, "you") or not _counts(g, predicted):
        return g.label
    return str(g.advisor_label) if g.adjudication == "advisor" else str(g.final)


def score(
    gold: list[Gold],
    predicted: dict[str, str],
    entries: dict[str, dict[str, Any]] | None = None,
    findings: set[str] | None = None,
) -> Result:
    """entries (from predicted_entries) adds the advisor's reason and cited to each row; without it they stay empty.

    findings is every fingerprint in triage.json, for the unlabeled counts; without it, the labelled and advisor fingerprints stand in.
    """
    result = Result()
    gold_fps = {g.fingerprint for g in gold}
    for g in gold:
        if g.fingerprint not in predicted:
            result.unpredicted.append(g.fingerprint)
            if g.label == "actionable":
                result.actionable_unpredicted.append(g.fingerprint)
            if g.adjudication:
                result.adjudication_ignored.append((g.fingerprint, "no advisor answer"))
            continue
        result.scored += 1
        pred = predicted[g.fingerprint]
        # D29f: the advisor's answer changed since the ruling (e.g. after a rerun), so the ruling no longer applies.
        # D29g: a stale ruling is not counted: it's listed, and it's a disagreement not yet adjudicated (if the labels still differ).
        stale = bool(g.adjudication) and pred != g.advisor_label
        if stale:
            result.stale.append((g.fingerprint, str(g.advisor_label), pred, g.label))
        entry = (entries or {}).get(g.fingerprint, {})
        final = _final_label(g, pred)
        result.rows.append(Row(g.fingerprint, g.label, g.source, pred, str(entry.get("reason") or ""), str(entry.get("cited") or ""), final))
        result.confusion.setdefault(g.label, {}).setdefault(pred, 0)
        result.confusion[g.label][pred] += 1
        if g.label == "actionable" and pred != "actionable":
            result.actionable_missed.append(g.fingerprint)
        if g.label != pred:
            result.disagreements += 1
            if _counts(g, pred):
                result.adjudicated += 1
                result.you_right += g.adjudication == "you"
                result.advisor_right += g.adjudication == "advisor"
                result.neither += g.adjudication == "neither"
                if g.adjudication in ("you", "advisor"):
                    result.settled.add(g.fingerprint)  # D29i (b): settled, hidden from the listings; neither stays listed
    all_findings = findings if findings is not None else gold_fps | set(predicted)
    result.findings = len(all_findings)
    unlabeled = all_findings - gold_fps
    result.unlabeled = len(unlabeled)
    result.unlabeled_by_label = {label: 0 for label in LABELS}
    for fp in unlabeled:
        if fp in predicted:
            result.unlabeled_by_label[predicted[fp]] += 1
    for label in LABELS:
        result.both[label] = result.confusion.get(label, {}).get(label, 0)
        result.you[label] = sum(result.confusion.get(label, {}).values())
        result.advisor[label] = sum(row.get(label, 0) for row in result.confusion.values())
    result.agreed, result.kappa = _agreement([(r.gold, r.predicted) for r in result.rows])
    result.final_agreed, result.final_kappa = _agreement([(r.final, r.predicted) for r in result.rows])
    return result


def predicted_entries(advisor_report: Any) -> dict[str, dict[str, Any]]:
    # Valid JSON that isn't an object (e.g. []) has no 'findings', so it's the same LabelError (exit 2), not an AttributeError.
    findings = advisor_report.get("findings") if isinstance(advisor_report, dict) else None
    if not isinstance(findings, dict):
        raise LabelError("advisor.json has no 'findings' object")
    entries = {fp: entry for fp, entry in findings.items() if isinstance(entry, dict) and "label" in entry}
    for fp, entry in entries.items():
        # A label outside LABELS would be dropped from the readable output, so it's an error (exit 2), not silence.
        if not isinstance(entry["label"], str) or entry["label"] not in LABELS:
            raise LabelError(f"advisor.json: {clean(fp)} has label {entry['label']!r}, not one of {LABELS}")
    return entries


def predicted_labels(advisor_report: Any) -> dict[str, str]:
    return {fp: entry["label"] for fp, entry in predicted_entries(advisor_report).items()}


def _block(row: Row, where: dict[str, tuple[str, str]]) -> str:
    rule_id, location = where.get(row.fingerprint, ("?", "?"))
    lines = [
        f"  {clean(row.fingerprint)}",
        f"    rule: {clean(rule_id)}   location: {clean(location)}",
        f"    you: {clean(row.gold)} ({clean(row.source)})",
        f"    advisor: {clean(row.predicted)}",
        f"    why: {clean(row.reason) or '(no reason)'}",
    ]
    if row.cited:
        lines.append(f"    cited: {clean(row.cited)}")
    return "\n".join(lines) + "\n"


def _settled_missed(result: Result) -> int:
    """How many you-said-actionable, advisor-didn't findings are settled (D29i (c)): hidden from the list, counted in the summary."""
    return sum(1 for fp in result.actionable_missed if fp in result.settled)


def render_missed(result: Result, where: dict[str, tuple[str, str]]) -> str:
    """Readable blocks for the you-said-actionable, advisor-didn't findings. where maps fingerprint -> (rule_id, location) from triage.json.

    Settled findings (D29i) are left out; the heading and a hidden count say so.
    """
    if not result.actionable_missed:
        return ""
    heading = "you said actionable, advisor didn't:"
    hidden = _settled_missed(result)
    if hidden == len(result.actionable_missed):
        return f"{heading} all settled ({hidden} hidden)\n"
    missed = set(result.actionable_missed)
    blocks = [_block(row, where) for row in result.rows if row.fingerprint in missed and row.fingerprint not in result.settled]
    return f"{heading}\n" + "".join(blocks) + (f"  settled (hidden): {hidden}\n" if hidden else "")


def render_details(result: Result, where: dict[str, tuple[str, str]]) -> str:
    """Every disagreement except the actionable-missed ones (already listed), grouped by you -> advisor. Settled ones are hidden (D29i)."""
    missed = set(result.actionable_missed)
    others = [r for r in result.rows if r.gold != r.predicted and r.fingerprint not in missed]
    rows = [r for r in others if r.fingerprint not in result.settled]
    hidden = len(others) - len(rows)
    if not rows:
        if hidden:
            return f"other disagreements: all settled ({hidden} hidden)\n"
        return "other disagreements: none\n"
    out = ["other disagreements (you != advisor), grouped by you -> advisor:"]
    for gold_label in LABELS:
        for pred in LABELS:
            group = [r for r in rows if r.gold == gold_label and r.predicted == pred]
            if group:
                out.append(f"{gold_label} -> {pred} ({len(group)}):")
                out += [_block(r, where) for r in group]
    if hidden:
        out.append(f"  settled (hidden): {hidden}")
    return "\n".join(out) + "\n"


def _fraction(num: int, den: int, value: float | None) -> str:
    return f"{num} / {den} = {'n/a' if value is None else f'{value:.2f}'}"


def render(result: Result) -> str:
    kappa = "n/a" if result.kappa is None else f"{_round_kappa(result.kappa):.2f} ({kappa_band(result.kappa)})"
    agreement = result.agreed / result.scored if result.scored else None
    settled = f" (settled: {_settled_missed(result)})" if _settled_missed(result) else ""
    lines = [
        f"findings: {result.findings}  compared: {result.scored}  unlabeled: {result.unlabeled}  unanswered (advisor): {len(result.unpredicted)}",
        f"agreement: {_fraction(result.agreed, result.scored, agreement)}    Cohen's kappa: {kappa}",
        f"you said actionable, advisor didn't: {len(result.actionable_missed)}{settled}    "
        f"you said actionable, advisor unanswered: {len(result.actionable_unpredicted)}",
        "",
        "confusion (rows: you, columns: advisor)",
        "you \\ advisor".ljust(24) + "".join(l[:12].rjust(14) for l in LABELS),
    ]
    for gold_label in LABELS:
        row = result.confusion.get(gold_label, {})
        lines.append(gold_label.ljust(24) + "".join(str(row.get(p, 0)).rjust(14) for p in LABELS))
    lines += ["", "label".ljust(24) + "Both".rjust(8) + "You".rjust(8) + "Advisor".rjust(10) + "Unlabeled".rjust(11) + "Agreement".rjust(20)]
    for label in LABELS:
        both, you, adv = result.both[label], result.you[label], result.advisor[label]
        union = you + adv - both
        value = both / union if union else None
        lines.append(
            label.ljust(24)
            + str(both).rjust(8)
            + str(you).rjust(8)
            + str(adv).rjust(10)
            + str(result.unlabeled_by_label.get(label, 0)).rjust(11)
            + _fraction(both, union, value).rjust(20)
        )
    not_yet = result.disagreements - result.adjudicated
    partial = f"  (partial: {not_yet} not adjudicated)" if not_yet else ""
    final_value = result.final_agreed / result.scored if result.scored else None
    final_kappa = "n/a" if result.final_kappa is None else f"{_round_kappa(result.final_kappa):.2f}"
    lines += [
        "",
        f"disagreements: {result.disagreements}  adjudicated: {result.adjudicated}  not yet: {not_yet}",
        f"  you were right: {result.you_right}  advisor was right: {result.advisor_right}  neither: {result.neither}",
        f"  agreement with the final labels: {_fraction(result.final_agreed, result.scored, final_value)}  kappa: {final_kappa}{partial}",
    ]
    if result.stale:
        lines.append(f"  stale adjudications (not counted): {len(result.stale)}")
    for reason in dict.fromkeys(r for _, r in result.adjudication_ignored):
        fps = [fp for fp, r in result.adjudication_ignored if r == reason]
        lines.append(f"adjudication ignored: {reason}:")
        lines += [f"  {clean(fp)}" for fp in fps]
    return "\n".join(lines) + "\n"
