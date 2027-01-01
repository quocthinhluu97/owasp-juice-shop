"""CLI: python -m advisor.eval REPORT_DIR [--labels advisor/eval/labels.yaml]

Reads REPORT_DIR/triage.json (to check the labels join) and REPORT_DIR/advisor.json, then prints the
agreement between you and the advisor (observed agreement, Cohen's kappa, per-label table, adjudication).
Exit 0 ok, 2 error or a finding you labelled actionable with no advisor answer.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from advisor.eval.score import LabelError, check_join, clean, load_labels, predicted_entries, predicted_labels, render, render_details, render_missed, score


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="advisor.eval", description="score advisor.json against labels.yaml")
    p.add_argument("reports_dir", type=Path, help="directory with triage.json and advisor.json")
    p.add_argument("--labels", type=Path, default=Path("advisor/eval/labels.yaml"), help="label file (default: %(default)s)")
    p.add_argument("--details", action="store_true", help="also list every other disagreement (you != advisor)")
    args = p.parse_args(argv)
    try:
        gold = load_labels(args.labels)
        triage = json.loads((args.reports_dir / "triage.json").read_text(encoding="utf-8"))
        items = triage["findings"] + [w["finding"] for w in triage["waived"]]
        fingerprints = {f["fingerprint"] for f in items}
        # rule_id and location per fingerprint, so the readable blocks name the finding (D28).
        where = {f["fingerprint"]: (f.get("rule_id") or "?", f.get("location") or "?") for f in items}
        missing = check_join(gold, fingerprints)
        if missing:
            raise LabelError("labels that don't join to triage.json: " + ", ".join(clean(fp) for fp in missing))
        advisor = json.loads((args.reports_dir / "advisor.json").read_text(encoding="utf-8"))
        result = score(gold, predicted_labels(advisor), predicted_entries(advisor), fingerprints)
    except (LabelError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"advisor.eval: {exc}", file=sys.stderr)
        return 2
    print(render(result), end="")
    missed = render_missed(result, where)
    if missed:
        print(missed, end="")
    if args.details:
        print(render_details(result, where), end="")
    if result.actionable_unpredicted:
        # A failed or skipped unit is not a verdict. Scoring it as nothing would hide a gold actionable finding.
        print("you said actionable, advisor unanswered (failed or not attempted):", *(clean(fp) for fp in result.actionable_unpredicted), sep="\n  ")
        print("the go/no-go bar can't be judged while findings you labelled actionable have no advisor answer", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
