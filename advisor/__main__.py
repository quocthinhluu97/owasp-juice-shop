"""CLI: python -m advisor REPORT_DIR [--app app/] [--dry-run | --max-calls N]

REPORT_DIR holds triage.json, and optionally trivy-image.json / trivy-fs.json (for CVE titles).
--dry-run lists the units and the number of calls a run would make. It needs no claude binary and makes no calls.
A live run needs --max-calls N (D23): every claude call counts, clustering included, and calls run one at a
time. It runs on the user's Claude subscription through `claude -p` (D19). It writes advisor.json and advisor.md.
Exit 0 ok (a run stopped by the call cap or the usage limit is still 0, with a warning, D24a); 2 on bad input,
a refused run (D22, D19), a D20 abort, a run where no unit was attempted (unless the usage limit stopped it),
or when more than MAX_FAILURE_RATE of attempted units failed (D15). Never 1: the advisor never gates (D8).
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from pathlib import Path

from advisor.llm import EFFORT, MAX_TURNS, MODEL, TOKENS_NOTE, Claude, Fatal, preflight
from advisor.report import build_report, write_report
from advisor.titles import load_trivy_titles
from advisor.units import InputError, build_units, load_triage


def _max_calls(text: str) -> int:
    """D23, D23a: a whole number of at least 2 (one call is kept for clustering). int() rejects nan, inf and fractions."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("--max-calls must be a whole number, at least 2 (one call is kept for clustering, D23a)") from None
    if value < 2:
        raise argparse.ArgumentTypeError("--max-calls must be a whole number, at least 2 (one call is kept for clustering, D23a)")
    return value


def _dry_run(units, cve_titles: str) -> None:
    units_by_tool = Counter(u.tool for u in units)
    findings_by_tool: Counter[str] = Counter()
    for u in units:
        findings_by_tool[u.tool] += u.active + u.waived
    print(f"{'tool':<10}{'units':>8}{'findings':>10}")
    for tool in sorted(units_by_tool):
        print(f"{tool:<10}{units_by_tool[tool]:>8}{findings_by_tool[tool]:>10}")
    print(f"{'total':<10}{len(units):>8}{sum(findings_by_tool.values()):>10}")
    print(f"cve titles: {cve_titles}")
    print(f"calls a full run needs: {len(units)} verdict calls + 1 clustering call, one at a time ({MODEL}, effort {EFFORT})")
    print("dry run: no claude calls made")


def _live(args, units, cve_titles: str) -> int:
    from advisor.run import MAX_FAILURE_RATE, run_advisor

    binary = preflight(os.environ)  # D22, D19: before any call
    outcome = run_advisor(Claude(binary), units, max_calls=args.max_calls)
    run = {
        "model": MODEL,
        "effort": EFFORT,
        "max_turns": MAX_TURNS,
        "max_calls": args.max_calls,
        "calls_made": outcome.calls_made,
        "tokens": outcome.tokens,  # D23b: input, output, cache_read, cache_creation
        "tokens_note": TOKENS_NOTE,
        "units_total": len(units),
        "units_attempted": outcome.attempted,
        "units_not_attempted": outcome.not_attempted,
        "failures": [{"unit_id": f.unit_id, "error": f.error} for f in outcome.failures],
        "failure_rate": round(outcome.failure_rate, 4),
        "stopped_by": outcome.stopped_by,
        "cluster_status": outcome.cluster_status,
        "cve_titles": cve_titles,
    }
    report = build_report(units, outcome.verdicts, outcome.clusters, model=MODEL, effort=EFFORT, run=run)
    write_report(args.reports_dir, report)
    t = outcome.tokens
    print(f"advisor: {len(outcome.verdicts)} labelled, {len(outcome.failures)} failed, "
          f"{len(outcome.not_attempted)} not attempted; {outcome.calls_made} of {args.max_calls} calls; "
          f"tokens: {t['input']} in, {t['output']} out, {t['cache_read']} cache read, {t['cache_creation']} cache write "
          f"({TOKENS_NOTE}); clusters: {outcome.cluster_status}")
    # D24a: a usage-limit stop exits 0 even when it hit before the first unit was attempted.
    if outcome.attempted == 0 and outcome.stopped_by != "usage limit":
        print("advisor: no unit was attempted", file=sys.stderr)
        return 2
    if outcome.failure_rate > MAX_FAILURE_RATE:
        print(f"advisor: {outcome.failure_rate:.0%} of attempted units failed (limit {MAX_FAILURE_RATE:.0%}); report written", file=sys.stderr)
        return 2
    if outcome.stopped_by == "max_calls":
        print(f"advisor: call limit reached; {len(outcome.not_attempted)} units were not attempted", file=sys.stderr)
    elif outcome.stopped_by == "usage limit":
        print(f"advisor: usage limit reached (no retry); {len(outcome.not_attempted)} units were not attempted", file=sys.stderr)
    return 0


def _main(argv: list[str] | None) -> int:
    p = argparse.ArgumentParser(prog="advisor", description="LLM advisor for triage.json (advisory only; never gates)")
    p.add_argument("reports_dir", type=Path, help="directory holding triage.json (and Trivy JSON for titles)")
    p.add_argument("--app", type=Path, default=Path("app"), help="app directory for code context (default: %(default)s)")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="list units and the number of calls; no claude calls")
    mode.add_argument("--max-calls", type=_max_calls, help="live run: stop after this many claude calls, clustering included (at least 2, D23a)")
    args = p.parse_args(argv)

    try:
        triage = load_triage(args.reports_dir / "triage.json")
        cve_titles, titles = load_trivy_titles(args.reports_dir)
        units = build_units(triage, args.app, titles if cve_titles == "present" else None)
    except InputError as exc:
        print(f"advisor: {exc}", file=sys.stderr)
        return 2

    if args.dry_run:
        _dry_run(units, cve_titles)
        return 0
    try:
        return _live(args, units, cve_titles)
    except Fatal as exc:
        print(f"advisor: {exc}", file=sys.stderr)
        return 2


def main(argv: list[str] | None = None) -> int:
    """Exit 0 ok, 2 on anything unexpected. Only the exception's class name is printed, never its message."""
    try:
        return _main(argv)
    except Exception as exc:
        print(f"advisor: unexpected {type(exc).__name__}; no report was written by this run", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
