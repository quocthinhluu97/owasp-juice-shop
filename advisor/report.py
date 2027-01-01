"""Report (phase 10 D10, D16): advisor.json keyed by fingerprint, and advisor.md with escaped text.

Model output and scanner strings are untrusted text (LLM05). advisor.json stores plain, capped
text. advisor.md escapes every cell: backslashes, pipes, backticks, square brackets, angle
brackets (as entities), and it strips HTML tags and URLs. The report is never read back by triage.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from advisor.cluster import Cluster
from advisor.units import Unit
from advisor.verdict import LABELS, Verdict, clean_text

NOT_RECORDED = "not recorded"
HTML_TAG = re.compile(r"<[^>]{0,200}>")
URL = re.compile(r"(?i)(?:https?|ftp)://\S+|www\.\S+")  # no \b: "_https://x" and "_www.x" are URLs too
# One table, applied in one pass with str.translate: each character is mapped exactly once, so an
# escape's own text (e.g. "&#64;" contains "#") is never escaped again.
MD_TRANSLATE = str.maketrans(
    {
        "\\": "\\\\",
        "&": "&amp;",
        "|": "\\|",
        "`": "\\`",
        "[": "\\[",
        "]": "\\]",
        "<": "&lt;",
        ">": "&gt;",
        "@": "&#64;",  # mentions, team mentions, email autolinks
        "#": "&#35;",  # issue and PR references, headings
    }
)


def md_cell(value: object) -> str:
    """One markdown table cell from untrusted text (D10): tags and URLs stripped, then one escape pass."""
    text = clean_text(value, 2000)
    text = HTML_TAG.sub("", text)
    text = URL.sub("(url removed)", text)
    return text.translate(MD_TRANSLATE)


def build_report(
    units: list[Unit],
    verdicts: dict[str, Verdict],
    clusters: list[Cluster],
    *,
    model: str,
    effort: str,
    run: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the report. Each member fingerprint of a unit gets that unit's verdict (D6)."""
    cluster_of: dict[str, str] = {}
    for cluster in clusters:
        for unit_id in cluster.member_ids:
            cluster_of[unit_id] = cluster.name
    findings: dict[str, Any] = {}
    unlabelled: list[str] = []
    for unit in units:
        verdict = verdicts.get(unit.unit_id)
        if verdict is None:
            unlabelled.append(unit.unit_id)
            continue
        for fingerprint in unit.fingerprints:
            findings[fingerprint] = {
                "unit_id": unit.unit_id,
                "tool": unit.tool,
                "label": verdict.label,
                "reason": verdict.reason,
                "cited": verdict.cited,
                "cluster": cluster_of.get(unit.unit_id),
            }
    return {
        "model": model,
        "effort": effort,
        "units": len(units),
        "unlabelled_units": unlabelled,
        "label_counts": dict(Counter(f["label"] for f in findings.values())),
        "findings": dict(sorted(findings.items())),
        "clusters": [
            {
                "name": c.name,
                "summary": c.summary,
                "unit_ids": list(c.member_ids),
                "fingerprints": sorted({fp for u in units if u.unit_id in c.member_ids for fp in u.fingerprints}),
            }
            for c in clusters
        ],
        "run": run or {},
    }


def _run_lines(run: dict[str, Any]) -> list[str]:
    """D16a: the run block as a short list of counts and statuses. The unattempted unit ids stay in advisor.json only."""
    tokens = run.get("tokens") or {}
    items = [
        f"Model {run.get('model', NOT_RECORDED)}, effort {run.get('effort', NOT_RECORDED)}",
        f"Calls made: {run.get('calls_made', NOT_RECORDED)} of max {run.get('max_calls', NOT_RECORDED)}",
        f"Stopped by: {run.get('stopped_by') or 'not stopped early'}",
        f"Units attempted: {run.get('units_attempted', NOT_RECORDED)}, not attempted: {len(run.get('units_not_attempted') or [])}",
        f"Tokens: {tokens.get('input', NOT_RECORDED)} in, {tokens.get('output', NOT_RECORDED)} out, "
        f"{tokens.get('cache_read', NOT_RECORDED)} cache read, {tokens.get('cache_creation', NOT_RECORDED)} cache write",
        f"Clusters: {run.get('cluster_status', NOT_RECORDED)}",
        f"Failures: {len(run.get('failures') or [])}",
    ]
    return ["- " + md_cell(item) for item in items]  # the bullet is added after escaping, so only values are escaped


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# LLM advisor report",
        "",
        "Advisory only. `triage/` decides pass or fail; nothing here gates a build.",
        "",
        f"Model `{md_cell(report['model'])}`, effort `{md_cell(report['effort'])}`, {report['units']} units, "
        f"{len(report['unlabelled_units'])} without a verdict.",
        "",
        "| Label | Findings |",
        "| --- | ---: |",
    ]
    for label in LABELS:
        lines.append(f"| {md_cell(label)} | {report['label_counts'].get(label, 0)} |")
    if report["run"]:
        lines += ["", "## Run", ""] + _run_lines(report["run"])
    if report["clusters"]:
        lines += ["", "## Clusters", ""]
        for cluster in report["clusters"]:
            lines.append(f"### {md_cell(cluster['name'])}")
            lines.append("")
            lines.append("Summary: " + md_cell(cluster["summary"]))  # a prefix, so no leading # or - becomes structure
            lines.append("")
            lines.append("Members: " + ", ".join(md_cell(fp) for fp in cluster["fingerprints"]))
            lines.append("")
    lines += ["## Findings", "", "| Fingerprint | Tool | Label | Reason | Cited | Cluster |", "| --- | --- | --- | --- | --- | --- |"]
    for fingerprint, entry in report["findings"].items():
        lines.append(
            "| "
            + " | ".join(
                md_cell(v)
                for v in (
                    fingerprint,
                    entry["tool"],
                    entry["label"],
                    entry["reason"],
                    entry["cited"],
                    entry["cluster"] or "",
                )
            )
            + " |"
        )
    return "\n".join(lines) + "\n"


def write_report(report_dir: Path, report: dict[str, Any]) -> None:
    """D16: advisor.json and advisor.md next to triage.json."""
    (report_dir / "advisor.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (report_dir / "advisor.md").write_text(render_markdown(report), encoding="utf-8")
