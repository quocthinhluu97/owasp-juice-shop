"""Root-cause clusters (phase 10 D13): build the clustering input and validate the model's grouping.

The model proposes clusters; code decides what is kept. Unknown ids are dropped, and a unit that
appears in more than one cluster stays only in the first one.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from advisor.verdict import clean_text

NAME_MAX = 60
SUMMARY_MAX = 300


@dataclass(frozen=True)
class Cluster:
    name: str
    summary: str
    member_ids: tuple[str, ...]


def cluster_rows(labelled: list[tuple[str, dict[str, Any], str]]) -> list[dict[str, Any]]:
    """One compact row per unit: (unit_id, payload, label). Only the fields that identify a root cause."""
    rows = []
    for unit_id, payload, label in labelled:
        if payload.get("tool") == "trivy":
            rule = "vulnerable package"
            location = f"{payload.get('package')}@{payload.get('version')}"
            cwe = ""
        else:
            rule = payload.get("rule_id") or ""
            location = payload.get("location") or payload.get("url") or ""
            cwe = payload.get("cwe") or ""
        rows.append(
            {
                "id": unit_id,
                "tool": payload.get("tool"),
                "rule": clean_text(rule, 120),
                "location": clean_text(location, 200),
                "cwe": clean_text(cwe, 40),
                "label": label,
            }
        )
    return rows


def validate_clusters(raw: object, known_ids: set[str]) -> list[Cluster]:
    """Check the model's clusters in code. Malformed entries are dropped, not repaired."""
    if not isinstance(raw, dict) or not isinstance(raw.get("clusters"), list):
        return []
    seen: set[str] = set()
    clusters = []
    for entry in raw["clusters"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("member_ids"), list):
            continue
        members = []
        for unit_id in entry["member_ids"]:
            if isinstance(unit_id, str) and unit_id in known_ids and unit_id not in seen:
                seen.add(unit_id)
                members.append(unit_id)
        if not members:
            continue
        clusters.append(
            Cluster(
                name=clean_text(entry.get("name", ""), NAME_MAX) or "unnamed cluster",
                summary=clean_text(entry.get("summary", ""), SUMMARY_MAX),
                member_ids=tuple(members),
            )
        )
    return clusters
