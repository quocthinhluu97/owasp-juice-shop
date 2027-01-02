"""Load triage.json and build the units the advisor asks about (phase 10 D6, D11, D12).

A unit is one question: a Semgrep, ZAP, Checkov, Gitleaks or zizmor finding, or one Trivy package group
(same package, version and sources; the CVEs share reachability). Triage's `findings` and `waived`
lists both become units, so the eval (S7) can score labelled waived findings too.

What the model may see is decided here: waiver fields, triage's own `verdict` (its gating
decision) and fingerprints never leave this module (D11). Gitleaks units keep path, rule and line
only (D12). Unit ids are assigned in sorted order, so the same input gives the same ids.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from advisor.context import code_context, split_location

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
COMMON_FIELDS = ("tool", "rule_id", "category", "severity", "location", "cwe", "hints", "kev")
FIELDS_BY_TOOL = {
    "gitleaks": ("tool", "rule_id", "category", "severity", "location"),  # D12: no more than this
    "semgrep": COMMON_FIELDS,
    "checkov": COMMON_FIELDS,
    "zap": COMMON_FIELDS + ("instances", "names"),
}
CODE_CONTEXT_TOOLS = ("semgrep", "checkov")  # D12
MAX_ZAP_INSTANCES = 10  # the rest is counted, not sent


class InputError(Exception):
    """triage.json is missing or malformed. The CLI turns this into exit 2."""


@dataclass(frozen=True)
class Unit:
    unit_id: str  # opaque id sent to the model ("U001"); the only id the model sees
    tool: str
    fingerprints: tuple[str, ...]  # local only: the report and the eval join on these
    active: int  # members not waived in triage
    waived: int  # members waived in triage (never sent)
    payload: dict[str, Any]  # what the model sees about this unit


def load_triage(path: Path) -> dict[str, Any]:
    """Read triage.json. Anything other than the expected lists is an input error, not a guess."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise InputError(f"{path} is not a triage.json: no 'findings' list")
    if not all(isinstance(f, dict) for f in data["findings"]):
        raise InputError(f"{path} is not a triage.json: every 'findings' entry must be an object")
    if not isinstance(data.get("waived"), list) or not all(
        isinstance(w, dict) and isinstance(w.get("finding"), dict) for w in data["waived"]
    ):
        raise InputError(f"{path} is not a triage.json: 'waived' entries need a 'finding' object")
    return data


def split_package(location: str) -> tuple[str, str]:
    """Split Trivy's "name@version" (scoped npm names start with "@", so split on the last one)."""
    name, sep, version = location.rpartition("@")
    return (name, version) if sep and name else (location, "")


def _max_severity(severities: list[str | None]) -> str | None:
    known = [s for s in severities if s in SEVERITY_RANK]
    return min(known, key=SEVERITY_RANK.__getitem__) if known else None


def _trivy_payload(members: list[dict[str, Any]], titles: dict[tuple[str, str, str], str] | None) -> dict[str, Any]:
    first = members[0]
    name, version = split_package(first["location"])
    vulns = sorted(
        (_vuln_entry(m, name, version, titles) for m in members),
        key=lambda v: (SEVERITY_RANK.get(v["severity"], 9), v["cve"] or ""),
    )
    return {
        "tool": "trivy",
        "category": first.get("category"),
        "package": name,
        "version": version,
        "sources": sorted(first.get("sources") or []),
        "relationship": first.get("relationship"),
        "parents": sorted(first.get("parents") or []),
        "top_parents": sorted(first.get("top_parents") or []),
        "hints": sorted({h for m in members for h in m.get("hints") or []}),
        "fixed_version": sorted({v for m in members for v in m.get("fixed_version") or []}),
        "max_severity": _max_severity([m.get("severity") for m in members]),
        "vulnerabilities": vulns,
    }


def _vuln_entry(member: dict[str, Any], name: str, version: str, titles: dict | None) -> dict[str, Any]:
    entry = {"cve": member.get("cve"), "severity": member.get("severity"), "cwe": member.get("cwe"), "kev": member.get("kev")}
    vuln_id = member.get("cve") or member.get("rule_id") or ""  # non-CVE advisories (GHSA, NSWG) have cve null
    if titles is not None and (title := titles.get((vuln_id, name, version))):
        entry["title"] = title  # D12; absent when no Trivy file or no match
    return entry


def resolved_key(app_dir: Path, location_path: str) -> str:
    """The absolute path a repo-relative location names. Keys are compared on this, so "./app/x",
    "/app/x" and "app/x" are the same file. A leading "/" is stripped first: pathlib would drop the
    repo root for an absolute second operand."""
    app = app_dir.resolve()
    return str((app.parent / location_path.lstrip("/")).resolve())


def gitleaks_index(triage: dict[str, Any], app_dir: Path) -> dict[str, tuple[int, ...]]:
    """Gitleaks lines per resolved file path (D12), from findings and waived findings alike. 0 = whole file."""
    lines: dict[str, set[int]] = defaultdict(set)
    members = list(triage["findings"]) + [w["finding"] for w in triage["waived"]]
    for finding in members:
        if finding.get("tool") == "gitleaks":
            path, line = split_location(finding.get("location") or "")
            lines[resolved_key(app_dir, path)].add(line if line is not None else 0)
    return {path: tuple(sorted(found)) for path, found in lines.items()}


def _single_payload(finding: dict[str, Any], app_dir: Path, secrets: dict[str, tuple[int, ...]]) -> dict[str, Any]:
    tool = finding.get("tool")
    payload = {key: finding.get(key) for key in FIELDS_BY_TOOL.get(tool, COMMON_FIELDS)}
    if tool == "zap":
        instances = finding.get("instances") or []
        payload["instances"] = instances[:MAX_ZAP_INSTANCES]
        payload["instance_count"] = len(instances)
    if tool in CODE_CONTEXT_TOOLS:
        path, _ = split_location(finding.get("location") or "")
        payload["code_context"] = code_context(
            app_dir,
            finding.get("location") or "",
            gitleaks_lines=secrets.get(resolved_key(app_dir, path), ()),
            rule_id=finding.get("rule_id") or "",
        )
    return payload


def build_units(
    triage: dict[str, Any], app_dir: Path, titles: dict[tuple[str, str, str], str] | None = None
) -> list[Unit]:
    """Group the findings into units, sorted by (tool, first fingerprint), numbered U001 upward.

    titles: CVE titles keyed by (CVE, package, version), from titles.load_trivy_titles; None when absent.
    """
    members = [(f, False) for f in triage["findings"]] + [(w["finding"], True) for w in triage["waived"]]
    secrets = gitleaks_index(triage, app_dir)
    trivy_groups: dict[tuple[str, tuple[str, ...]], list[tuple[dict[str, Any], bool]]] = defaultdict(list)
    drafts: list[tuple[str, str, list[tuple[dict[str, Any], bool]]]] = []
    for finding, waived in members:
        if finding.get("tool") == "trivy":
            key = (finding.get("location") or "", tuple(sorted(finding.get("sources") or [])))
            trivy_groups[key].append((finding, waived))
        else:
            drafts.append((finding.get("tool") or "", finding.get("fingerprint") or "", [(finding, waived)]))
    for group in trivy_groups.values():
        fps = sorted(f.get("fingerprint") or "" for f, _ in group)
        drafts.append(("trivy", fps[0], group))
    drafts.sort(key=lambda d: (d[0], d[1]))

    units = []
    for index, (tool, _, group) in enumerate(drafts, start=1):
        if tool == "trivy":
            payload = _trivy_payload([f for f, _ in group], titles)
        else:
            payload = _single_payload(group[0][0], app_dir, secrets)
        units.append(
            Unit(
                unit_id=f"U{index:03d}",
                tool=tool,
                fingerprints=tuple(sorted(f.get("fingerprint") or "" for f, _ in group)),
                active=sum(1 for _, waived in group if not waived),
                waived=sum(1 for _, waived in group if waived),
                payload=payload,
            )
        )
    return units
