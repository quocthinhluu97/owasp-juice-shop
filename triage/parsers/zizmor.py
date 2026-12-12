"""zizmor JSON (zizmor/zizmor.json) -> Finding (iac), one per finding (D9). Entries marked ignored are kept (D16).

zizmor writes a JSON array with one entry per finding. Each finding has exactly one Primary location (the
place the audit is about); the other locations (Hidden) are context, not separate findings.

zizmor runs in a container that mounts the repo at /repo, so its paths start with /repo/. They are
normalised to the repo-relative form (.github/workflows/<file>), the form gitleaks and semgrep use, so the
location reads like the other tools' and the fingerprint (so a waiver) is the same whether zizmor saw /repo/...
or a relative path. Checkov keeps a leading /, which is why rule 5 matches that form.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from triage.model import Finding, ParseError, map_severity
from triage.parsers.common import load_json, require_keys

CONTAINER_ROOT = "/repo/"
REPO_PREFIXES = (".github/workflows/",)


def parse_zizmor(path: Path) -> list[Finding]:
    doc = load_json(path)
    if not isinstance(doc, list):
        raise ParseError(f"{path}: expected a JSON array (zizmor writes one entry per finding)")
    findings: list[Finding] = []
    for entry in doc:
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: finding is not an object")
        # D16: an entry zizmor marks ignored is a normal finding. Our waivers are the only exceptions (D11),
        # so the gate sees it; zizmor's ignore is not a reason to skip it.
        findings.append(_finding(entry, path))
    return findings


def _finding(e: dict[str, Any], path: Path) -> Finding:
    where = f"{path}: finding"
    require_keys(e, ("ident", "determinations", "locations"), where)
    require_keys(e["determinations"], ("severity",), f"{where} determinations")
    ident = e["ident"]
    file, row = _primary(e["locations"], where)
    line = row + 1  # zizmor rows are 0-based; every other fingerprint here is 1-based
    rel = _repo_path(file, where)
    return Finding(
        tool="zizmor",
        rule_id=ident,
        category="iac",
        severity=map_severity("zizmor", e["determinations"]["severity"]),
        location=f"{rel}:{line}",
        # D9: ident + repo-relative file + 1-based line of the Primary location.
        fingerprint=f"iac:zizmor:{ident}:{rel}:{line}",
        tools=["zizmor"],
        sources=["zizmor"],
    )


def _primary(locations: Any, where: str) -> tuple[str, int]:
    if not isinstance(locations, list):
        raise ParseError(f"{where}: locations is not a list")
    primary = [loc for loc in locations if isinstance(loc, dict) and loc.get("symbolic", {}).get("kind") == "Primary"]
    if len(primary) != 1:
        raise ParseError(f"{where}: expected exactly one Primary location, found {len(primary)}")
    loc = primary[0]
    require_keys(loc, ("symbolic", "concrete"), f"{where} location")
    key = loc["symbolic"].get("key")
    local = key.get("Local") if isinstance(key, dict) else None
    if not isinstance(local, dict) or "verbatim_path" not in local:
        raise ParseError(f"{where}: Primary location has no Local verbatim_path")
    try:
        row = loc["concrete"]["location"]["start_point"]["row"]
    except (KeyError, TypeError) as exc:
        raise ParseError(f"{where}: Primary location has no start_point row") from exc
    if not isinstance(row, int) or row < 0:
        raise ParseError(f"{where}: Primary row is not a non-negative integer")
    return local["verbatim_path"], row


def _repo_path(file: Any, where: str) -> str:
    """The repo-relative path. A path outside /repo/ and .github/workflows/ is not guessed at: it is an error."""
    if not isinstance(file, str):
        raise ParseError(f"{where}: verbatim_path is not a string")
    if file.startswith(CONTAINER_ROOT):
        file = file[len(CONTAINER_ROOT):]
    if not file.startswith(REPO_PREFIXES):
        raise ParseError(f"{where}: unexpected zizmor path, not under /repo/ or .github/workflows/")
    return file
