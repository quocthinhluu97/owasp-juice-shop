"""CVE titles for Trivy units (phase 10 D12): read Title from the Trivy JSON next to triage.json.

triage.json has no titles. When trivy-image.json or trivy-fs.json sit in the same directory, each
vulnerability's Title is matched on (VulnerabilityID, PkgName, InstalledVersion). Titles are scanner
text: cleaned and capped here, and escaped by the prompt like every other field. With no Trivy file,
the status is "absent" and units carry ids only.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from advisor.units import InputError
from advisor.verdict import clean_text

TRIVY_FILES = ("trivy-image.json", "trivy-fs.json")
TITLE_MAX = 200  # D12 example cap
TitleKey = tuple[str, str, str]


def load_trivy_titles(reports_dir: Path) -> tuple[str, dict[TitleKey, str]]:
    """Return ("present", titles) when a Trivy file exists, else ("absent", {})."""
    paths = [reports_dir / name for name in TRIVY_FILES if (reports_dir / name).is_file()]
    if not paths:
        return "absent", {}
    titles: dict[TitleKey, str] = {}
    for path in paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise InputError(f"cannot read {path}: {exc}") from exc
        for vuln in _vulnerabilities(data):
            key = (vuln.get("VulnerabilityID") or "", vuln.get("PkgName") or "", vuln.get("InstalledVersion") or "")
            title = clean_text(vuln.get("Title") or "", TITLE_MAX)
            if all(key) and title:
                titles.setdefault(key, title)
    return "present", titles


def _vulnerabilities(data: Any) -> list[dict[str, Any]]:
    """Vulnerability objects from a Trivy document. Anything that isn't a list or an object is skipped."""
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        return []
    found = []
    for result in data["Results"]:
        if isinstance(result, dict) and isinstance(result.get("Vulnerabilities"), list):
            found += [v for v in result["Vulnerabilities"] if isinstance(v, dict)]
    return found
