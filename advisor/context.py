"""Code context for one finding (phase 10 D12): the lines around file:line, read from app/ only.

Paths in triage.json are repo-relative (Checkov's are prefixed with "/"). A path is read only when
it resolves inside the app directory, so a symlink or ".." can't pull in other files.

Secrets never reach the model through context (D12):
- a file with a Gitleaks finding gives no context in its window: every line of the window is
  replaced by a placeholder. Gitleaks scans history, so a start line can drift, and the window is
  redacted whole. A Gitleaks finding at line 0 (whole file) means no context from that file at all;
- a Semgrep finding whose rule looks like a hardcoded secret has its own flagged line replaced.
Gitleaks units never get context.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

CONTEXT_RADIUS = 15  # D12: +-15 lines around the finding
MAX_LINE_CHARS = 300  # one minified line must not fill the prompt
MAX_FILE_BYTES = 2_000_000  # bigger files (bundles, data) are not read
SECRET_RULE = re.compile(r"secret|hardcode|jwt|hmac|password|private-key|api-key|token", re.IGNORECASE)
REDACTED = "[redacted: gitleaks finding]"
REDACTED_FLAGGED = "[redacted: secret-like rule]"


def split_location(location: str) -> tuple[str, int | None]:
    """Split "path:line" into (path, line). A location without a numeric line gives (location, None)."""
    path, sep, line = location.rpartition(":")
    if sep and line.isdigit():
        return path, int(line)
    return location, None


def code_context(
    app_dir: Path,
    location: str,
    *,
    gitleaks_lines: tuple[int, ...] = (),
    rule_id: str = "",
) -> dict[str, Any] | None:
    """Return the numbered lines around a finding, or None if they can't be read safely.

    app_dir is the app directory (triage's --app). Locations are repo-relative, so the repo root
    is app_dir's parent. The resolved target must sit inside app_dir.
    gitleaks_lines: lines of Gitleaks findings in the same file (0 = whole file). Any entry redacts the window.
    rule_id: the finding's rule; a secret-like rule also redacts its flagged line (D12).
    """
    rel, line = split_location(location)
    if line is None or line < 1:
        return None
    if 0 in gitleaks_lines:
        return None  # whole-file Gitleaks finding: nothing from this file reaches the model
    app = app_dir.resolve()
    target = (app.parent / rel.lstrip("/")).resolve()
    if not target.is_relative_to(app) or not target.is_file():
        return None
    if target.stat().st_size > MAX_FILE_BYTES:
        return None
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    if line > len(lines):
        return None
    first = max(1, line - CONTEXT_RADIUS)
    last = min(len(lines), line + CONTEXT_RADIUS)
    flagged = bool(SECRET_RULE.search(rule_id))
    out = []
    for n in range(first, last + 1):
        if gitleaks_lines:
            text = REDACTED
        elif flagged and n == line:
            text = REDACTED_FLAGGED
        else:
            text = lines[n - 1][:MAX_LINE_CHARS]
        out.append({"n": n, "text": text})
    return {"file": target.relative_to(app.parent).as_posix(), "line": line, "lines": out}
