"""Verdict model and the code-side checks on model output (phase 10 D4, D10, D15).

The model's output is untrusted text. Everything it returns goes through clean_text() here: control
characters and newlines are removed and the length is capped in code, not by the prompt.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

LABELS = ("actionable", "deliberate-or-accepted", "not-reachable", "false-positive", "unsure")  # D4
REASON_MAX = 300  # D10: reason truncated in code
CITED_MAX = 120
_SPACES = re.compile(r"\s+")


@dataclass(frozen=True)
class Verdict:
    unit_id: str
    label: str
    reason: str
    cited: str = ""


def clean_text(value: object, limit: int) -> str:
    """Plain single-line text: no control characters, no newlines, at most `limit` characters."""
    text = "".join(ch if unicodedata.category(ch)[0] != "C" else " " for ch in str(value))
    text = _SPACES.sub(" ", text).strip()
    if len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


def make_verdict(unit_id: str, label: object, reason: object, cited: object = "") -> Verdict:
    """Build a verdict from model fields. An unknown label is an error (the caller maps it to unsure)."""
    if label not in LABELS:
        raise ValueError(f"label {label!r} is not one of {LABELS}")
    return Verdict(
        unit_id=unit_id,
        label=str(label),
        reason=clean_text(reason, REASON_MAX),
        cited=clean_text(cited, CITED_MAX),
    )


STOP_REASONS = {  # D24: each stop gives label unsure with its reason; the names are claude's stop_reason or subtype
    "refusal": "model refused this unit (stop_reason refusal)",
    "max_tokens": "output limit reached before a verdict (stop_reason max_tokens)",
    "error_max_turns": "turn limit reached before a verdict (subtype error_max_turns)",
    "error_max_structured_output_retries": "no valid structured output after retries (subtype error_max_structured_output_retries)",
}


def verdict_for_stop(unit_id: str, stop: str) -> Verdict | None:
    """D15, D24: a stop listed in STOP_REASONS is label unsure with the reason; any other value is normal."""
    reason = STOP_REASONS.get(stop)
    if reason is None:
        return None
    return Verdict(unit_id, "unsure", reason)
