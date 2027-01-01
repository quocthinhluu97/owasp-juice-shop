"""The advisor run (phase 10 D6, D13, D15, D23, D24): verdicts per unit, then one clustering call.

Calls run one at a time (D23). Every claude call counts against --max-calls, clustering included. Verdict
calls stop one short of the cap, so clustering always has its slot (D23a). A unit is attempted only while
calls are left. A usage-limit error stops the run with no retry (D24). A
result is a verdict, an unsure verdict (a stop), or a failure for that unit only (D15). Fatal (the D20
check) is never caught here: it aborts the run.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from advisor.cluster import Cluster, cluster_rows, validate_clusters
from advisor.context import split_location
from advisor.llm import CallBudget, CallResult, Claude, Fatal, zero_tokens
from advisor.prompt import CLUSTER_SYSTEM_PROMPT, SYSTEM_PROMPT, cluster_message, unit_message
from advisor.schema import ClustersOut, VerdictOut
from advisor.units import Unit
from advisor.verdict import Verdict, make_verdict, verdict_for_stop

MAX_FAILURE_RATE = 0.10  # D15
CLUSTER_RESERVE = 1  # D23a: one call of --max-calls is kept for clustering, so verdicts stop at N-1


@dataclass(frozen=True)
class Failure:
    unit_id: str
    error: str


@dataclass
class Outcome:
    verdicts: dict[str, Verdict] = field(default_factory=dict)
    failures: list[Failure] = field(default_factory=list)
    attempted: int = 0
    not_attempted: list[str] = field(default_factory=list)
    calls_made: int = 0
    tokens: dict[str, int] = field(default_factory=zero_tokens)  # D23b: summed over every call, clustering included
    stopped_by: str | None = None  # "max_calls" or "usage limit" (D23, D24)
    clusters: list[Cluster] = field(default_factory=list)
    cluster_status: str = "not run"

    @property
    def failure_rate(self) -> float:
        return len(self.failures) / self.attempted if self.attempted else 0.0


def _add_tokens(outcome: Outcome, counts: dict[str, int]) -> None:
    for key, value in counts.items():
        outcome.tokens[key] += value


def cited_ok(payload: dict[str, Any], cited: str) -> bool:
    """D12: `cited` must be a path:line the model was shown in this unit's code context."""
    context = payload.get("code_context")
    if not cited or not context:
        return False
    path, line = split_location(cited)
    if line is None or path.lstrip("/") != context["file"]:
        return False
    return any(entry["n"] == line for entry in context["lines"])


def _call_unit(claude: Claude, unit: Unit) -> CallResult:
    """One unit's call. Only Fatal escapes; any other error is this unit's failure (D15)."""
    user = unit_message(unit.unit_id, unit.payload)
    try:
        return claude.call(SYSTEM_PROMPT, user, VerdictOut)
    except Fatal:
        raise
    except Exception as exc:  # one unit never crashes the run; the class name is all we keep
        return CallResult(error=type(exc).__name__)


def _verdict_from(unit: Unit, result: CallResult) -> tuple[Verdict | None, Failure | None]:
    if result.error:
        return None, Failure(unit.unit_id, result.error)
    if result.stop:  # D24: refusal, output limit or turn limit is unsure, not a failure
        return verdict_for_stop(unit.unit_id, result.stop), None
    try:
        parsed = VerdictOut.model_validate(result.structured)
        verdict = make_verdict(unit.unit_id, parsed.label, parsed.reason, parsed.cited)
    except (ValidationError, ValueError):
        return None, Failure(unit.unit_id, "invalid structured output")
    if verdict.cited and not cited_ok(unit.payload, verdict.cited):
        verdict = Verdict(verdict.unit_id, verdict.label, verdict.reason, "")  # not something the model was shown
    return verdict, None


def run_verdicts(claude: Claude, units: list[Unit], budget: CallBudget, outcome: Outcome) -> None:
    for index, unit in enumerate(units):
        if not budget.take(reserve=CLUSTER_RESERVE):
            outcome.stopped_by = "max_calls"
            outcome.not_attempted = [u.unit_id for u in units[index:]]
            return
        result = _call_unit(claude, unit)
        _add_tokens(outcome, result.tokens)
        if result.usage_limit:  # D24: no retry; this unit and the rest are not attempted
            outcome.stopped_by = "usage limit"
            outcome.not_attempted = [u.unit_id for u in units[index:]]
            return
        verdict, failure = _verdict_from(unit, result)
        outcome.attempted += 1
        if verdict is not None:
            outcome.verdicts[unit.unit_id] = verdict
        if failure is not None:
            outcome.failures.append(failure)


def run_clusters(claude: Claude, labelled: list[tuple[str, dict[str, Any], str]], budget: CallBudget, outcome: Outcome) -> None:
    """D13: one call that groups the labelled units. Every failure is recorded in cluster_status, never raised."""
    if not labelled:
        outcome.cluster_status = "no labelled units"
        return
    if outcome.stopped_by == "usage limit":
        outcome.cluster_status = "not run: usage limit"
        return
    if not budget.take():
        outcome.stopped_by = outcome.stopped_by or "max_calls"
        outcome.cluster_status = "not run: max_calls"
        return
    user = cluster_message(cluster_rows(labelled))
    try:
        result = claude.call(CLUSTER_SYSTEM_PROMPT, user, ClustersOut)
    except Fatal:
        raise
    except Exception as exc:
        outcome.cluster_status = f"failed: {type(exc).__name__}"
        return
    _add_tokens(outcome, result.tokens)
    if result.usage_limit:
        outcome.stopped_by = "usage limit"
        outcome.cluster_status = "failed: usage limit"
        return
    if result.error:
        outcome.cluster_status = f"failed: {result.error}"
        return
    if result.stop:
        outcome.cluster_status = f"stopped: {result.stop}"
        return
    try:
        parsed = ClustersOut.model_validate(result.structured)
    except ValidationError:
        outcome.cluster_status = "failed: invalid structured output"
        return
    known = {unit_id for unit_id, _, _ in labelled}
    outcome.clusters = validate_clusters(parsed.model_dump(), known)
    outcome.cluster_status = "ok"


def run_advisor(claude: Claude, units: list[Unit], *, max_calls: int) -> Outcome:
    """Verdicts, then clusters, under one call budget. Every unit is labelled, failed or not attempted."""
    budget = CallBudget(max_calls)
    outcome = Outcome()
    run_verdicts(claude, units, budget, outcome)
    labelled = [(u.unit_id, u.payload, outcome.verdicts[u.unit_id].label) for u in units if u.unit_id in outcome.verdicts]
    run_clusters(claude, labelled, budget, outcome)
    outcome.calls_made = budget.made
    return outcome
