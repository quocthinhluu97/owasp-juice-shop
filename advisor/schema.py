"""Output schemas for structured outputs (phase 10 D9, D13, D19): what the model must return.

No min/max lengths here (the schema doesn't enforce them): verdict.py and cluster.py cap the
text in code. The label is an enum, so the model can't return a label outside D4.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel

from advisor.verdict import LABELS

Label = Literal["actionable", "deliberate-or-accepted", "not-reachable", "false-positive", "unsure"]
assert tuple(Label.__args__) == LABELS, "Label enum and verdict.LABELS must match (D4)"


class VerdictOut(BaseModel):
    unit_id: str
    label: Label
    reason: str
    cited: str


class ClusterOut(BaseModel):
    name: str
    summary: str
    member_ids: list[str]


class ClustersOut(BaseModel):
    clusters: list[ClusterOut]


def strict_object_schema(node: Any) -> Any:
    """Every object: additionalProperties false, every property required (recursive, $defs included).

    It edits the dict in place. `claude --json-schema` gets the result as-is.
    """
    if isinstance(node, dict):
        if "enum" in node:
            node.pop("type", None)
        if node.get("type") == "object" or "properties" in node:
            node["additionalProperties"] = False
            node["required"] = list(node.get("properties", {}))
        for value in node.values():
            strict_object_schema(value)
    elif isinstance(node, list):
        for value in node:
            strict_object_schema(value)
    return node


def output_schema(model_cls: type[BaseModel]) -> dict[str, Any]:
    """The JSON schema that `claude -p --json-schema` enforces for model_cls (D19)."""
    return strict_object_schema(model_cls.model_json_schema())
