"""Output schemas (D9, D13, D19): what claude --json-schema must enforce for our two models."""

import json

import pytest

from advisor.schema import ClustersOut, VerdictOut, output_schema, strict_object_schema


@pytest.mark.parametrize("model", [VerdictOut, ClustersOut])
def test_the_schema_is_json_and_marks_every_object_strict(model):
    schema = output_schema(model)
    json.dumps(schema)
    assert schema["title"] == model.__name__
    assert schema["additionalProperties"] is False


def test_every_property_of_every_object_is_required():
    schema = output_schema(ClustersOut)
    cluster = schema["$defs"]["ClusterOut"]
    assert cluster["additionalProperties"] is False
    assert set(cluster["required"]) == set(cluster["properties"]) == {"name", "summary", "member_ids"}


def test_the_label_is_an_enum_of_the_d4_labels():
    label = output_schema(VerdictOut)["properties"]["label"]
    assert set(label["enum"]) == {"actionable", "deliberate-or-accepted", "not-reachable", "false-positive", "unsure"}


def test_strict_object_schema_edits_nested_objects_in_place():
    node = {"type": "object", "properties": {"a": {"type": "object", "properties": {"b": {"type": "string"}}}}}
    strict_object_schema(node)
    assert node["additionalProperties"] is False and node["required"] == ["a"]
    assert node["properties"]["a"]["additionalProperties"] is False and node["properties"]["a"]["required"] == ["b"]
