"""Cluster validation (D13): unknown ids dropped, one cluster per unit, malformed entries skipped."""

from advisor.cluster import cluster_rows, validate_clusters

KNOWN = {"U001", "U002", "U003"}


def test_unknown_and_repeated_ids_are_dropped_first_cluster_wins():
    raw = {
        "clusters": [
            {"name": "undici", "summary": "one package", "member_ids": ["U001", "U999", "U002"]},
            {"name": "again", "summary": "dup", "member_ids": ["U002", "U003"]},
        ]
    }
    clusters = validate_clusters(raw, KNOWN)
    assert [c.member_ids for c in clusters] == [("U001", "U002"), ("U003",)]


def test_empty_and_malformed_entries_are_skipped():
    raw = {
        "clusters": [
            {"name": "none", "summary": "", "member_ids": ["U999"]},
            "not a dict",
            {"name": "bad", "summary": "", "member_ids": "U001"},
            {"name": "ok", "summary": "fine", "member_ids": ["U001", 7, None]},
        ]
    }
    clusters = validate_clusters(raw, KNOWN)
    assert len(clusters) == 1 and clusters[0].member_ids == ("U001",)


def test_wrong_top_level_shape_gives_no_clusters():
    assert validate_clusters(None, KNOWN) == []
    assert validate_clusters({"clusters": "nope"}, KNOWN) == []
    assert validate_clusters(["U001"], KNOWN) == []


def test_names_and_summaries_are_cleaned_and_capped():
    raw = {"clusters": [{"name": "n\n" * 100, "summary": "s" * 1000, "member_ids": ["U001"]}]}
    cluster = validate_clusters(raw, KNOWN)[0]
    assert "\n" not in cluster.name and len(cluster.name) <= 60
    assert len(cluster.summary) <= 300


def test_cluster_rows_carry_only_root_cause_fields():
    labelled = [
        ("U001", {"tool": "trivy", "package": "undici", "version": "7.29.0", "fingerprints": ["x"]}, "actionable"),
        ("U002", {"tool": "semgrep", "rule_id": "js.rule", "location": "app/a.ts:3", "cwe": "CWE-79", "code_context": {"lines": []}}, "unsure"),
    ]
    rows = cluster_rows(labelled)
    assert rows[0] == {"id": "U001", "tool": "trivy", "rule": "vulnerable package", "location": "undici@7.29.0", "cwe": "", "label": "actionable"}
    assert set(rows[1]) == {"id", "tool", "rule", "location", "cwe", "label"}
    assert rows[1]["location"] == "app/a.ts:3"
