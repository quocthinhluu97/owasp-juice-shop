"""Code context (D12): only lines from inside app/, never a path that escapes it."""

from advisor.context import MAX_LINE_CHARS, REDACTED, REDACTED_FLAGGED, code_context, split_location


def _app(tmp_path):
    app = tmp_path / "app"
    (app / "routes").mkdir(parents=True)
    (app / "routes" / "login.ts").write_text("".join(f"line {n}\n" for n in range(1, 41)), encoding="utf-8")
    return app


def test_split_location_numeric_line():
    assert split_location("app/x.ts:49") == ("app/x.ts", 49)
    assert split_location("/app/Dockerfile:1") == ("/app/Dockerfile", 1)


def test_split_location_without_line():
    assert split_location("pkg@1.0.0") == ("pkg@1.0.0", None)
    assert split_location("app/x.ts:abc") == ("app/x.ts:abc", None)


def test_window_is_fifteen_lines_each_side(tmp_path):
    app = _app(tmp_path)
    ctx = code_context(app, "app/routes/login.ts:20")
    assert ctx["file"] == "app/routes/login.ts"
    assert ctx["line"] == 20
    assert [l["n"] for l in ctx["lines"]] == list(range(5, 36))
    assert ctx["lines"][15] == {"n": 20, "text": "line 20"}


def test_window_is_clamped_at_file_edges(tmp_path):
    app = _app(tmp_path)
    assert [l["n"] for l in code_context(app, "app/routes/login.ts:1")["lines"]][0] == 1
    assert [l["n"] for l in code_context(app, "app/routes/login.ts:40")["lines"]][-1] == 40


def test_leading_slash_is_accepted(tmp_path):
    app = _app(tmp_path)
    assert code_context(app, "/app/routes/login.ts:3")["file"] == "app/routes/login.ts"


def test_traversal_outside_app_is_refused(tmp_path):
    app = _app(tmp_path)
    (tmp_path / "secret.txt").write_text("outside\n", encoding="utf-8")
    assert code_context(app, "app/../secret.txt:1") is None
    assert code_context(app, "/secret.txt:1") is None


def test_symlink_escape_is_refused(tmp_path):
    app = _app(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")
    (app / "link.txt").symlink_to(outside)
    assert code_context(app, "app/link.txt:1") is None


def test_missing_line_line_zero_and_past_eof_give_none(tmp_path):
    app = _app(tmp_path)
    assert code_context(app, "app/routes/login.ts") is None
    assert code_context(app, "app/routes/login.ts:0") is None
    assert code_context(app, "app/routes/login.ts:999") is None
    assert code_context(app, "app/routes/missing.ts:1") is None


def test_long_lines_are_cut(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "min.js").write_text("x" * 5000 + "\n", encoding="utf-8")
    ctx = code_context(app, "app/min.js:1")
    assert len(ctx["lines"][0]["text"]) == MAX_LINE_CHARS


def _tf(tmp_path, count=200):
    app = tmp_path / "app" / "infrastructure" / "terraform"
    app.mkdir(parents=True)
    (app / "networking.tf").write_text("".join(f"resource line {n}\n" for n in range(1, count + 1)), encoding="utf-8")
    return tmp_path / "app"


def test_a_file_with_a_gitleaks_finding_is_redacted_in_its_whole_window(tmp_path):
    # the networking.tf:160 / :171 shape: a Semgrep finding at 160, a Gitleaks secret at 171.
    # The window starts at 145, before the secret, and it is still all placeholder: the start line can drift.
    app = _tf(tmp_path)
    ctx = code_context(app, "app/infrastructure/terraform/networking.tf:160", gitleaks_lines=(171,))
    texts = [entry["text"] for entry in ctx["lines"]]
    assert len(texts) == 31
    assert all(text == REDACTED for text in texts)


def test_a_line_zero_gitleaks_finding_removes_the_whole_file(tmp_path):
    app = _tf(tmp_path)
    assert code_context(app, "app/infrastructure/terraform/networking.tf:160", gitleaks_lines=(0, 171)) is None


def test_a_secret_like_semgrep_rule_redacts_its_own_line(tmp_path):
    app = _tf(tmp_path)
    ctx = code_context(app, "app/infrastructure/terraform/networking.tf:10", rule_id="javascript.lang.security.hardcoded-secret.jwt")
    by_n = {entry["n"]: entry["text"] for entry in ctx["lines"]}
    assert by_n[10] == REDACTED_FLAGGED
    assert by_n[9] == "resource line 9" and by_n[11] == "resource line 11"


def test_an_ordinary_semgrep_rule_keeps_its_line(tmp_path):
    app = _tf(tmp_path)
    ctx = code_context(app, "app/infrastructure/terraform/networking.tf:10", rule_id="javascript.express.xss")
    assert {e["n"]: e["text"] for e in ctx["lines"]}[10] == "resource line 10"


def test_gitleaks_index_is_keyed_on_the_resolved_path(tmp_path):
    from advisor.units import gitleaks_index

    app = _tf(tmp_path)
    triage = {
        "findings": [{"tool": "gitleaks", "location": "./app/infrastructure/terraform/networking.tf:171"}],
        "waived": [{"finding": {"tool": "gitleaks", "location": "/app/infrastructure/terraform/networking.tf:0"}}],
    }
    index = gitleaks_index(triage, app)
    key = str((tmp_path / "app" / "infrastructure" / "terraform" / "networking.tf").resolve())
    assert index == {key: (0, 171)}


def test_a_dot_slash_location_matches_the_semgrep_location_and_redacts(tmp_path):
    from advisor.units import gitleaks_index

    app = _tf(tmp_path)
    triage = {"findings": [{"tool": "gitleaks", "location": "./app/infrastructure/terraform/networking.tf:171"}], "waived": []}
    index = gitleaks_index(triage, app)
    ctx = code_context(app, "app/infrastructure/terraform/networking.tf:160", gitleaks_lines=index[str((tmp_path / "app/infrastructure/terraform/networking.tf").resolve())])
    assert all(entry["text"] == REDACTED for entry in ctx["lines"])
