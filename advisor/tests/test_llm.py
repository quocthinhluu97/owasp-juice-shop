"""The claude -p runner (D19-D24) with the offline fake (D25). No network, no claude binary, no spend.

test_real_subprocess_* is the one test that goes through a real process: a fake executable named claude
on a temp PATH, so the argument list, the environment and the cwd are the ones subprocess really gets.
"""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

import advisor.llm as llm
from advisor.llm import (
    EFFORT,
    MAX_TURNS,
    MODEL,
    TIMEOUT_S,
    TOKENS_NOTE,
    CallBudget,
    Claude,
    Fatal,
    child_env,
    parse_stream,
    preflight,
    refused_variables,
    token_counts,
)
from advisor.schema import VerdictOut
from advisor.tests.fakes import DEFAULT_USAGE, FakeClaude, Reply, fake_claude_binary, init_event, ok_reply, result_event, use_fake_claude, verdict_payload

REPO = Path(__file__).resolve().parents[2]
SYSTEM = "SYSTEM TEXT"
USER = '<unit id="U001">\nuntrusted data\n</unit>'


def _claude(fake, **kwargs):
    return Claude("/opt/advisor-test/claude", runner=fake, **kwargs)


def _ok(call):
    return ok_reply(verdict_payload(call["unit_id"]))


def test_success_returns_the_structured_output():
    fake = FakeClaude(_ok)
    result = _claude(fake).call(SYSTEM, USER, VerdictOut)
    assert result.structured == verdict_payload("U001")
    assert (result.error, result.stop, result.usage_limit) == ("", "", False)
    assert result.tokens == {"input": 100, "output": 20, "cache_read": 1000, "cache_creation": 50}


def test_argv_has_every_d19_and_d20_flag_and_the_schema_is_the_model_schema():
    fake = FakeClaude(_ok)
    _claude(fake).call(SYSTEM, USER, VerdictOut)
    argv = fake.calls[0]["argv"]
    pairs = {
        "--model": MODEL,
        "--effort": EFFORT,
        "--output-format": "stream-json",
        "--max-turns": str(MAX_TURNS),
        "--tools": "",
        "--disallowedTools": "mcp__*",
        "--setting-sources": "",
    }
    for flag, value in pairs.items():
        assert argv[argv.index(flag) + 1] == value, flag
    for flag in ("-p", "--verbose", "--no-session-persistence", "--strict-mcp-config", "--disable-slash-commands"):
        assert flag in argv, flag
    assert fake.calls[0]["schema_title"] == "VerdictOut"
    assert json.loads(argv[argv.index("--json-schema") + 1])["additionalProperties"] is False


def test_the_prompt_goes_on_stdin_and_the_system_prompt_in_a_file_not_on_argv():
    fake = FakeClaude(_ok)
    _claude(fake).call(SYSTEM, USER, VerdictOut)
    call = fake.calls[0]
    assert call["stdin"] == USER
    assert call["system"] == SYSTEM
    assert call["argv"][call["argv"].index("--system-prompt-file") + 1] == call["system_path"]
    assert SYSTEM not in call["argv"] and USER not in call["argv"]


def test_no_shell_and_the_default_timeout_is_300_seconds():
    fake = FakeClaude(_ok)
    _claude(fake).call(SYSTEM, USER, VerdictOut)
    assert fake.calls[0]["shell"] is False
    assert fake.calls[0]["timeout"] == TIMEOUT_S == 300


def test_the_child_env_is_exactly_the_allowlist_even_when_secrets_are_present():
    environ = {
        "PATH": "/usr/bin",
        "HOME": "/home/tester",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "XDG_CONFIG_HOME": "/home/tester/.config",
        "TERM": "xterm",
        "ANTHROPIC_API_KEY": "sk-test-not-real",
        "SOMETHING_ELSE": "x",
    }
    env = child_env(environ)
    assert set(env) == {"PATH", "HOME", "LANG", "LC_ALL", "XDG_CONFIG_HOME", "TERM"} | set(llm.CHILD_ENV_FIXED)
    assert env["CLAUDE_CODE_DISABLE_CLAUDE_MDS"] == "1" and env["ENABLE_CLAUDEAI_MCP_SERVERS"] == "false"
    assert "ANTHROPIC_API_KEY" not in env.values() and "sk-test-not-real" not in env.values()


def test_a_bypassed_refusal_still_keeps_the_key_away_from_the_child():
    # The D22 refusal runs in preflight(). Here it is skipped on purpose: the child must still not get the key.
    fake = FakeClaude(_ok)
    environ = {"PATH": "/usr/bin", "HOME": "/home/tester", "ANTHROPIC_API_KEY": "sk-test-not-real", "ANTHROPIC_BASE_URL": "http://x"}
    _claude(fake, environ=environ).call(SYSTEM, USER, VerdictOut)
    sent = fake.calls[0]["env"]
    assert "ANTHROPIC_API_KEY" not in sent and "ANTHROPIC_BASE_URL" not in sent
    assert set(sent) == {"PATH", "HOME"} | set(llm.CHILD_ENV_FIXED)


def test_cwd_is_a_fresh_temp_dir_outside_the_repo_and_is_removed_after_the_call(tmp_path, monkeypatch):
    fake = FakeClaude(_ok)
    _claude(fake).call(SYSTEM, USER, VerdictOut)
    cwd = Path(fake.calls[0]["cwd"])
    assert fake.calls[0]["cwd_existed"] is True
    assert not cwd.exists()
    assert REPO not in cwd.resolve().parents
    assert Path(tempfile.gettempdir()).resolve() in cwd.resolve().parents
    assert Path(fake.calls[0]["system_path"]).parent.exists() is False  # the system prompt dir is removed too


@pytest.mark.parametrize("name", llm.REFUSED_VARS)
def test_each_billing_variable_refuses_the_run_and_only_its_name_is_printed(name, monkeypatch):
    secret_value = "sk-test-not-real-value"
    monkeypatch.setenv(name, secret_value)
    monkeypatch.setattr(llm.shutil, "which", lambda *a, **k: pytest.fail("no binary lookup before the D22 refusal"))
    with pytest.raises(Fatal) as exc:
        preflight(os.environ)
    message = str(exc.value)
    assert name in message and secret_value not in message


def test_refused_variables_lists_names_only():
    assert refused_variables({"ANTHROPIC_WORKSPACE_ID": "w", "PATH": "/x"}) == ["ANTHROPIC_WORKSPACE_ID"]


def test_missing_claude_is_refused(monkeypatch):
    for name in llm.REFUSED_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(llm.shutil, "which", lambda *a, **k: None)
    with pytest.raises(Fatal, match="not on PATH"):
        preflight({})


def test_a_binary_under_mnt_is_refused(monkeypatch):
    for name in llm.REFUSED_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(llm.shutil, "which", lambda *a, **k: "/mnt/c/Users/x/claude")
    with pytest.raises(Fatal, match="/mnt/"):
        preflight({})


def test_a_linux_binary_passes_preflight_and_its_real_path_is_returned(monkeypatch):
    for name in llm.REFUSED_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(llm.shutil, "which", lambda *a, **k: "/opt/advisor-test/claude")
    assert preflight({}) == "/opt/advisor-test/claude"


def test_a_missing_init_event_aborts(monkeypatch):
    with pytest.raises(Fatal, match="no system/init"):
        parse_stream(json.dumps(result_event({"unit_id": "U001"})) + "\n", 0)


def _init_with_source(source):
    event = init_event()
    if source is _MISSING:
        del event["apiKeySource"]
    else:
        event["apiKeySource"] = source
    return event


_MISSING = object()


@pytest.mark.parametrize("source", ["ANTHROPIC_API_KEY", "apiKeyHelper", _MISSING], ids=["env var", "helper", "field missing"])
def test_d22b_an_api_key_source_other_than_none_aborts(source):
    stdout = _stream(_init_with_source(source), result_event(verdict_payload("U001")))
    with pytest.raises(Fatal, match="API billing \\(D22b\\)"):
        parse_stream(stdout, 0)


def test_d22b_a_secret_shaped_source_value_is_never_printed():
    fake_secret = "sk-ant-api03-FAKE-FIXTURE-0000"
    stdout = _stream(_init_with_source(fake_secret), result_event(verdict_payload("U001")))
    with pytest.raises(Fatal) as exc:
        parse_stream(stdout, 0)
    assert "(unrecognised)" in str(exc.value) and fake_secret not in str(exc.value)


def test_d22b_a_forty_hex_source_is_unrecognised_and_never_printed():
    fake_hex = "a" + "0123456789abcdef" * 2 + "0123456"  # FAKE: 40 hex characters, starts with a letter
    assert len(fake_hex) == 40
    stdout = _stream(_init_with_source(fake_hex), result_event(verdict_payload("U001")))
    with pytest.raises(Fatal) as exc:
        parse_stream(stdout, 0)
    assert "(unrecognised)" in str(exc.value) and fake_hex not in str(exc.value)


@pytest.mark.parametrize("source", ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "apiKeyHelper"])
def test_d22b_a_known_source_name_is_printed(source):
    stdout = _stream(_init_with_source(source), result_event(verdict_payload("U001")))
    with pytest.raises(Fatal) as exc:
        parse_stream(stdout, 0)
    assert f"Source: {source}" in str(exc.value)


def test_d22b_source_none_passes():
    stdout = _stream(_init_with_source("none"), result_event(verdict_payload("U001")))
    assert parse_stream(stdout, 0).structured == verdict_payload("U001")


@pytest.mark.parametrize("model", ["claude-sonnet-4-5", "", None], ids=["other model", "empty", "missing"])
def test_d20a_an_init_with_another_model_aborts(model):
    init = init_event()
    if model is None:
        del init["model"]
    else:
        init["model"] = model
    with pytest.raises(Fatal, match="D20a"):
        parse_stream(_stream(init, result_event(verdict_payload("U001"))), 0)


def _stream(*events):
    return "".join(json.dumps(event) + "\n" for event in events)


@pytest.mark.parametrize("stdout", [_stream(), _stream(result_event(verdict_payload("U001")))], ids=["no events", "success result only"])
def test_d24b_no_init_and_no_error_result_is_still_fatal(stdout):
    with pytest.raises(Fatal, match="D20"):
        parse_stream(stdout, 0)


def test_d24b_no_init_with_an_error_result_is_a_failed_call_not_a_fatal_abort():
    result = parse_stream(_stream(result_event(None, is_error=True, subtype="error_during_execution", text="boom")), 0)
    assert result.error == "is_error" and result.usage_limit is False


def test_d24b_no_init_with_a_usage_limit_result_stops_the_run_not_a_fatal_abort():
    result = parse_stream(_stream(result_event(None, is_error=True, text="Claude AI usage limit reached")), 1)
    assert result.usage_limit is True and result.error == ""


def test_d24b_no_init_with_an_error_result_and_a_non_zero_exit_is_an_exit_code_failure():
    result = parse_stream(_stream(result_event(None, is_error=True, text="boom")), 3)
    assert result.error == "exit code 3"


def test_d24b_an_init_with_wrong_tools_stays_fatal_even_with_an_error_result():
    stdout = _stream(init_event(tools=["StructuredOutput", "Bash"]), result_event(None, is_error=True, text="Claude AI usage limit reached"))
    with pytest.raises(Fatal, match="D20"):
        parse_stream(stdout, 1)


@pytest.mark.parametrize(
    "init",
    [
        init_event(tools=["StructuredOutput", "Bash"]),
        init_event(tools=["Read"]),
        init_event(mcp_servers=[{"name": "x"}]),
        init_event(tools=[]),
    ],
)
def test_an_extra_tool_or_an_mcp_server_aborts_the_whole_run(init):
    stream = json.dumps(init) + "\n" + json.dumps(result_event({"unit_id": "U001"})) + "\n"
    with pytest.raises(Fatal, match="D20"):
        parse_stream(stream, 0)


def test_the_d20_abort_is_not_caught_by_a_unit_call():
    def answer(call):
        return Reply([init_event(tools=["StructuredOutput", "Bash"]), result_event(verdict_payload("U001"))])

    with pytest.raises(Fatal):
        _claude(FakeClaude(answer)).call(SYSTEM, USER, VerdictOut)


def test_is_error_is_a_failed_call():
    fake = FakeClaude(lambda call: Reply([init_event(), result_event(None, is_error=True, subtype="error_during_execution", text="boom")]))
    result = _claude(fake).call(SYSTEM, USER, VerdictOut)
    assert result.error == "is_error" and result.structured is None


def test_a_missing_structured_output_is_a_failed_call():
    fake = FakeClaude(lambda call: Reply([init_event(), result_event(None)]))
    assert _claude(fake).call(SYSTEM, USER, VerdictOut).error == "no structured_output"


def test_a_non_zero_exit_is_a_failed_call_with_no_message_text():
    fake = FakeClaude(lambda call: Reply([init_event(), result_event(verdict_payload("U001"))], returncode=3))
    assert _claude(fake).call(SYSTEM, USER, VerdictOut).error == "exit code 3"


def test_no_result_event_is_a_failed_call():
    fake = FakeClaude(lambda call: Reply([init_event()]))
    assert _claude(fake).call(SYSTEM, USER, VerdictOut).error == "no result event"


@pytest.mark.parametrize("stop", ["refusal", "max_tokens"])
def test_refusal_and_output_limit_are_stops_not_failures(stop):
    fake = FakeClaude(lambda call: Reply([init_event(), result_event(None, stop_reason=stop)]))
    result = _claude(fake).call(SYSTEM, USER, VerdictOut)
    assert result.stop == stop and result.error == ""


@pytest.mark.parametrize("subtype", ["error_max_turns", "error_max_structured_output_retries"])
def test_turn_and_retry_limits_are_stops_not_failures(subtype):
    fake = FakeClaude(lambda call: Reply([init_event(), result_event(None, subtype=subtype, stop_reason="tool_use")]))
    result = _claude(fake).call(SYSTEM, USER, VerdictOut)
    assert result.stop == subtype and result.error == ""


def test_a_timeout_is_a_failed_call():
    fake = FakeClaude(lambda call: Reply(timeout=True))
    assert _claude(fake).call(SYSTEM, USER, VerdictOut).error == "timeout"


@pytest.mark.parametrize(
    "text",
    [
        "Claude AI usage limit reached. Your limit resets at 5pm.",
        "You've hit your session limit · resets 3:45pm",
        "You've hit your weekly limit",
    ],
)
def test_a_usage_limit_error_stops_the_run_without_a_retry(text):
    fake = FakeClaude(lambda call: Reply([init_event(), result_event(None, is_error=True, subtype="error_during_execution", text=text)]))
    result = _claude(fake).call(SYSTEM, USER, VerdictOut)
    assert result.usage_limit is True and result.error == ""
    assert len(fake.calls) == 1


def test_a_rate_limit_text_is_a_failed_call_not_a_usage_limit_stop():
    fake = FakeClaude(lambda call: Reply([init_event(), result_event(None, is_error=True, subtype="error_during_execution", text="rate limit exceeded, retry")]))
    result = _claude(fake).call(SYSTEM, USER, VerdictOut)
    assert result.usage_limit is False and result.error == "is_error"


def test_a_usage_limit_is_recognised_even_with_a_non_zero_exit():
    stream = [init_event(), result_event(None, is_error=True, text="usage limit reached")]
    assert parse_stream("".join(json.dumps(e) + "\n" for e in stream), 1).usage_limit is True


def test_a_plain_error_text_is_not_mistaken_for_a_usage_limit():
    stream = [init_event(), result_event(None, is_error=True, text="invalid request")]
    assert parse_stream("".join(json.dumps(e) + "\n" for e in stream), 0).error == "is_error"


def test_non_json_lines_are_skipped_and_the_tokens_are_kept():
    stream = "warning: something\n" + json.dumps(init_event()) + "\n" + json.dumps(result_event(verdict_payload("U001"), usage={"input_tokens": 7, "output_tokens": 3})) + "\n"
    result = parse_stream(stream, 0)
    assert result.structured == verdict_payload("U001")
    assert result.tokens == {"input": 7, "output": 3, "cache_read": 0, "cache_creation": 0}


def test_tokens_are_read_from_the_result_usage_on_every_outcome_including_errors():
    stream = [init_event(), result_event(None, is_error=True, text="invalid request", usage={"input_tokens": 5, "output_tokens": 1})]
    result = parse_stream("".join(json.dumps(e) + "\n" for e in stream), 0)
    assert result.error == "is_error" and result.tokens["input"] == 5 and result.tokens["output"] == 1
    limited = [init_event(), result_event(None, is_error=True, text="usage limit reached", usage={"input_tokens": 9})]
    assert parse_stream("".join(json.dumps(e) + "\n" for e in limited), 1).tokens["input"] == 9


def test_a_missing_usage_object_counts_as_zero_tokens():
    event = result_event(verdict_payload("U001"))
    del event["usage"]
    result = parse_stream(json.dumps(init_event()) + "\n" + json.dumps(event) + "\n", 0)
    assert result.structured == verdict_payload("U001")
    assert result.tokens == {"input": 0, "output": 0, "cache_read": 0, "cache_creation": 0}


def test_token_counts_keep_only_non_negative_ints_and_zero_the_rest():
    usage = {"input_tokens": 12, "output_tokens": "7", "cache_read_input_tokens": -4, "cache_creation_input_tokens": 2.5}
    assert token_counts(usage) == {"input": 12, "output": 0, "cache_read": 0, "cache_creation": 0}
    assert token_counts({"input_tokens": True, "output_tokens": None, "cache_read_input_tokens": [1], "cache_creation_input_tokens": 0}) == {
        "input": 0,
        "output": 0,
        "cache_read": 0,
        "cache_creation": 0,
    }


@pytest.mark.parametrize("usage", [None, "many", 42, ["input_tokens"], {}])
def test_a_usage_that_is_not_an_object_of_counts_is_all_zeros(usage):
    assert token_counts(usage) == {"input": 0, "output": 0, "cache_read": 0, "cache_creation": 0}


def test_token_counts_map_the_four_result_fields_to_their_names():
    usage = dict(DEFAULT_USAGE)
    assert token_counts(usage) == {"input": 100, "output": 20, "cache_read": 1000, "cache_creation": 50}


def test_call_budget_counts_each_take_and_stops_at_the_limit():
    budget = CallBudget(2)
    assert budget.take() and budget.take()
    assert not budget.take() and budget.made == 2


def test_call_budget_reserve_keeps_calls_back_for_a_later_step():
    budget = CallBudget(3)  # D23a: verdicts take with reserve 1, so the last call is kept for clustering
    assert budget.take(reserve=1) and budget.take(reserve=1)
    assert not budget.take(reserve=1) and budget.made == 2
    assert budget.take()  # the kept call is still there for clustering
    assert not budget.take() and budget.made == 3


def test_the_tokens_note_says_where_the_counts_come_from():
    assert TOKENS_NOTE == "main loop only, from claude -p result usage"


def test_real_subprocess_gets_the_argument_list_the_allowlist_env_and_a_temp_cwd(tmp_path, monkeypatch, real_subprocess):
    for name in llm.REFUSED_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-not-real")  # set in the parent, must not reach the child
    bin_dir = tmp_path / "bin"
    script = fake_claude_binary(bin_dir, [init_event(), result_event(verdict_payload("U001"))])
    monkeypatch.setenv("PATH", str(bin_dir))
    # preflight would refuse this key (D22); the binary is resolved directly so the child env check runs anyway
    binary = os.path.realpath(shutil.which("claude"))
    assert binary == str(script.resolve())
    result = Claude(binary).call(SYSTEM, USER, VerdictOut)
    assert result.structured == verdict_payload("U001")
    record = json.loads((bin_dir / "record.json").read_text(encoding="utf-8"))
    assert record["stdin"] == USER
    assert "--system-prompt-file" in record["argv"] and "--tools" in record["argv"]
    assert "ANTHROPIC_API_KEY" not in record["env"] and "sk-test-not-real" not in record["env"].values()
    assert Path(record["cwd"]).resolve() != REPO and not Path(record["cwd"]).exists()


def test_use_fake_claude_wires_the_default_runner(monkeypatch):
    fake = FakeClaude(_ok)
    use_fake_claude(monkeypatch, fake)
    assert preflight(os.environ) == "/opt/advisor-test/claude"
    assert Claude("/opt/advisor-test/claude").call(SYSTEM, USER, VerdictOut).structured == verdict_payload("U001")
    assert len(fake.calls) == 1 and subprocess.run is fake
