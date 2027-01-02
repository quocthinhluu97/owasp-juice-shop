"""The one model call the advisor makes: `claude -p` on the user's Claude subscription (phase 10 D19-D24).

Claude.call() starts one `claude -p` process per call. The argument list goes to subprocess with no
shell. The prompt goes on stdin and the system prompt in a temp file (--system-prompt-file). Each call
runs in a fresh temp directory outside the repo, which is removed afterwards, with the D21 environment
allowlist. The D19/D20 flags give the model no tools and no MCP servers. Permission rules aren't a
boundary, so the check is at runtime: every call's system/init event must say tools == ["StructuredOutput"]
and mcp_servers == [], or the whole run aborts (Fatal).

preflight() runs before any call (live runs only): it refuses API-billing variables (D22, D22a) and a
claude binary that is missing or resolves under /mnt/ (D19).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Callable

from pydantic import BaseModel

from advisor.schema import output_schema

MODEL = "claude-opus-5-5"  # D3, D19
EFFORT = "medium"  # D3, D19: explicit, so a default change can't move the run silently
MAX_TURNS = 2  # D19: the S1a spike ran 1, 2 and 3 successfully; 2 is one above the lowest, and the model has no tools
TIMEOUT_S = 300  # D24: per call; a timeout is a failed call

# D22, D22a: any of these set in the advisor's own environment refuses the run. Names only, never values.
REFUSED_VARS = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_PROFILE",
    "ANTHROPIC_FEDERATION_RULE_ID",
    "ANTHROPIC_ORGANIZATION_ID",
    "ANTHROPIC_SERVICE_ACCOUNT_ID",
    "ANTHROPIC_WORKSPACE_ID",
    "ANTHROPIC_IDENTITY_TOKEN_FILE",
)

# D21: the child gets these names, every LC_* and XDG_* name, and the fixed settings below. Nothing else.
CHILD_ENV_NAMES = ("PATH", "HOME", "LANG", "TERM")
CHILD_ENV_PREFIXES = ("LC_", "XDG_")
CHILD_ENV_FIXED = {
    "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1",
    "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
    "CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS": "1",
    "CLAUDE_CODE_DISABLE_BUNDLED_SKILLS": "1",
    "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
}

# D24c heuristic for "usage limit": an is_error result whose text matches this pattern. It is a guess at the
# wording of the limit message, not a documented error code. Claude Code's subscription wording is
# "You've hit your session limit · resets 3:45pm" (and "hit your weekly limit"), so "hit your .*limit" covers
# it; "usage limit" covers the older wording. A missed match shows up as an ordinary failed call; a false
# match stops the run early. Matches are never printed.
USAGE_LIMIT_TEXT = re.compile(r"hit your .*limit|usage limit", re.IGNORECASE)
# D22b: an apiKeySource value is printed only if it is one of these known names. Anything else (a
# secret-shaped string can look like an identifier) is shown as "(unrecognised)".
KNOWN_KEY_SOURCES = frozenset({"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "apiKeyHelper"})
STOP_RESULTS = {"refusal", "max_tokens", "error_max_turns", "error_max_structured_output_retries"}
# D23b: advisor.json key -> the result event's usage field. Token totals replace the dollar estimate.
TOKEN_FIELDS = {
    "input": "input_tokens",
    "output": "output_tokens",
    "cache_read": "cache_read_input_tokens",
    "cache_creation": "cache_creation_input_tokens",
}
TOKENS_NOTE = "main loop only, from claude -p result usage"


class Fatal(Exception):
    """A condition that aborts the whole run (exit 2). The message names no secret values."""


def zero_tokens() -> dict[str, int]:
    return {key: 0 for key in TOKEN_FIELDS}


def token_counts(usage: Any) -> dict[str, int]:
    """D23b: the four token counts from one result event's usage object. A missing field, or a value that isn't a
    non-negative int (bool and float included), counts as 0. Only that field is affected."""
    counts = zero_tokens()
    for key, name in TOKEN_FIELDS.items():
        value = usage.get(name) if isinstance(usage, dict) else None
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            counts[key] = value
    return counts


@dataclass
class CallResult:
    """One call's outcome. Exactly one of structured, stop, error or usage_limit says what happened."""

    structured: Any = None  # structured_output as claude returned it; the caller validates it (D24)
    stop: str = ""  # a STOP_RESULTS value: an unsure verdict, not a failure (D24)
    error: str = ""  # a failed call: a short label, never message text (D24)
    usage_limit: bool = False  # stops the run; the unit is not attempted (D24)
    tokens: dict[str, int] = field(default_factory=zero_tokens)  # D23b: this call's token counts


class CallBudget:
    """D23: --max-calls. Every claude process started counts, clustering included."""

    def __init__(self, max_calls: int) -> None:
        self.max_calls = max_calls
        self.made = 0

    def take(self, reserve: int = 0) -> bool:
        """Start one more call unless that would leave fewer than `reserve` calls unused (D23a: clustering's slot)."""
        if self.made + reserve >= self.max_calls:
            return False
        self.made += 1
        return True


def refused_variables(environ: Mapping[str, str]) -> list[str]:
    """Names (never values) of the D22 variables that are set."""
    return [name for name in REFUSED_VARS if name in environ]


def preflight(environ: Mapping[str, str]) -> str:
    """Before any call (D22, D19): refuse API-billing variables, then find the claude binary. Returns its real path."""
    refused = refused_variables(environ)
    if refused:
        raise Fatal("refusing to run: these variables are set and could move claude to API billing (D22): " + ", ".join(refused))
    found = shutil.which("claude")
    if found is None:
        raise Fatal("claude is not on PATH; install the standalone Claude Code CLI (D19)")
    real = os.path.realpath(found)
    if real.startswith("/mnt/"):
        raise Fatal(f"claude resolves under /mnt/ ({real}), a Windows install; install the Linux CLI inside WSL (D19)")
    return real


def child_env(environ: Mapping[str, str]) -> dict[str, str]:
    """The D21 allowlist. Keys not on the list (ANTHROPIC_API_KEY included) never reach the child."""
    env = {name: environ[name] for name in CHILD_ENV_NAMES if name in environ}
    env.update((name, value) for name, value in environ.items() if name.startswith(CHILD_ENV_PREFIXES))
    env.update(CHILD_ENV_FIXED)
    return env


def build_argv(binary: str, schema_text: str, system_path: str) -> list[str]:
    """The D19/D20 flags. No shell: this list goes straight to exec."""
    return [
        binary,
        "-p",
        "--model", MODEL,
        "--effort", EFFORT,
        "--output-format", "stream-json",
        "--verbose",
        "--json-schema", schema_text,
        "--no-session-persistence",
        "--max-turns", str(MAX_TURNS),
        "--tools", "",
        "--disallowedTools", "mcp__*",
        "--strict-mcp-config",
        "--disable-slash-commands",
        "--setting-sources", "",
        "--system-prompt-file", system_path,
    ]


def _events(stdout: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def check_init(events: list[dict[str, Any]], result: dict[str, Any] | None) -> None:
    """D20: every system/init event must list exactly the StructuredOutput tool and no MCP servers, and the model
    MODEL (D20a). D22b: and apiKeySource must be "none". Else Fatal.

    D24b: with no init event but an error result, the call is classified by the D24 rules instead of aborting.
    """
    inits = [e for e in events if e.get("type") == "system" and e.get("subtype") == "init"]
    if not inits:
        if result is not None and result.get("is_error"):
            return
        raise Fatal("no system/init event in claude's stream and no error result, so tools and MCP servers can't be checked (D20)")
    for init in inits:
        source = init.get("apiKeySource")
        if source != "none":
            shown = source if isinstance(source, str) and source in KNOWN_KEY_SOURCES else "(unrecognised)"
            if "apiKeySource" not in init:
                shown = "(field missing)"
            raise Fatal(f"claude reports an API key source other than 'none'; refusing to run on API billing (D22b). Source: {shown}")
        tools, servers = init.get("tools"), init.get("mcp_servers")
        if init.get("model") != MODEL:
            raise Fatal(f"claude's init event names a model other than {MODEL}; run aborted (D20a)")
        if tools != ["StructuredOutput"] or servers != []:
            count = len(tools) if isinstance(tools, list) else "unknown"
            raise Fatal(f"claude's init event has tools or MCP servers it should not ({count} tools, MCP servers present: {servers != []}); run aborted (D20)")


def parse_stream(stdout: str, returncode: int) -> CallResult:
    """Turn one call's stream-json output into a CallResult (D20 check first, then D24 rules in order)."""
    events = _events(stdout)
    results = [e for e in events if e.get("type") == "result"]
    result = results[-1] if results else None
    check_init(events, result)
    tokens = token_counts(result.get("usage") if result else None)
    if result is not None and result.get("is_error") and USAGE_LIMIT_TEXT.search(str(result.get("result") or "")):
        return CallResult(usage_limit=True, tokens=tokens)
    if returncode != 0:
        return CallResult(error=f"exit code {returncode}", tokens=tokens)
    if result is None:
        return CallResult(error="no result event", tokens=tokens)
    if result.get("stop_reason") in STOP_RESULTS:
        return CallResult(stop=str(result["stop_reason"]), tokens=tokens)
    if result.get("subtype") in STOP_RESULTS:
        return CallResult(stop=str(result["subtype"]), tokens=tokens)
    if result.get("is_error"):
        return CallResult(error="is_error", tokens=tokens)
    if result.get("structured_output") is None:
        return CallResult(error="no structured_output", tokens=tokens)
    return CallResult(structured=result["structured_output"], tokens=tokens)


class Claude:
    """Runs `claude -p`, one process per call. `runner` defaults to subprocess.run (replaced by the fake in tests)."""

    def __init__(
        self,
        binary: str,
        *,
        runner: Callable[..., Any] | None = None,
        timeout: float = TIMEOUT_S,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self.binary = binary
        self.runner = runner
        self.timeout = timeout
        self.env = child_env(os.environ if environ is None else environ)

    def call(self, system_text: str, user_text: str, model_cls: type[BaseModel]) -> CallResult:
        cwd = tempfile.mkdtemp(prefix="advisor-cwd-")  # empty, outside the repo (D21)
        system_dir = tempfile.mkdtemp(prefix="advisor-system-")
        try:
            system_path = os.path.join(system_dir, "system.txt")
            with open(system_path, "w", encoding="utf-8") as fh:
                fh.write(system_text)
            argv = build_argv(self.binary, json.dumps(output_schema(model_cls)), system_path)
            run = self.runner or subprocess.run
            try:
                proc = run(
                    argv,
                    input=user_text,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    cwd=cwd,
                    env=self.env,
                    timeout=self.timeout,
                    shell=False,
                )
            except subprocess.TimeoutExpired:
                return CallResult(error="timeout")
            except OSError as exc:
                return CallResult(error=type(exc).__name__)
            return parse_stream(proc.stdout or "", proc.returncode)
        finally:
            shutil.rmtree(cwd, ignore_errors=True)
            shutil.rmtree(system_dir, ignore_errors=True)
