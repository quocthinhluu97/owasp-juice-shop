"""Offline fakes for `claude -p` (phase 10 D25). Nothing is started and nothing leaves the process.

FakeClaude stands in for subprocess.run. It records each call (argv, stdin, cwd and whether it existed
during the call, environment, shell flag, timeout, the system prompt it was pointed at) and replays
stream-json lines shaped like the S1a spike output. fake_claude_binary() writes a real executable for the
one test that goes through a real subprocess.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from advisor.llm import MODEL, REFUSED_VARS

UNIT_RE = re.compile(r'<unit id="(U\d+)">')


def init_event(tools: list[str] | None = None, mcp_servers: list[Any] | None = None) -> dict[str, Any]:
    """The system/init event. Defaults are what the spike saw: tools ["StructuredOutput"], no MCP servers."""
    return {
        "type": "system",
        "subtype": "init",
        "tools": ["StructuredOutput"] if tools is None else tools,
        "mcp_servers": [] if mcp_servers is None else mcp_servers,
        "model": MODEL,
        "apiKeySource": "none",
    }


# The usage object of a result event (D23b). Distinct numbers so a test can tell which field was summed.
DEFAULT_USAGE = {"input_tokens": 100, "output_tokens": 20, "cache_read_input_tokens": 1000, "cache_creation_input_tokens": 50}


def result_event(
    structured: Any = None,
    *,
    stop_reason: str = "end_turn",
    subtype: str = "success",
    is_error: bool = False,
    text: str = "",
    usage: Any = DEFAULT_USAGE,
) -> dict[str, Any]:
    """The result event. Spike success: subtype success, is_error false, num_turns 2, structured_output set.
    `usage` is set as given, so a test can pass a malformed value (or delete the key from the event)."""
    event: dict[str, Any] = {
        "type": "result",
        "subtype": subtype,
        "is_error": is_error,
        "num_turns": 2,
        "stop_reason": stop_reason,
        "result": text,
        "usage": dict(usage) if isinstance(usage, dict) else usage,
    }
    if structured is not None:
        event["structured_output"] = structured
    return event


@dataclass
class Reply:
    lines: list[dict[str, Any]] = field(default_factory=list)
    returncode: int = 0
    timeout: bool = False  # raise subprocess.TimeoutExpired instead of returning


def ok_reply(structured: Any, **kwargs: Any) -> Reply:
    return Reply([init_event(), result_event(structured, **kwargs)])


def verdict_payload(unit_id: str, label: str = "actionable", reason: str = "fixture reason", cited: str = "") -> dict[str, Any]:
    return {"unit_id": unit_id, "label": label, "reason": reason, "cited": cited}


class FakeClaude:
    """Use as the runner: FakeClaude(answer) is passed as subprocess.run. answer(call) returns a Reply."""

    def __init__(self, answer: Callable[[dict[str, Any]], Reply]) -> None:
        self.answer = answer
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        system_path = argv[argv.index("--system-prompt-file") + 1]
        with open(system_path, encoding="utf-8") as fh:
            system = fh.read()
        schema = json.loads(argv[argv.index("--json-schema") + 1])
        stdin = kwargs.get("input") or ""
        cwd = kwargs.get("cwd")
        call = {
            "argv": list(argv),
            "stdin": stdin,
            "cwd": cwd,
            "cwd_existed": bool(cwd) and os.path.isdir(cwd),
            "env": kwargs.get("env"),
            "shell": kwargs.get("shell", False),
            "timeout": kwargs.get("timeout"),
            "system": system,
            "system_path": system_path,
            "schema_title": schema.get("title"),
            "unit_id": (UNIT_RE.search(stdin) or [None, None])[1],
        }
        self.calls.append(call)
        reply = self.answer(call)
        if reply.timeout:
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"))
        stdout = "".join(json.dumps(event) + "\n" for event in reply.lines)
        return subprocess.CompletedProcess(argv, reply.returncode, stdout, "")

    def calls_for(self, title: str) -> list[dict[str, Any]]:
        return [c for c in self.calls if c["schema_title"] == title]


def label_everything(label: str = "actionable", reason: str = "fixture reason", cited: str = "", usage: Any = DEFAULT_USAGE) -> Callable[[dict[str, Any]], Reply]:
    """Every verdict call gets `label`. The cluster call groups U001 with an unknown id (U999)."""

    def answer(call: dict[str, Any]) -> Reply:
        if call["schema_title"] == "ClustersOut":
            clusters = {"clusters": [{"name": "shared", "summary": "one cause", "member_ids": ["U001", "U999"]}]}
            return ok_reply(clusters, usage=usage)
        return ok_reply(verdict_payload(call["unit_id"], label, reason, cited), usage=usage)

    return answer


def use_fake_claude(monkeypatch: Any, fake: FakeClaude, binary: str = "/opt/advisor-test/claude") -> None:
    """Route Claude's default runner to `fake`, let the binary check pass, and clear the D22 names for this test."""
    import advisor.llm as llm

    for name in REFUSED_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(llm.shutil, "which", lambda name, *a, **k: binary)
    monkeypatch.setattr(llm.subprocess, "run", fake)


def fake_claude_binary(bin_dir: Path, lines: list[dict[str, Any]], returncode: int = 0) -> Path:
    """A real executable named claude that prints `lines` as stream-json and records its argv, stdin, cwd and env.

    The shebang is this interpreter. The replay and the record live beside the script, so the child's
    environment (an allowlist) doesn't need to carry anything.
    """
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "claude"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "here = os.path.dirname(os.path.abspath(__file__))\n"
        "spec = json.load(open(os.path.join(here, 'replay.json'), encoding='utf-8'))\n"
        "data = sys.stdin.read()\n"
        "rec = {'argv': sys.argv[1:], 'stdin': data, 'cwd': os.getcwd(), 'env': dict(os.environ)}\n"
        "json.dump(rec, open(os.path.join(here, 'record.json'), 'w', encoding='utf-8'))\n"
        "for line in spec['lines']:\n"
        "    print(json.dumps(line))\n"
        "sys.exit(spec['returncode'])\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    (bin_dir / "replay.json").write_text(json.dumps({"lines": lines, "returncode": returncode}), encoding="utf-8")
    return script
