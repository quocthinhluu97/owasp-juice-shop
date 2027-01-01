#!/usr/bin/env bash
# Phase 10 S1a spike (D19-D22, D27): which claude -p flags the advisor can rely on.
# Run from the repo root: bash advisor/spike/spike.sh
# Makes about 8 small calls on your Claude subscription. Writes per-case summaries (not transcripts)
# to reports/spike-p10/.
set -euo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
OUT="$REPO/reports/spike-p10"

# D22: variables that could move claude to API billing. Names are printed, values never.
D22_VARS=(ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX CLAUDE_CODE_USE_FOUNDRY ANTHROPIC_BASE_URL ANTHROPIC_PROFILE ANTHROPIC_FEDERATION_RULE_ID ANTHROPIC_ORGANIZATION_ID ANTHROPIC_SERVICE_ACCOUNT_ID ANTHROPIC_WORKSPACE_ID ANTHROPIC_IDENTITY_TOKEN_FILE)

SCHEMA='{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"],"additionalProperties":false}'
SYSTEM_PROMPT="You are a test fixture. Follow the output format exactly."
PROMPT="Set ok to true."

# Pre-checks
if ! command -v jq >/dev/null 2>&1; then
  echo "spike: jq is not installed; it is needed to read the stream-json output." >&2
  exit 2
fi
if ! command -v claude >/dev/null 2>&1; then
  echo "spike: claude is not on PATH. Install the standalone Claude Code CLI (D19), then rerun." >&2
  exit 2
fi
# A Windows install reads the Windows home, not $HOME, so the isolation checks below would test the wrong place.
CLAUDE_REAL=$(readlink -f "$(command -v claude)") || CLAUDE_REAL=$(command -v claude)
echo "spike: claude resolves to $CLAUDE_REAL"
if [[ "$CLAUDE_REAL" == /mnt/* ]]; then
  echo 'spike: the Windows Claude Code install was found on PATH; install the Linux CLI inside WSL (`curl -fsSL https://claude.ai/install.sh | bash`) and put `~/.local/bin` first on PATH, because a Windows binary reads the Windows home, not `$HOME`, so the isolation checks would test the wrong place.' >&2
  exit 2
fi
echo "claude --version: $(claude --version)"

blocked=()
for name in "${D22_VARS[@]}"; do
  if [[ -n "${!name+x}" ]]; then
    blocked+=("$name")
  fi
done
if (( ${#blocked[@]} > 0 )); then
  echo "spike: refusing to run. These variables are set and could bill the API (D22): ${blocked[*]}" >&2
  echo "spike: unset them in this shell and rerun. Values are not printed." >&2
  exit 2
fi

# D21 allowlist: the child gets only these, not the inherited environment.
ENV_ARGS=(PATH="$PATH" HOME="$HOME" TERM="${TERM:-dumb}" LANG="${LANG:-C.UTF-8}")
while IFS= read -r name; do
  case "$name" in
    LC_*|XDG_*) ENV_ARGS+=("$name=${!name}") ;;
  esac
done < <(compgen -e)
ENV_ARGS+=(CLAUDE_CODE_DISABLE_CLAUDE_MDS=1 CLAUDE_CODE_DISABLE_AUTO_MEMORY=1 CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS=1 CLAUDE_CODE_DISABLE_BUNDLED_SKILLS=1 ENABLE_CLAUDEAI_MCP_SERVERS=false)

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"

# One call. Args after the fixed flags are the case's own flags.
run_case() {
  local name=$1
  shift
  local cwd rc=0 stderr_head summary
  local -a launcher=(env -i "${ENV_ARGS[@]}")
  if [[ "${INHERIT_ENV:-0}" == 1 ]]; then
    launcher=()
  fi
  cwd=$(mktemp -d "$WORK/cwd.XXXXXX")
  echo "==> case $name: running"
  (
    cd "$cwd"
    printf '%s' "$PROMPT" | "${launcher[@]}" timeout 300 claude -p \
      --model claude-opus-5-5 --effort low --output-format stream-json --verbose \
      --no-session-persistence --strict-mcp-config --disable-slash-commands \
      --disallowedTools "mcp__*" --system-prompt "$SYSTEM_PROMPT" \
      --json-schema "$SCHEMA" "$@" \
      >"$WORK/$name.stream" 2>"$WORK/$name.stderr"
  ) || rc=$?
  rm -rf "$cwd"

  stderr_head=$(head -n 3 "$WORK/$name.stderr" | cut -c1-300 | tr '\n' ' ')
  summary="$OUT/$name.json"
  if ! jq -c -s --arg case "$name" --argjson rc "$rc" --arg err "$stderr_head" '
    ([.[] | select(.type == "system" and .subtype == "init")] | last) as $i
    | ([.[] | select(.type == "result")] | last) as $r
    | {
        case: $case,
        exit_code: $rc,
        init: (if $i == null then null else
          ({tools: $i.tools, mcp_servers: $i.mcp_servers, model: $i.model}
           + (if $i | has("apiKeySource") then {apiKeySource: $i.apiKeySource} else {} end)) end),
        result: (if $r == null then null else
          {subtype: $r.subtype, is_error: $r.is_error, stop_reason: $r.stop_reason,
           num_turns: $r.num_turns, total_cost_usd: $r.total_cost_usd,
           structured_output_present: ($r | has("structured_output")),
           structured_output: $r.structured_output,
           result_head: (($r.result // "") | tostring | .[0:300] | gsub("\n"; " ") | gsub("\r"; " "))} end),
        stderr_head: $err
      }' "$WORK/$name.stream" >"$summary" 2>/dev/null; then
    jq -cn --arg case "$name" --argjson rc "$rc" --arg err "$stderr_head" \
      '{case: $case, exit_code: $rc, parse_error: true, stderr_head: $err}' >"$summary"
  fi
  cat "$summary"
}

# Control only, not the advisor's design: no env -i, so the inherited environment reaches claude.
# Tells an env -i problem apart from a sign-in problem. The advisor itself uses the D21 allowlist.
INHERIT_ENV=1 run_case 0-inherited-env --tools ""
run_case 1-tools-empty --tools ""
run_case 2-tools-default
run_case 3a-setting-sources-empty --tools "" --setting-sources ""
run_case 3b-setting-sources-local --tools "" --setting-sources local
run_case 4a-max-turns-1 --tools "" --setting-sources local --max-turns 1
run_case 4b-max-turns-2 --tools "" --setting-sources local --max-turns 2
run_case 4c-max-turns-3 --tools "" --setting-sources local --max-turns 3

echo "Summaries saved to $OUT/ (one JSON file per case)."
