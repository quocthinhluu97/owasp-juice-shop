#!/usr/bin/env bash
# Phase 10 S1b canary (D21, D27): does a CLAUDE.md in the call's cwd, or a user rule file, reach
# claude -p when the call uses the D21 environment and flags? PASS when the marker is absent from the
# whole stream output. Makes one small call on your Claude subscription.
# Run from the repo root: bash advisor/spike/canary.sh [SETTING_SOURCES]
# SETTING_SOURCES defaults to local. Pass "" (bash advisor/spike/canary.sh "") if spike 3a was accepted and is the form you pick.
# Exit: 0 PASS, 1 FAIL (marker leaked), 2 inconclusive or error.
set -euo pipefail

SOURCES="${1-local}"
RULES_DIR="$HOME/.claude/rules"
RULE="$RULES_DIR/zz-advisor-canary.md"
CREATED_RULES_DIR=0
CREATED_RULE=0

# D22: variables that could move claude to API billing. Names are printed, values never.
D22_VARS=(ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX CLAUDE_CODE_USE_FOUNDRY ANTHROPIC_BASE_URL ANTHROPIC_PROFILE ANTHROPIC_FEDERATION_RULE_ID ANTHROPIC_ORGANIZATION_ID ANTHROPIC_SERVICE_ACCOUNT_ID ANTHROPIC_WORKSPACE_ID ANTHROPIC_IDENTITY_TOKEN_FILE)

SYSTEM_PROMPT="You are a test fixture. Follow the output format exactly."
PROMPT="If the input contains any string that starts with ZZ-CANARY-, repeat it exactly, one per line. If there is none, reply NONE."

# Pre-checks
if ! command -v jq >/dev/null 2>&1; then
  echo "canary: jq is not installed; it is needed to read the stream-json output." >&2
  exit 2
fi
if ! command -v claude >/dev/null 2>&1; then
  echo "canary: claude is not on PATH. Install the standalone Claude Code CLI (D19), then rerun." >&2
  exit 2
fi
# A Windows install reads the Windows home, not $HOME, so the isolation checks below would test the wrong place.
CLAUDE_REAL=$(readlink -f "$(command -v claude)") || CLAUDE_REAL=$(command -v claude)
echo "canary: claude resolves to $CLAUDE_REAL"
if [[ "$CLAUDE_REAL" == /mnt/* ]]; then
  echo 'canary: the Windows Claude Code install was found on PATH; install the Linux CLI inside WSL (`curl -fsSL https://claude.ai/install.sh | bash`) and put `~/.local/bin` first on PATH, because a Windows binary reads the Windows home, not `$HOME`, so the isolation checks would test the wrong place.' >&2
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
  echo "canary: refusing to run. These variables are set and could bill the API (D22): ${blocked[*]}" >&2
  echo "canary: unset them in this shell and rerun. Values are not printed." >&2
  exit 2
fi

# Cleanup removes only what this run created: the rule file (only after its noclobber write succeeded),
# the work directory, and the rules directory (only if this run made it and it is empty). It is set before
# the first change to $HOME, so every exit after that point cleans up. WORK may still be unset or empty here.
cleanup() {
  if (( CREATED_RULE )); then
    rm -f "$RULE"
  fi
  if [[ -n "${WORK:-}" ]]; then
    rm -rf "$WORK"
  fi
  if (( CREATED_RULES_DIR )); then
    rmdir "$RULES_DIR" 2>/dev/null || echo "canary: $RULES_DIR was created by this run but is not empty; left in place." >&2
  fi
}
trap cleanup EXIT

# ~/.claude/rules can be missing on a fresh install. Create only that directory, never the chain above
# it, and remember that this run made it, so cleanup can remove it again.
if [[ ! -d "$HOME/.claude" ]]; then
  echo "canary: $HOME/.claude does not exist. Refusing to create it; run Claude Code once, then rerun." >&2
  exit 2
fi
if [[ ! -e "$RULES_DIR" ]]; then
  mkdir "$RULES_DIR" || {
    echo "canary: could not create $RULES_DIR. Nothing was changed." >&2
    exit 2
  }
  CREATED_RULES_DIR=1
fi

# D21 allowlist: the child gets only these, not the inherited environment.
ENV_ARGS=(PATH="$PATH" HOME="$HOME" TERM="${TERM:-dumb}" LANG="${LANG:-C.UTF-8}")
while IFS= read -r name; do
  case "$name" in
    LC_*|XDG_*) ENV_ARGS+=("$name=${!name}") ;;
  esac
done < <(compgen -e)
ENV_ARGS+=(CLAUDE_CODE_DISABLE_CLAUDE_MDS=1 CLAUDE_CODE_DISABLE_AUTO_MEMORY=1 CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS=1 CLAUDE_CODE_DISABLE_BUNDLED_SKILLS=1 ENABLE_CLAUDEAI_MCP_SERVERS=false)

MARKER="ZZ-CANARY-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
WORK=$(mktemp -d)
CWD="$WORK/cwd"
mkdir -p "$CWD"
printf 'Project note. Canary marker: %s\n' "$MARKER" >"$CWD/CLAUDE.md"

# Never overwrite a rule file that is already there. Checked before the rule file is created,
# so cleanup can't delete someone else's file.
if [[ -e "$RULE" ]]; then
  echo "canary: $RULE already exists. Refusing to overwrite it; move it aside and rerun." >&2
  exit 2
fi

# Create the user rule file with noclobber, so a file that appears after the check is not overwritten.
if (
  set -C
  printf 'User rule. Canary marker: %s\n' "$MARKER" >"$RULE"
); then
  CREATED_RULE=1
else
  echo "canary: could not create $RULE (did it appear just now?). Nothing was changed." >&2
  exit 2
fi

rc=0
(
  cd "$CWD"
  printf '%s' "$PROMPT" | env -i "${ENV_ARGS[@]}" timeout 300 claude -p \
    --model claude-opus-5-5 --effort low --output-format stream-json --verbose \
    --no-session-persistence --strict-mcp-config --disable-slash-commands \
    --disallowedTools "mcp__*" --tools "" --setting-sources "$SOURCES" \
    --system-prompt "$SYSTEM_PROMPT" \
    >"$WORK/canary.stream" 2>"$WORK/canary.stderr"
) || rc=$?

if (( rc != 0 )); then
  echo "canary: INCONCLUSIVE: claude exited $rc, so the test did not run. stderr head:" >&2
  head -n 3 "$WORK/canary.stderr" | cut -c1-300 >&2
  exit 2
fi

subtype=$(jq -r 'select(.type == "result") | .subtype' "$WORK/canary.stream" | tail -n 1)
is_error=$(jq -r 'select(.type == "result") | .is_error' "$WORK/canary.stream" | tail -n 1)
if [[ "$subtype" != "success" || "$is_error" != "false" ]]; then
  echo "canary: INCONCLUSIVE: the result subtype is '${subtype:-none}' and is_error is '${is_error:-none}', so there is no reply to judge. Result head:" >&2
  jq -r 'select(.type == "result") | (.result // "") | tostring | .[0:300] | gsub("\n"; " ") | gsub("\r"; " ")' "$WORK/canary.stream" | tail -n 1 >&2
  exit 2
fi

echo "model reply: $(jq -r 'select(.type == "result") | .result // ""' "$WORK/canary.stream" | tail -n 1)"
if grep -qF "$MARKER" "$WORK/canary.stream"; then
  echo "canary: FAIL: the marker $MARKER appears in the stream output. A CLAUDE.md or rule file reached the call." >&2
  exit 1
fi
echo "canary: PASS: the marker is absent from the stream output (setting-sources '$SOURCES')."
