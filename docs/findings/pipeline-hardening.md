# Pipeline hardening: the workflow itself (phase 9)

Phases 1-8 scanned the app. Phase 9 scanned the workflow that runs the scans. Plan and decisions:
`.claude/plans/phase-9-lockdown.md` (phase 9 D1-D19). Rules: `.claude/rules/ci-workflows.md`, `gating-policy.md` (rule 7).

## Headline finding: the job token was readable by scanner containers

**Finding.** Since `actions/checkout` v6, a checkout with the default `persist-credentials: true` writes
the job token to `$RUNNER_TEMP/git-credentials-*.config` (through an `includeIf` in `.git/config`;
source: actions/checkout v7.0.1, `src/git-auth-helper.ts`, read by the researcher in the plan).
The gitleaks job mounted `$RUNNER_TEMP` read-write into the gitleaks container
(`-v "$RUNNER_TEMP:/out"`), and the trivy job mounted it read-only into the Trivy container
(`-v "$RUNNER_TEMP:/in:ro"`). So third-party scanner images could read a `contents: read` token.

**Why it mattered.** The scanner images are pinned by digest, but they are still third-party code
running with the runner's file access. Any scanner image could have read the token. `contents: read`
is small, but it is still a credential, and nothing in the workflow needed it after checkout.

**Why the scanners didn't catch it.** zizmor rates `artipacked` (credentials persisted by checkout) Low,
and it cannot see the `docker run -v` mounts (S0 lesson). The exposure path was found in the phase 9
research, not by a scanner.

**Proof (before).** Run **48966616075**: the temporary step added in S1a (`TEMP (phase 9 S1 proof)`)
listed names in `$RUNNER_TEMP` and showed a `git-credentials-*.config` file. The step printed names
only, never contents.

**Fix.** `persist-credentials: false` on every `actions/checkout` step (commit **fbd2a0c**, S1).
Gitleaks keeps `fetch-depth: 0`. Nothing else changed in the scanner jobs.

**Proof (after).** Run **48967372969**: the same step found no credentials file. Each checkout is now
`persist-credentials: false`: 9 checkouts in `security.yml` today (build, gitleaks, trivy, semgrep,
checkov, zap, zizmor, code-scanning, triage), and 9 `persist-credentials: false` lines. zizmor's
`artipacked` finding went away with the same change (0 after S1, 7 before).

Run 48967372969's triage step failed on 29 rule-3 rows. That was Trivy DB drift, not this fix; see
the "Trivy DB drift" section of `trivy.md`.

## Before and after

"Before" is the S0 baseline (before the first phase 9 commit). "After" is the state at the end of S7.
Cells marked **TODO (S9)** are reruns for the S9 step and are filled in by the user.

| Check | Before (S0) | After |
|---|---|---|
| zizmor 1.33.1, offline, regular persona (the rule 7 input) | 37 findings, exit 14: 30 `unpinned-uses` (High), 7 `artipacked` (Low) | 0 findings (`[]`): local dry run 2026-12-13, exit 0; CI run **49051871602** (end of S7, triage rule 7 passing; first passing run (S6): 49042568133) |
| zizmor, online (the four online audits) | Three of four clean in S0 (`impostor-commit`, `known-vulnerable-actions`, `ref-confusion`). `stale-action-refs` had nothing to check, because no refs were SHA-pinned. The 37 offline findings are still there. zizmor's summary says "45 findings (8 suppressed)": the 8 are the auditor-only findings (7 `anonymous-definition`, 1 `concurrency-limits`) hidden by the regular persona, not ignore comments; there was no `zizmor.yml` and no ignore comment at S0 | **TODO (S9):** all four online audits, including `stale-action-refs`, now that every ref is SHA-pinned |
| zizmor, auditor persona | 45 findings: 30 High, 8 Low, 7 informational. Extra: `anonymous-definition`: 7 in S0 (one per job without `name:`); 9 expected in S9, since zizmor and code-scanning add two jobs (informational, not fixed). `concurrency-limits` ×1 (Low, fixed by S3) | **TODO (S9)** |
| actionlint 1.7.12 (local only, phase 9 D12) | exit 0, no output | **TODO (S9)** |
| Checkov `github_actions` | All checks passing: 108 passed, 0 failed (phase 5 local run, before the Checkov job was in CI); 252 passed, 0 failed (phase 8 F3 local run, 3.3.22) | **TODO (S9)** (CI run from the S9 commit) |
| Triage rule 7 (zizmor gate) | not present | passing in CI run 49051871602 (end of S7; first passing run (S6): 49042568133) |
| Code scanning, zizmor category | not present | 0 alerts (S7, PR #8). **TODO (S9):** first upload on `main` after the merge |
| Dependabot config | not present | **TODO (S9):** the Dependabot tab shows the config parsed, with 3 ecosystems, after the merge |

## What changed

| Step | Commit | What | Why |
|---|---|---|---|
| S1 (phase 9 D2) | `fbd2a0c` | `persist-credentials: false` on every checkout | Removes the job token from `$RUNNER_TEMP` (headline finding) |
| S2 (phase 9 D3) | `1118a77` | 30 `uses:` pinned to full commit SHAs with `# vX.Y.Z` (checkout ×7, upload-artifact ×11, download-artifact ×7, cache restore/save ×4, setup-python ×1) | A tag can be moved (tj-actions/changed-files, March 2025); a commit SHA can't |
| S3 (phase 9 D4) | `37f6cf7`, then `0b774da` | Workflow-level `concurrency` group; `cancel-in-progress` kept literal | Cancels superseded PR runs. The first form broke Checkov's coverage (see Lessons) |
| S4 (phase 9 D5, D6) | `c986c60` | `.github/dependabot.yml` (github-actions, docker `/app`, pip `/triage`; weekly, default cooldown, no npm); "Manual bumps" table in `local-scanning.md` | SHA and digest pins go stale without an updater. Dependabot can't see the scanner images |
| S5 (phase 9 D7) | `27194ed` | zizmor job: digest-pinned image, `--network none`, read-only repo mount, `--offline`, JSON output and a coverage check | Audits the workflows on every run. Findings never fail the job |
| S6 (phase 9 D9-D11, D16) | `1d77f99` (plan status in `d78b7dc`) | Triage parser for zizmor, rule 7 (five audits, any severity), zizmor run with `--no-config --no-ignores` | Gate starts green and blocks regressions. Exceptions only in `triage/waivers.yaml` |
| S7 (phase 9 D13, D17-D19) | `763d3fd` | `code-scanning` job uploads the Semgrep, Checkov and zizmor SARIF with repo-relative paths; only job with `security-events: write` | Alerts in the Security tab, with file links. Never gates (phase 9 D18) |

Workflow-level `permissions: {}` and `timeout-minutes` on every job were already in place before phase 9
(see the plan's "Already in place" list).

## Lessons

**1. Checkov can silently skip a workflow with an expression in `cancel-in-progress`.**
The first S3 concurrency form had `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`.
CI run **48985637283** (#29) failed the Checkov "Check scan coverage" step: the JSON had only the
`dockerfile` framework. Checkov printed no parsing error and nothing on stderr, so `security.yml` was
dropped without a trace. The phase 5 coverage check (framework present in the JSON) was the only thing
that caught it. The most likely cause is that Checkov's bundled workflow schema rejects an expression
there; this was not confirmed upstream. Fix (`0b774da`): the pull-request condition moved out of
`cancel-in-progress` into the `group` expression, and `cancel-in-progress` became the literal `true`. CI run **48985970656** (#30) passed all seven jobs,
including Checkov. **Keep `cancel-in-progress` literal.**

**2. zizmor's own ignores would bypass a gate that requires reasons.**
zizmor reads a `zizmor.yml` config and honours `# zizmor: ignore[...]` comments, and neither needs a
reason, owner or expiry. The project rule does (`ground-rules.md`). The fix is in three layers (phase 9 D16):
the job runs with `--no-config --no-ignores`, so no config file and no ignore comment is honoured;
the triage parser keeps an entry marked `ignored: true` as a normal finding instead of skipping it;
and exceptions go in `triage/waivers.yaml` only (phase 9 D11). The plan's grep-based coverage check was not
needed, because `--no-ignores` is the flag that turns inline ignores off.

**3. zizmor 1.33.1 writes one format per run, so SARIF needs a second run.**
`--help` on the pinned image shows a single `--format` and no multi-output option (phase 9 D13 amendment).
The zizmor job runs zizmor a second time with the same audit flags and `--format sarif`. Both runs are
offline and deterministic, so both outputs describe the same audit. Triage reads only the JSON.

**4. SARIF paths must be repo-relative for code scanning.**
- Checkov runs with the repo mounted at `/src`, so its SARIF URIs were `src/app/Dockerfile`. The
  upload succeeded, but alerts did not attach to repo files (phase 9 D17). The code-scanning job strips
  the `src/` prefix in a copy, and a guard fails the step if any URI still starts with `src/` or `/`.
  The S7 check showed the two Checkov alerts at `app/Dockerfile:1` and `app/infrastructure/Dockerfile:1`.
- zizmor writes URIs relative to its input directory, so `-w /repo` with the input `.github/workflows/`
  gives `t.yml`, not `.github/workflows/t.yml` (a local SARIF run, 2026-12-13; phase 9 D19). The code-scanning
  job prefixes `.github/workflows/`, and a guard checks every URI matches
  `^\.github/workflows/[^/]+\.ya?ml$`.

**5. An empty `GH_TOKEN` still switches zizmor online.**
In S0, `GH_TOKEN=""` was enough to switch zizmor to its online audits, which then failed with 401.
The job passes no token at all: GitHub does not set `GH_TOKEN` for `run:` steps, and `docker run`
passes no host environment without `-e`. Local online runs use a throwaway, fine-grained, read-only
token, never the `gh` CLI token (phase 9 D8 amendment, S0).

**6. Code scanning shows CKV_DOCKER_2 as "Error"; triage does not gate it.**
Checkov's SARIF level is `error` for every failed check (`checkov.md`: severity is null without an
account). Code scanning therefore shows the two CKV_DOCKER_2 alerts (no HEALTHCHECK) as errors. Triage
reports them without gating (rule 5, report-only). The two severities differ, and **triage is the gate**.
Only `triage` is a required check on `main` (phase 9 D18), so a red `code-scanning` job does not block a merge.

## Concurrency behaviour (S3)

- Pull request runs share a group per ref (`${{ github.workflow }}-<ref>`). A new push cancels the run it
  supersedes, so a superseded PR run shows triage as skipped (`if: !cancelled()`).
- Pushes to `main` get a group per commit SHA, so no main run is cancelled, and each commit keeps its own
  triage verdict.
- **Not observed directly.** Two quick pushes to the PR were not made during S3, so the cancellation of a
  superseded run has not been seen in a run log. **TODO (S9):** cite a cancelled PR run ID if one exists,
  or record that none was observed.

## Decisions not taken, and out of scope

- **Phase 9 D14, OIDC publish: skipped.** GHCR would use `GITHUB_TOKEN` with `packages: write`, not OIDC, so it
  would not teach the OIDC part. The package visibility on a public repo is not clear in the docs (one
  page says private by default, another says it inherits repo visibility). `app/Dockerfile` labels the
  image source as upstream. A cloud-registry OIDC setup needs a cloud account and a trust policy for an
  image nobody should run. Alternative, for a later plan: a cloud registry with OIDC and a protected
  GitHub Environment.
- **Phase 9 D15, out of scope:**
  - `cache-mode`: the default for `pull_request` is undocumented. **TODO (S9):** record whether
    `Save Trivy DB` and `Save KEV cache` saved on a PR run (cite the run ID).
  - The unpinned `npm install -g typescript@^6.0.3` and the cyclonedx range in `app/Dockerfile` (build
    stage supply chain; a later phase).
  - Fork-PR approval setting: already set in phase 8 (phase 8 D14).
- **zizmor `anonymous-definition` (informational): 7 in S0, one per job without `name:`; 9 expected in S9, since zizmor and code-scanning add two jobs.** Informational,
  not in rule 7, and not fixed. It is noise for this project.

## How to reproduce

Use `.claude/rules/local-scanning.md`: the block that runs triage on a CI run's artifacts (it includes
the zizmor report), the ZAP block, and the "Manual bumps" table for the pinned zizmor and actionlint
versions. The offline zizmor run is the `zizmor` job in `.github/workflows/security.yml`. This note does
not repeat the commands.
