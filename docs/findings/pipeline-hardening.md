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

"Before" is the S0 baseline (before the first phase 9 commit). "After" is the state at the end of S9 (local reruns on 2026-12-13; CI run IDs are named in each cell).
The two rows that need the merge to `main` (code scanning, Dependabot) are filled in from the first runs on `main` (S10).

| Check | Before (S0) | After |
|---|---|---|
| zizmor 1.33.1, offline, regular persona (the rule 7 input) | 37 findings, exit 14: 30 `unpinned-uses` (High), 7 `artipacked` (Low) | 0 findings (`[]`): local dry run 2026-12-13, exit 0; CI run **49051871602** (end of S7, triage rule 7 passing; first passing run (S6): 49042568133) |
| zizmor, online (the four online audits) | Three of four clean in S0 (`impostor-commit`, `known-vulnerable-actions`, `ref-confusion`). `stale-action-refs` had nothing to check, because no refs were SHA-pinned. The 37 offline findings are still there. zizmor's summary says "45 findings (8 suppressed)": the 8 are the auditor-only findings (7 `anonymous-definition`, 1 `concurrency-limits`) hidden by the regular persona, not ignore comments; there was no `zizmor.yml` and no ignore comment at S0 | S9, `--no-config --no-ignores`, throwaway fine-grained read-only token: exit 0, "No findings to report. Good job! (10 suppressed)". All four online audits clean, including `stale-action-refs` on the SHA-pinned refs. The 10 suppressed are the auditor-only findings (the first auditor run, before the inline comments; see the auditor row) |
| zizmor, auditor persona | 45 findings: 30 High, 8 Low, 7 informational. Extra: `anonymous-definition`: 7 in S0 (one per job without `name:`); 9 in S9, since zizmor and code-scanning add two jobs (informational, not fixed). `concurrency-limits` ×1 (Low, fixed by S3) | S9, offline: 9 findings, all `anonymous-definition` (informational). The first S9 run had 10: those 9 plus `undocumented-permissions` (Low) on the code-scanning job's `security-events: write` (`security.yml:738`). S9 fixed it with inline comments on that job's `contents: read` and `security-events: write` lines. `undocumented-permissions` is not a rule 7 audit, so only the auditor persona reports it |
| actionlint 1.7.12 (local only, phase 9 D12) | exit 0, no output | S9: exit 0, no output |
| Checkov `github_actions` | All checks passing: 108 passed, 0 failed (phase 5 local run, before the Checkov job was in CI); 252 passed, 0 failed (phase 8 F3 local run, 3.3.22) | 324 passed, 0 failed, 0 skipped (CI run **49100626080**, S8 commit `0de7c9c`). `dockerfile` framework in the same run: 308 passed, 2 failed (both CKV_DOCKER_2, report only, rule 5) |
| Triage rule 7 (zizmor gate) | not present | passing in CI run 49051871602 (end of S7; first passing run (S6): 49042568133) |
| Code scanning, zizmor category | not present | 0 alerts (S7, PR #8). First upload on `main` from merge run **49103338624** (green). `branch:main` shows 38 open alerts, the same as on PR #8. The Tool filter lists Semgrep OSS, checkov and zizmor; zizmor has 0 alerts |
| Dependabot config | not present | The Dependabot tab shows 3 entries (`.github/workflows/security.yml` github-actions, `app/Dockerfile` docker, `triage/requirements.txt` pip). The docker job's first run opened PR #10, with the warning "Cooldown was not applied: no publication date was available from the registry". See lessons 7 and 8 |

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
| S9 (after the phase 9 D8/D12 reruns) | `2b94f28` (merged via PR #8) | Inline comments on the code-scanning job's `contents: read` and `security-events: write` lines | Answers the auditor persona's `undocumented-permissions` (Low). No gate change |
| S10 (phase 9 D20, D5d) | the follow-up PR on `phase-9-followup` | `ignore` for Node semver-major in the docker entry of `dependabot.yml`, with a reason comment; Node majors bumped by hand (a row in the "Manual bumps" table) | Stops PR #10's stage mismatch (installer and runtime on different Node majors). Post-merge results in the two rows above |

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
token, never the `gh` CLI token (phase 9 D8 amendment, S0). A second S9 lesson: with `--user "$(id -u):$(id -g)"` the container's HOME is `/`, and the online audits cache GitHub API responses there. The first S9 online attempt exited 1 with `Cache error: Failed to create cache directory … at /.cache/zizmor/tmp`. `-e HOME=/tmp` fixed it.

**6. Code scanning shows CKV_DOCKER_2 as "Error"; triage does not gate it.**
Checkov's SARIF level is `error` for every failed check (`checkov.md`: severity is null without an
account). Code scanning therefore shows the two CKV_DOCKER_2 alerts (no HEALTHCHECK) as errors. Triage
reports them without gating (rule 5, report-only). The two severities differ, and **triage is the gate**.
Only `triage` is a required check on `main` (phase 9 D18), so a red `code-scanning` job does not block a merge.

**7. Dependabot treats each `FROM` on its own, so it can split a multi-stage build across Node majors.**
Dependabot PR **#10** moved the installer stage (`app/Dockerfile:1`) from `node:24.24.0-trixie` to
`node:26.15.0-trixie`, and left the distroless runtime (`app/Dockerfile:21`) on
`gcr.io/distroless/nodejs24-debian13`. A Node major change in the runtime is a different image *name*,
so Dependabot never proposes it. The installer's `npm install` builds or downloads native add-ons (e.g.
sqlite3) for its own Node ABI, so the 26-built `node_modules` would likely fail to load on Node 24. That
is the expected failure; PR #10's CI wasn't checked, so it is not observed. The fix (phase 9 D20) is
`ignore` for `dependency-name: "node"`, `update-types: ["version-update:semver-major"]` in the docker
entry of `dependabot.yml`. Node majors are bumped by hand, both `FROM` lines together (`local-scanning.md`,
Manual bumps). Patch, minor and digest bumps for Node 24 still come from Dependabot. PR #10 is closed with
a pointer to D20.

**8. Dependabot's default cooldown (3 days, D5d) didn't apply to at least one of our Docker images.**
The docker job's first run warned "Cooldown was not applied: no publication date was available from the
registry". The job resolves two registries (Docker Hub for `node`, gcr.io for distroless), and which one
lacked the date wasn't checked, so at least one base image's bumps arrive with no cooldown. `github-actions`
and `pip` showed no such warning. Don't rely on the cooldown to delay a Docker base-image bump; review
those PRs by hand.

## Concurrency behaviour (S3)

- Pull request runs share a group per ref (`${{ github.workflow }}-<ref>`). A new push cancels the run it
  supersedes, so a superseded PR run shows triage as skipped (`if: !cancelled()`).
- Pushes to `main` get a group per commit SHA, so no main run is cancelled, and each commit keeps its own
  triage verdict.
- **Observed on a superseded PR run.** Run **48985637283** (#29) shows `cancelled`. It was still running when
  the fix `0b774da` pushed run #30, and the concurrency group cancelled it. Its Checkov job had already failed
  its coverage check (Lesson 1). This is a cancel of a superseded PR run. A `main` push not being cancelled
  still can't be observed until after the merge.

## Decisions not taken, and out of scope

- **Phase 9 D14, OIDC publish: skipped.** GHCR would use `GITHUB_TOKEN` with `packages: write`, not OIDC, so it
  would not teach the OIDC part. The package visibility on a public repo is not clear in the docs (one
  page says private by default, another says it inherits repo visibility). `app/Dockerfile` labels the
  image source as upstream. A cloud-registry OIDC setup needs a cloud account and a trust policy for an
  image nobody should run. Alternative, for a later plan: a cloud registry with OIDC and a protected
  GitHub Environment.
- **Phase 9 D15, out of scope:**
  - `cache-mode`: the default for `pull_request` is undocumented. On PR run **49100626080**, `Save Trivy DB`
    saved (`Cache saved with key: trivy-db-2026-12-13T07-11-10…`), so the default does save on `pull_request`
    runs. `Save KEV cache` was skipped by its own condition: it saves only when the new key differs from the
    restored one, and this run reused the 2026-12-12 cache, so it says nothing about `cache-mode`.
  - The unpinned `npm install -g typescript@^6.0.3` and the cyclonedx range in `app/Dockerfile` (build
    stage supply chain; a later phase).
  - Fork-PR approval setting: already set in phase 8 (phase 8 D14).
- **zizmor `anonymous-definition` (informational): 7 in S0, one per job without `name:`; 9 in S9, since zizmor and code-scanning add two jobs.** Informational,
  not in rule 7, and not fixed. It is noise for this project.

## How to reproduce

Use `.claude/rules/local-scanning.md`: the block that runs triage on a CI run's artifacts (it includes
the zizmor report), the ZAP block, and the "Manual bumps" table for the pinned zizmor and actionlint
versions. The offline zizmor run is the `zizmor` job in `.github/workflows/security.yml`. This note does
not repeat the commands.
