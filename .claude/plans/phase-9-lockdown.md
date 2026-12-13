# Phase 9: Lock down the pipeline

Status: **Approved: 2026-12-12** · Branch: `phase-9-lockdown` · Pipeline: `.claude/rules/feature-pipeline.md`

## Context

Phase 9 = roadmap steps 1–9, rules in `.claude/rules/ci-workflows.md`. Research: researcher run 2026-12-12 (sources in that report; key facts recorded per decision).

**Already in place (no work):**
- Image digests for all 5 scanner images and both `app/Dockerfile` FROM lines.
- Workflow `permissions: {}` + `contents: read` per job.
- `timeout-minutes` on every job.
- `pull_request` trigger only (no `pull_request_target`, `workflow_run` or `issue_comment`).
- No `${{ }}` inside any `run:` block (all expressions are in `with:` or `if:`).
- No step uses git credentials after checkout (gitleaks and semgrep only run local `git log` / `git ls-files`; no push or fetch).

**Missing:**
- About 30 `uses:` on version tags: checkout@v7, upload-artifact@v7, download-artifact@v8, cache/restore@v6, cache/save@v6, setup-python@v7.
- No `persist-credentials: false`.
- No `concurrency`.
- No `.github/dependabot.yml`.
- No zizmor.

**Key finding (real exposure today):** checkout v6+ with the default `persist-credentials: true` writes the job token to `$RUNNER_TEMP/git-credentials-<uuid>.config` (actions/checkout v7.0.1 `src/git-auth-helper.ts`). The gitleaks job mounts `$RUNNER_TEMP:/out` read-write (`security.yml:77`), and the trivy job mounts `$RUNNER_TEMP:/in:ro` (`security.yml:154`), so third-party scanner images can read a `contents: read` token. Fixed by D2.

**Dependabot gap:** the docker ecosystem reads only Dockerfile-named files and `image:` keys in YAML (dependabot-core docker `file_fetcher.rb` / `file_parser.rb`). The 5 scanner images (env `TRIVY_IMAGE` / `CHECKOV_IMAGE` / `ZAP_IMAGE`, inline at `security.yml:78` and `:235`) and the ZAP add-on are invisible to it. Handled by D6.

## Decisions

| # | Decision | Reason | Status |
|---|---|---|---|
| D1 | One commit per step (S1–S8), in order; each leaves CI green. Update the `security.yml` header comment (lines 7–12, "Deliberately not hardened yet…") as items land; final wording in S8. | One change per commit, as in phase 8. | proposed |
| D2 | **persist-credentials: false** on all 7 `actions/checkout` steps (8 after S5, 9 after S7; all have `persist-credentials: false`), first commit. | Removes the token file that scanner containers can read today (key finding). Nothing in the workflow needs it (research §1, §6). zizmor `artipacked` covers it. | proposed |
| D3 | **SHA-pin every action** to the latest release in its current major, full 40-char commit SHA, `# vX.Y.Z` comment on the same line (the format Dependabot updates). Research SHAs (all lightweight tags resolved to commits, checked twice). Re-verify each with `gh api repos/<o>/<r>/commits/<tag> --jq .sha` at implementation time. See the SHA list below. | Tags can be moved (tj-actions/changed-files, March 2025); a commit SHA can't. | proposed |
| D4 | **concurrency** at workflow level: `group: ${{ github.workflow }}-${{ github.ref }}`, `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`. | A new push to a PR cancels the superseded run (saves minutes; the up-to-date-branch rule already forces a fresh run). On `main` every commit keeps its own triage verdict. The `event_name` pattern is common but not a docs example. The triage job's `if: !cancelled()` (`:608`) means cancelled runs show triage as skipped. **Amended 2026-12-12:** the first form (`group: ${{ github.workflow }}-${{ github.ref }}`, `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`, commit `37f6cf7`) made CI run #29 (48985637283) fail Checkov's "Check scan coverage" step. Checkov 3.3.22's JSON had only the dockerfile framework; github_actions was missing with no error in stderr, so Checkov silently skipped `security.yml`. Most likely cause: its bundled workflow schema rejects an expression in `cancel-in-progress`. New form (commit `0b774da`): `group: ${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref \|\| github.sha }}`, `cancel-in-progress: true`. Same behaviour: PR runs share a group per ref and a new push cancels the old run; main pushes get a group per commit SHA, so they're never cancelled. CI run #30 (48985970656): all 7 jobs green, including checkov; this confirms the cause. | proposed |
| D5 | **`.github/dependabot.yml`**, `version: 2`. See the sub-items below. | SHA and digest pins need an updater or they go stale. | proposed |
| D5a | `github-actions`, `directory: "/"`, weekly, one `groups` entry for all actions (one PR per week, not one per action). | Avoids a PR per action. | proposed |
| D5b | `docker`, `directory: "/app"`, weekly. Picks up `app/Dockerfile` (including digest-only updates on the same tag). `app/infrastructure/` and `app/test/` are not listed (challenge and upstream material, never built). It may also parse `app/docker-compose.test.yml:7` (`bkimminich/juice-shop:latest`, unverified): if a PR for it appears, add an `ignore` entry for `bkimminich/juice-shop` with a reason comment. | Only the built image is in scope. `app/infrastructure/` and `app/test/` are challenge/upstream material, never built (same scoping as gating rule 5). | proposed |
| D5c | **(you)** `pip`, `directory: "/triage"` for `triage/requirements.txt` (pytest==9.1.1, PyYAML==6.0.3). Recommended: yes, it is our own code's dependency set. A pytest or PyYAML bump is checked by the triage job running on the PR (it runs `python -m pytest triage/tests -q`). **Corrected 2026-12-13:** this row first said CI does not run pytest; it does. | Our own code's dependencies. | decided 2026-12-12 (user) |
| D5d | **(you)** Cooldown: no `cooldown` key in `dependabot.yml`; Dependabot's default 3-day cooldown for version updates applies. NOT the 7-day cooldown recommended earlier. Security updates are not affected by cooldown. | User chose the default. **Observed 2026-12-13 (after merge):** the docker job's first run (version update 1785028868, PR #10) warned "Cooldown was not applied: no publication date was available from the registry". The job resolves two registries (Docker Hub for `node`, gcr.io for distroless); which one lacked the date wasn't checked. On this repo, bumps for at least one docker image arrive with no cooldown. github-actions and pip showed no warning. | decided 2026-12-12 (user) |
| D5e | npm stays out: `app/` is deliberately vulnerable and pins vulnerable versions on purpose. Upstream's legacy `app/.dependabot/config.yml` ignores express-jwt 0.1.3, jsonwebtoken 0.4.0 etc.; that file is v1 format, under `app/`, and GitHub ignores it. Leave it untouched. | Deliberate vulnerable pins; the file is not read by GitHub. | proposed |
| D6 | **(you)** Scanner images Dependabot can't see. Recommended: manual bump, documented: a "Bumping pinned versions" list in `local-scanning.md` (5 images + ZAP add-on, each with where it appears in `security.yml` and in `local-scanning.md`), checked when a Dependabot PR lands. Alternatives considered: move each image to a one-line `FROM` file under `.github/scanners/` that Dependabot reads (adds indirection to every scan job); Renovate regex managers (a second bot). | 6 items, rarely changed; the indirection costs more than it saves. | decided 2026-12-12 (user) |
| D7 | **zizmor** as a new scan job `zizmor` in `security.yml`, same pattern as the other scanners: digest-pinned container `ghcr.io/zizmorcore/zizmor:1.33.1@sha256:<verify>` (research digest `ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516` came from a page summary; re-read with `docker buildx imagetools inspect ghcr.io/zizmorcore/zizmor:1.33.1` before pinning), `--network none`, repo mounted read-only, `--offline --format json --no-exit-codes` (confirm the flag name in `zizmor --help` for 1.33.1), persona regular, output `reports/zizmor.json` uploaded as artifact `zizmor-report`. Coverage check: the file parses as a JSON array and zizmor exited 0. Not `zizmorcore/zizmor-action`: it installs from PyPI at `version: latest` by default and uploads SARIF by default. | Matches D2's rule that scanner containers get no token. Findings never fail the scan job (`ci-workflows.md`). | proposed |
| D8 | **(you)** Offline in CI. The online audits (`impostor-commit`, `known-vulnerable-actions`, `ref-confusion`, `stale-action-refs`) need a token in the container. Recommended: CI offline; the user runs zizmor online once locally (with a throwaway fine-grained read-only token in `GH_TOKEN`, never the `gh` CLI token (S0 lesson)) in S0 and S9 and records the result in the write-up. **Amended 2026-12-13:** token source corrected to match the S0 lesson. | impostor-commit matters exactly once (when pins are chosen); Dependabot takes SHAs from the official repo afterwards. | decided 2026-12-12 (user) |
| D9 | **Triage parser** `triage/parsers/zizmor.py`: one Finding per zizmor finding (skip entries with `ignored: true`; there should be none, see D11). `category="iac"`, `tool="zizmor"`, `rule_id=ident`, location from the `locations[]` entry with `symbolic.kind == "Primary"`: `verbatim_path` + `row + 1` (zizmor JSON rows are 0-based). Fingerprint `iac:zizmor:{ident}:{file}:{line}`. Explicit severity map in `model.py`: High→high, Medium→medium, Low→low, Informational→info; unknown → `UnknownSeverityError`. Wire into `report_paths()` (`triage/triage.py:48`), the triage job's artifact download, and `local-scanning.md`'s triage block. Fixture: real zizmor output from S0, trimmed. Tests: parser, severity map, 0→1-based line, a gating pass case and a fail case. **Amended 2026-12-13 by D16:** ignored entries are parsed as normal findings, not skipped. | Same shape as the other parsers (one Finding per finding, explicit severity map, 1-based lines like checkov/semgrep fingerprints), so dedupe, waivers and the report need no special case. Primary location only: related locations are context, not separate findings. | proposed |
| D10 | **(you)** zizmor in the gate: a new **rule 7** in `gating-policy.md` (not folded into rule 5, so the report names it plainly). A short named list of audits, any severity, scoped to `.github/workflows/`: `unpinned-uses`, `artipacked`, `template-injection`, `dangerous-triggers`, `excessive-permissions`. Everything else: reported, not gating. Recommended because every one of these is fixed by this phase, so the gate starts green and stops regressions (e.g. a future `@v8` tag or a `persist-credentials` removal fails the build). Each gets a one-line written reason in `gating-policy.md`, like rule 5. Update rule 5's "Unpinned actions" note to point to rule 7. `_verdict` in `triage/policy.py:59` gets a `zizmor` branch. | Gate starts green and blocks regressions. | decided 2026-12-12 (user) |
| D11 | Exceptions to zizmor go in `triage/waivers.yaml` (reason, owner, expires), **not** in `zizmor.yml` ignores or `# zizmor: ignore[...]` comments. No `zizmor.yml` unless S0 shows a need. | zizmor ignores don't require a reason; the project rule does (`ground-rules.md`). | proposed |
| D12 | **(you)** actionlint (`rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667`, bundles shellcheck). Recommended: run locally in S0 and S9 only, fix anything real, not added to CI. | It's a linter (syntax, shellcheck style), not a security gate; keeps one-scanner-per-change. | decided 2026-12-12 (user) |
| D13 | **(you)** SARIF upload to code scanning (roadmap step 6, optional). Recommended: yes, per tool, not one combined file. A new `code-scanning` job after the scans, `permissions: contents: read, security-events: write` (the only job with it), `github/codeql-action/upload-sarif` v4.39.6 commit `819595899d1cfe1cc8699600736abce75d59edb3` (annotated tag `ffc7fcb0…` dereferenced; re-verify), one step per SARIF with `category: semgrep`, `checkov` or `zizmor` (zizmor needs a second SARIF output from the same run in D7). Runs on push to `main` and same-repo PRs only (fork PR tokens are read-only, so the upload would fail). Never gates; triage stays the only gate. Alternative: skip step 6. **Amended 2026-12-13 (user):** zizmor 1.33.1 has a single `--format` (plain/json/json-v1/sarif/github) and no multi-output, per `--help` on the pinned image. So the zizmor job runs zizmor a second time with the same flags (`--offline --persona regular --no-config --no-ignores --no-exit-codes`) and `--format sarif`, writing `reports/zizmor/zizmor.sarif`, which goes into the `zizmor-report` artifact. The coverage check also requires the SARIF to parse as JSON. Triage still reads only the JSON. The second run is offline and deterministic, so both outputs describe the same audit. Rejected alternative: leave zizmor out of code scanning (2 categories). Also verified 2026-12-13: `git ls-remote` shows tag v4.39.6 → annotated `ffc7fcb0bf2af26a8781c331b5da2f3c9cbe7a2e`, dereferenced commit `819595899d1cfe1cc8699600736abce75d59edb3`, which matches the planned pin. | Since 2025-07-22 one file with several runs of the same tool and category fails. Free for public repos (repo public since 2026-10-24; source is the 2020 GA changelog, to be confirmed in the Security tab). | decided 2026-12-12 (user) |
| D14 | **(you)** OIDC publish (roadmap step 8, open decision). Recommended: skip. Reasons: GHCR would use `GITHUB_TOKEN` + `packages: write`, not OIDC, so it doesn't teach the OIDC part. Package visibility on a public repo is unclear in the docs (one page says private by default, another says it inherits repo visibility). `app/Dockerfile:33` labels the image source as upstream. A cloud-registry OIDC setup needs a cloud account and a trust policy (`sub` = `repo:OWNER/REPO:environment:NAME`) for an image nobody should run. Record the skip and the reason in the write-up. Alternative: cloud registry with OIDC and a protected Environment, as its own later plan. | Teaching value vs. cost; no image should run outside CI. | decided 2026-12-12 (user) |
| D15 | Out of scope (note in the write-up): `cache-mode` (default for `pull_request` is undocumented; watch whether `Save Trivy DB` `:209` and `Save KEV cache` `:703` still save on a PR run, and record what happens); unpinned `npm install -g typescript@^6.0.3` and the cyclonedx range in `app/Dockerfile:4` and `:18` (build-stage supply chain, noted for later); fork-PR approval setting (already set per phase 8 D14). | Keep phase 9 to the workflow itself. cache-mode has an undocumented pull_request default, so observe before changing; the Dockerfile npm ranges are a build-stage concern for a later phase. **Observed 2026-12-13 (S9):** the default cache-mode saves on pull_request runs (Trivy DB saved on run 49100626080); no change needed. | proposed |
| D16 | **Close zizmor's own suppression paths**, so `triage/waivers.yaml` stays the only exception path (D11). Three parts: (a) the zizmor job runs with `--no-config`, so a committed `zizmor.yml` or `.github/zizmor.yml` is never read. The flag name must be confirmed with `--help` on the pinned 1.33.1 image; if it doesn't exist, stop and re-plan. (b) the zizmor job's coverage step fails if `grep -rnE 'zizmor:[[:space:]]*ignore' .github/workflows/` matches anything. If 1.33.1 has a flag that turns off inline ignores, use that instead of the grep. (c) the triage parser treats an entry with `ignored: true` as a normal finding instead of skipping it. This amends D9's "skip entries with `ignored: true`". | Code-reviewer, S6 review, 2026-12-13. zizmor most likely leaves suppressed findings out of its JSON (not verified for 1.33.1), and the whole repo is mounted at `/repo`. So an inline `# zizmor: ignore[...]` comment or a config file could hide a gated rule-7 finding before triage sees it, with no reason, owner or expiry recorded, which `ground-rules.md` requires. The user chose all three layers over "parser error + --no-config" and over "document only". | decided 2026-12-13 (user) |
| D17 | Checkov's SARIF gets repo-relative paths inside the `code-scanning` job, not at the source. A step before the Checkov upload runs `jq '(.runs[].results[].locations[]?.physicalLocation.artifactLocation.uri) \|= sub("^/?src/"; "")'` and writes `reports/checkov/results_sarif.repo.sarif`. The upload points at that file. The checkov job and the JSON triage reads stay unchanged. | Code-reviewer, S7 review, 2026-12-13. Checkov runs at `/` with the repo mounted at `/src`, so its SARIF `artifactLocation.uri` is built from `repo_file_path` (`src/app/Dockerfile`, seen in the run #29 artifact). The upload succeeds, but the alerts don't attach to repo files. Rejected: `-w /src` on the Checkov run. It might change the JSON paths that rule 5 matches (`/app/Dockerfile`, `/.github/workflows/`), and proving it doesn't needs a before/after Checkov run. | decided 2026-12-13 (user) |
| D18 | Branch protection on `main` requires only the `triage` check. `code-scanning` can go red (an upload API error, or a failed scan job leaving no SARIF) without blocking merges. The job comment says so. | D13 says code scanning never gates; triage is the only gate. | decided 2026-12-13 (user) |
| D19 | zizmor's SARIF gets repo-relative paths inside the `code-scanning` job, the same pattern as D17. A jq step prefixes `.github/workflows/` to every `artifactLocation.uri` that doesn't already start with it, and writes `reports/zizmor/zizmor.repo.sarif`; the upload points at that file. A guard then fails the step unless every URI matches `^\.github/workflows/[^/]+\.ya?ml$`. The zizmor SARIF run keeps `-w /repo` and the relative input `.github/workflows/`, which is the form that was tested. | User's local test, 2026-12-13: zizmor 1.33.1 SARIF with `-w /repo` and input `.github/workflows/` on a planted unpinned `uses:` gave the URI `t.yml`, relative to the input dir, not the repo root. So the `-w /repo` trick alone doesn't give repo-relative paths. The same run on the real working tree, which already has the S7 code-scanning job, gave exit 0, 1 run and 0 findings, so no `excessive-permissions` on the job-level `security-events: write`. Rejected: upload as-is (alerts would show with no file link). | decided 2026-12-13 (user) |
| D20 | Dependabot's `docker` entry in `.github/dependabot.yml` gets an `ignore` for `dependency-name: "node"` with `update-types: ["version-update:semver-major"]`, plus a comment giving the reason. Node major upgrades become a manual change that moves both `FROM` lines in `app/Dockerfile` together: the installer `node:NN-trixie` and the runtime `gcr.io/distroless/nodejsNN-debian13`. Add this as a row in the "Manual bumps (not in Dependabot)" table in `.claude/rules/local-scanning.md`. Close Dependabot PR #10 with a comment that points to D20; the user does this. | After the merge of PR #8, Dependabot opened PR #10. It bumps only the installer stage (`app/Dockerfile:1`) from `node:24.24.0-trixie` to `node:26.15.0-trixie`. The runtime stage (`app/Dockerfile:21`) stays on `gcr.io/distroless/nodejs24-debian13`, because a Node major change there is a different image *name*, and Dependabot never proposes that. `npm install` in the installer builds or downloads native add-ons (e.g. sqlite3) for the installer's Node ABI, so a 26-built `node_modules` running on Node 24 would likely fail to load them. That is the expected failure, not observed: PR #10's CI wasn't checked. Juice Shop's `engines` allows `22 - 26`, so 26 itself is fine when both stages move together. Patch, minor and digest bumps for Node 24 still come from Dependabot. Rejected: upgrading both stages to 26 now (a rebuild and rescan, which is phase-8 work, not phase 9 paperwork); waiting for PR #10's CI (the stage mismatch stays either way). | decided 2026-12-13 (user) |

**D3 SHA list** (re-verify each at implementation time):
- actions/checkout v7.0.1 `3d3c42e5aac5ba805825da76410c181273ba90b1`
- actions/upload-artifact v7.0.2 `cf430e030ddbb5b0abf93d22962f4752f3646cd9`
- actions/download-artifact v8.0.2 `9000827ccba6bdab643e8b6fd33ac0654aef8333`
- actions/cache v6.1.0 `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` (also for `actions/cache/restore` and `actions/cache/save`)
- actions/setup-python v7.1.0 `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`

## Steps

Each step is one commit (D1) unless marked otherwise. Verification is in the **Check** line.

✅ **S0 (you)** Baseline, before any change. Verify the zizmor digest with `docker buildx imagetools inspect`. Run zizmor 1.33.1 on `.github/workflows/` offline (plain and JSON to `reports/phase9-before/`), once online with `GH_TOKEN`, and actionlint 1.7.12. Read the findings; Claude helps judge them. Keep the JSON for the fixture. Done 2026-12-12.
   - Check: findings expected per research (unpinned-uses ×~30, artipacked ×7). Anything unexpected → discuss; may change the plan.
   - Result: zizmor 1.33.1 index digest verified = `sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516` (matches research). Offline JSON: 37 findings, exit 14 (30 `unpinned-uses` High/High, 7 `artipacked` Low/Low). Online (fine-grained throwaway token): `impostor-commit`, `known-vulnerable-actions`, `ref-confusion` clean. Auditor persona adds 8: `anonymous-definition` ×7 (jobs without `name:`) — noise, report only, not fixed; `concurrency-limits` ×1 — fixed by S3, not gated (user verdict 2026-12-12). actionlint 1.7.12: exit 0, no output. Files in `reports/phase9-before/` (gitignored).
   - Lessons for S8: an empty `GH_TOKEN` still switches zizmor online (gives 401); local online runs use a throwaway read-only token, never the `gh` token; zizmor rates `artipacked` Low but cannot see the `$RUNNER_TEMP` docker mounts.

✅ **S1 D2** persist-credentials: `persist-credentials: false` on all 7 checkout steps (8 after S5, 9 after S7; all have `persist-credentials: false`). Split into three sub-steps; pushes for S1a and S1b are done by the user.
   - ✅ **S1a** Add a temporary step right after `actions/checkout` in the `trivy` job, named "TEMP (phase 9 S1 proof): where is the checkout token?", with `run:`:
     ```bash
     git config --show-origin --get-regexp '^includeif' || echo "no includeIf in .git/config"
     ls -la "$RUNNER_TEMP" | grep -i git-credentials || echo "no credentials file in RUNNER_TEMP"
     ```
     The step prints names only, never file contents. The user pushes and saves the log (expected: an `includeIf` line and a `git-credentials-*.config` file).
   - ✅ **S1b** Add `persist-credentials: false` to all 7 `actions/checkout` steps (8 after S5, 9 after S7; all have `persist-credentials: false`) (keep gitleaks' `fetch-depth: 0`). The user pushes; expected log: both "no …" lines; CI green.
   - ✅ **S1c** Remove the TEMP step. The S1 commit contains only the `persist-credentials` change.
   - Check: CI green; zizmor `artipacked` gone; the two logs (S1a and S1b) saved for the S8 write-up.
   - Result: commit `fbd2a0c` after the rebase onto main (was `dc4ba80`). Proof: run 48966616075 (before: the TEMP step showed the `git-credentials-*.config` file in `$RUNNER_TEMP`) and run 48967372969 (after: no credentials file). Run 48967372969's triage failure (29 rule-3 rows) was Trivy DB drift, fixed separately in [trivy-drift-2026-12.md](trivy-drift-2026-12.md) (PR #9).

✅ **S2 D3** SHA pins for all actions.
   - Check: `grep -nE 'uses: [^@]+@(v[0-9]|main|master)' .github/workflows/*.yml` returns nothing; every SHA re-verified; CI green; zizmor `unpinned-uses` gone (and `ref-version-mismatch` clean).
   - Result: commit `1118a77`. 30 `uses:` lines pinned in `security.yml`: checkout ×7 v7.0.1, upload-artifact ×11 v7.0.2, download-artifact ×7 v8.0.2, cache/restore ×2 and cache/save ×2 v6.1.0, setup-python ×1 v7.1.0. SHAs re-verified 2026-12-12 with `git ls-remote` (each tag still the latest release). CI run #28 (48984903379) green, triage pass with 0 blocking. The local actionlint/zizmor S2 check was not reported by the user; S9 reruns both.

✅ **S3 D4** concurrency group at workflow level.
   - Check: push twice quickly to the PR → first run cancelled; main run not cancelled (observe after merge).
   - Result: commits `37f6cf7` and `0b774da` (the second replaces the first form, see the D4 amendment). The `security.yml` header comment (lines 7-9) was updated to list S1–S3 as done (D1). The cancellation behaviour was not observed with two quick pushes; S8 can cite a later pair of pushes.

✅ **S4 D5 (+ D6 list)** `.github/dependabot.yml`, and the "Bumping pinned versions" list in `local-scanning.md`.
   - Check: moved to S9 (the Dependabot tab check only works after the merge to `main`).
   - Result: commit `c986c60`. `.github/dependabot.yml` covers github-actions `/` (one grouped PR per week), docker `/app` and pip `/triage`, weekly, with no cooldown key (D5d) and no npm (D5e). `local-scanning.md` gained a "Manual bumps (not in Dependabot)" table: gitleaks, trivy, semgrep, checkov, ZAP, the ZAP pscanrulesBeta add-on, zizmor, actionlint (local only) and the KEV URL. CI run #31 (48986872513) green.

✅ **S5 D7** zizmor job. Local run already done in S0, per one-scanner-per-change.
   - Check: CI artifact `zizmor-report` present and parses; job green.
   - Result: commit `27194ed`. The zizmor job runs a digest-pinned 1.33.1 container with `--network none`, a read-only mount, and `--offline --persona regular --format json --no-exit-codes`. Output goes to `reports/zizmor/zizmor.json`, plus a stderr log. The coverage check requires the JSON to be an array and every `.github/workflows/*.yml` basename to appear in stderr (zizmor logs "completed <file>" for each audited file). The `zizmor-report` artifact holds both. Local dry run (user, 2026-12-13): exit 0 and 0 findings. S2 removed all 30 `unpinned-uses` and S1 removed all 7 `artipacked`: zizmor counts `persist-credentials: false` as the fix. CI run 49039363059. S6 tests use the S0 37-finding JSON as the fixture, because a clean run has nothing to parse.

✅ **S6 D9 / D10 / D11** triage parser `triage/parsers/zizmor.py`, rule 7, tests; `gating-policy.md`, `triage-script.md` (zizmor fingerprint line), `layout.md` (parsers list), `phases.md` (step 9 mention), `local-scanning.md` triage block.
   - Check: `python3 -m pytest triage/tests` green; triage on the CI artifacts reports zizmor findings with rule 7 and passes.
   - Review fixes (code-reviewer 2026-12-13): D16; match rule-7 idents case-insensitively (`rule_id.lower()`); add 'confirm the rule 7 audit idents still exist' to the zizmor row of the manual-bumps table in `local-scanning.md`; fix the stale zizmor job comment ('Not in triage's needs yet'); reword the parser docstring about path form (checkov keeps a leading `/`).
   - Result:
     - Parser `triage/parsers/zizmor.py`: it strips `/repo/`, and any path outside `.github/workflows/` is a parse error; ignored entries are kept (D16).
     - Rule 7 in `triage/policy.py`: five audits, any severity, idents matched case-insensitively.
     - The triage job `needs` zizmor and downloads `zizmor-report`.
     - CI zizmor runs with `--no-config --no-ignores`, flags confirmed via `--help` on 1.33.1. A local dry run with them gave exit 0 and 0 findings.
     - Tests: 318 pass (273 before). The fixture is 5 real S0 entries.
     - code-reviewer: first review found 4 findings (zizmor ignores bypassing rule 7, which led to D16; case-sensitive ident match; a stale job comment; a docstring); the second review was clean.
     - CI run 49042568133: all jobs passed.

✅ **S7 D13** code scanning (if chosen).
   - Check: three categories (`semgrep`, `checkov`, `zizmor`) visible in the Security tab; no other job has `security-events`.
   - SARIF sources: Semgrep `reports/semgrep.sarif` (artifact `semgrep-reports`), Checkov `reports/checkov/results_sarif.sarif` (artifact `checkov-reports`), zizmor `reports/zizmor/zizmor.sarif` (artifact `zizmor-report`, second run per the D13 amendment).
   - The Security tab check happens after the job first runs; a fork-PR skip is expected.
   - Review fixes (code-reviewer 2026-12-13):
     - D17;
     - the coverage jq requires exactly one SARIF run (`.runs | type == "array" and length == 1`);
     - the coverage step greps `zizmor-sarif-stderr.log` for every workflow file, like the JSON log;
     - zizmor URI prefixing and guard in the code-scanning job (D19), and a guard in the code-scanning job that no rewritten Checkov URI still starts with `src/` or `/`;
     - D18 note in the job comment;
     - ✅ user's local SARIF run (2026-12-13): with `-w /repo` and input `.github/workflows/`, zizmor gave the URI `t.yml`, so the D19 rewrite is needed; the same run on the real working tree gave exit 0, 1 run, 0 findings, so no `excessive-permissions` on the new job-level `security-events: write`. If it fires: waiver in `triage/waivers.yaml`, never a zizmor ignore (D16).
   - Result:
     - Commit: `763d3fd` (the user's S7 commit, pushed).
     - CI run: 49051871602, green.
     - What changed:
       - a new `code-scanning` job, the only job with `security-events: write`. It skips fork PRs and isn't in triage's `needs`;
       - zizmor does a second SARIF run, and the coverage check requires one run and greps both logs;
       - Checkov URIs drop their `src/` prefix (D17) and zizmor URIs get a `.github/workflows/` prefix (D19), each guarded, and an upload is skipped if its guard fails.
     - Reviews: code-reviewer ran three rounds. First: Checkov `src/` paths, unverified zizmor paths, a single-run check, and D18. Second: the guards didn't block the upload, fixed with step `outcome` conditions. Third: clean.
     - Security tab (pr:8):
       - the Tool filter lists Semgrep OSS, checkov and zizmor;
       - 38 open alerts;
       - Semgrep alerts link to `app/...` files with line numbers;
       - Checkov shows 2 alerts, both CKV_DOCKER_2 (HEALTHCHECK), at `app/Dockerfile:1` and `app/infrastructure/Dockerfile:1`, which confirms D17;
       - zizmor has 0 alerts.
     - For S8: code scanning shows CKV_DOCKER_2 as "Error" (Checkov's SARIF level), while triage reports it without gating (rule 5). The two severities differ, and the triage gate is the one that counts.
     - Still open: `main` shows "not scanned yet" until the merge; check its first upload in S9 (done in S10).
     - Not checked: the zizmor `-w /repo` URI form with a real finding (the D19 guard covers it). The `gh api` code-scanning endpoints return 403 with the user's fine-grained token, so the check was done in the web UI.

✅ **S8** Write `docs/findings/pipeline-hardening.md` (before and after zizmor, Checkov GHA, actionlint; the `$RUNNER_TEMP` token exposure as the headline finding; D14 and D15 notes) and the final `security.yml` header comment; update `ci-workflows.md` if anything changed.
   - Check: The write-up cites before/after counts from real runs (S0 and S9 files, CI run IDs), names the `$RUNNER_TEMP` token exposure and its fix, and records D14/D15. The `security.yml` header no longer lists items as unhardened.
   - Write-up items from S3 (note each with its run ID: run #28 48984903379, run #29 48985637283, run #30 48985970656):
     - Checkov can silently skip a schema-invalid workflow file: no parsing error, no stderr. Only the phase 5 coverage check (framework present in the JSON) caught it in run #29.
     - Keep `cancel-in-progress` literal (see the D4 amendment).
   - Result:
     - Commits `0de7c9c` (write-up `docs/findings/pipeline-hardening.md`, final `security.yml` header, `ci-workflows.md` updates) and `94827bd` (plan).
     - code-reviewer ran two rounds: the first found 9 doc-accuracy findings, the second was clean. Plus one fix by Claude that moved the "8 suppressed" note to the online row.
     - CI run 49100626080 green, Gate PASSED.
✅ **S9 (you)** After: rerun zizmor (offline and online) and actionlint, and Checkov GHA from the CI run. CI and triage green; `code-reviewer` clean review; commit and PR when the user asks.
   - Check: Dependabot tab shows the config parsed, 3 ecosystems (moved from S4); zizmor offline: 0 findings from the rule 7 list; zizmor online: no impostor-commit / known-vulnerable-actions findings; actionlint: 0 or each remaining hit explained; Checkov GHA checks still pass; CI triage green; `code-reviewer` clean; main branch code-scanning upload after merge.
   - Results (2026-12-13, user):
     - **zizmor online:** exit 0, no findings, 10 suppressed (persona). All four online audits are clean, including `stale-action-refs`. With `--user`, the run needs `-e HOME=/tmp`: the first attempt failed with a cache-dir error at `/.cache/zizmor`. A throwaway fine-grained, public-read-only token was used. The user's main token, which has write access, was rejected for this run.
     - **zizmor auditor:** 10 findings (9 `anonymous-definition`, 1 `undocumented-permissions` Low on the code-scanning `security-events: write`). Fixed with inline permission comments (user's choice), and the rerun gave 9, all `anonymous-definition`.
     - **actionlint:** exit 0, no output.
     - **Checkov `github_actions`:** CI run 49100626080 gave 324 passed, 0 failed. Dockerfile: 308 passed, 2 failed (both CKV_DOCKER_2, not gating).
     - **Concurrency:** run #29 (48985637283) has the status cancelled; the push of `0b774da` superseded it.
     - **D15 cache-mode:** "Save Trivy DB" saved on PR run 49100626080, so the default saves on `pull_request`. "Save KEV cache" was skipped by its own key condition (the cache was reused), which says nothing about cache-mode.
     - **Still open:** the final code-reviewer pass on the branch, then the commit, PR and merge. After the merge: the Dependabot tab shows 3 ecosystems, and the first code-scanning upload on `main` (all done: S9 result line, S10).
     - Run #29 (48985637283): both hold. Its checkov job failed the coverage step first; the push of `0b774da` then cancelled the rest of the run, so `gh run list` shows it as cancelled.
     - D16(b) uses `--no-ignores`, not a grep. Checked 2026-12-13 anyway: the only `zizmor: ignore` text in `.github/workflows/` is the explanatory comment at `security.yml:649`. The S9 permission comments explain permissions; they are not zizmor ignores, and the finding was fixed, not waived.
   - Result: committed as `2b94f28`, merged to `main` via PR #8, and run 49103338624 on `main` green.

✅ **S10 (you)** Post-merge checks and phase 9 close-out (follow-up PR on branch `phase-9-followup`).
   - (you) Check the first CI run on `main`. Done: run 49103338624, green (5m16s), the merge commit of PR #8.
   - (you) Check the Dependabot tab. Done: 3 entries (`.github/workflows/security.yml` github-actions, `app/Dockerfile` docker, `triage/requirements.txt` pip). Docker job warning: cooldown not applied (see D5d). Docker opened PR #10 (see D20).
   - (you) Check the first code-scanning upload on `main` (Security → Code scanning, `branch:main`: tools Semgrep OSS, checkov, zizmor; open-alert count). Done: merge run 49103338624 uploaded; `branch:main` shows 38 open alerts (same as PR #8); Tool filter lists Semgrep OSS, checkov and zizmor (zizmor 0 alerts).
   - implementer: D20 (`dependabot.yml` ignore with a reason comment; a Manual bumps row in `local-scanning.md`); fill the two "TODO (after merge)" cells in `docs/findings/pipeline-hardening.md` (lines 51–52) with the results; add the PR #10 stage-mismatch lesson and the docker-cooldown limit to the write-up.
   - plan-writer: mark S9 and S10 ✅ and phase 9 ✅ in `roadmap.md`; record the open follow-up "ZAP Client Spider coverage of the 10028 open-redirect link" in the roadmap.
   - Check: `code-reviewer` clean review; CI green on the follow-up PR; the user closes PR #10.
   - Result: follow-up PR on branch phase-9-followup, CI run 49105142082 success; PR #10 closed (state CLOSED) with a pointer to D20.

---

## Open questions

All answered 2026-12-12 by the user (see the Decisions table):

- D5c pip (Dependabot for `triage/requirements.txt`): yes
- D5d cooldown: Dependabot default (3 days), no `cooldown` key
- D6 scanner image bumps: manual list in `local-scanning.md`
- D8 zizmor offline in CI; online audits run locally in S0 and S9
- D10 zizmor in the gate: rule 7 with the five named audits
- D12 actionlint run locally only (S0, S9), not in CI
- D13 SARIF upload to code scanning: yes, per tool
- D14 OIDC publish: skipped; reason recorded in the write-up
