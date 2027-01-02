# OWASP Juice Shop DevSecOps pipeline: a retrospective

> **Warning: Juice Shop is deliberately vulnerable.** Run it only on localhost or inside the CI runner. Never deploy it anywhere reachable from the internet. See [ground-rules.md](.claude/rules/ground-rules.md).

## What this is

A learning project, written for my future self. [OWASP Juice Shop](app/VENDORED.md) v20.2.0 is vendored into `app/`, and `app/VENDORED.md` lists every local change. Six scanners run in GitHub Actions: Gitleaks, Trivy, Semgrep, Checkov, the ZAP baseline and zizmor. A Python triage script combines their output and decides pass or fail. Phase 9 hardened the pipeline itself. Phase 10 adds an LLM advisor that gives each finding an advisory verdict. It never gates, and triage is still the only gate. [llm-advisor.md](docs/findings/llm-advisor.md)

Every fact here comes from a file in this repo or from git. The scanner output in `reports/` is data, and it was not used as a source.

Dates: 2026-10-02 to 2026-12-13. 85 commits and 13 merged PRs before this README (#1 to #14; #10 was closed, not merged). The full roadmap is in [roadmap.md](.claude/plans/roadmap.md).

Updated 2027-01-02 for phase 10 (through PR #22 and PR #20).

```mermaid
flowchart LR
  build["build: image"] --> trivy["trivy: image and lockfiles"]
  build --> zap["zap: baseline, internal network"]
  gitleaks["gitleaks: git history"]
  semgrep["semgrep: app/"]
  checkov["checkov: Dockerfile and workflows"]
  zizmor["zizmor: workflows"]
  advisor["advisor-tests: offline, never gates"]
  gitleaks --> triage["triage: the gate"]
  trivy --> triage
  zap --> triage
  semgrep --> triage
  checkov --> triage
  zizmor --> triage
  semgrep -.->|SARIF| cs["code-scanning: never gates"]
  checkov -.->|SARIF| cs
  zizmor -.->|SARIF| cs
```

Gitleaks, Semgrep, Checkov and zizmor have no `needs:`, so they start with the build. Trivy and ZAP wait for the image. Triage needs all six scans. Code scanning needs Semgrep, Checkov and zizmor. `advisor-tests` has no `needs:` either, so it starts at once. Triage doesn't need it, so it never gates. Source: [security.yml](.github/workflows/security.yml).

### Why three scanners also go to code scanning

Triage and code scanning do different jobs. Code scanning never re-checks a finding, and it never gates.

| | Triage | Code scanning |
|---|---|---|
| Question | Should this build fail? | Where in the code is the problem, and is it still there? |
| Where to look | The run's step summary and `triage.json` | The Security tab, and notes on the changed lines in a PR |
| Memory | None: each run starts fresh | An alert stays open until a later scan stops finding it, then it is marked fixed |
| Gates | Yes, the only gate | Never. Branch protection requires only `triage` (phase 9 D18) |

Code scanning attaches each alert to a line of a file in this repo. So it fits only scanners whose findings point at a line of code:

| Scanner | Writes SARIF? | A finding points at | In code scanning |
|---|---|---|---|
| Semgrep | Yes | A line in `app/` | Yes |
| Checkov | Yes | A line in `app/Dockerfile` or a workflow | Yes, after stripping the `src/` prefix (D17) |
| zizmor | Yes, from a second run | A line in `.github/workflows/` | Yes (D13 amendment) |
| Gitleaks | Yes | A secret, often in an old commit | No. Its SARIF would put the matched text into the Security tab of a public repo; CI keeps only a sha256 of each secret. |
| Trivy | Yes | A package inside the image or a lockfile | No. An image CVE has no repo line to attach to, and most rows are deliberate or have no fix. |
| ZAP | No | A URL on the running app | No. There is no file to attach to. |

All six still reach triage, so nothing is lost. The upload was optional (D13 in [phase-9-lockdown.md](.claude/plans/phase-9-lockdown.md)). Without it the build works the same, but the PR notes and the alert history are gone.

## Top lessons

- **A clean report means nothing matched, not safe.** Gitleaks missed two bare key files that no rule covered. A custom rule closes only a gap you already know about. [gitleaks.md](docs/findings/gitleaks.md)
- **Exit codes lie, so every scanner needs a coverage check.** ZAP exits 1 when Python crashes. Checkov dropped a whole workflow with no error (lesson 1 in [pipeline-hardening.md](docs/findings/pipeline-hardening.md)). The coverage checks, not the exit codes, decide whether a scan ran. [zap.md](docs/findings/zap.md), [checkov.md](docs/findings/checkov.md)
- **A pinned image is not the whole scanner.** ZAP's add-on was downloaded at run time, so the digest never covered it. Without the add-on, six rules dropped out, and the exit code and endpoint count still looked normal. [zap.md](docs/findings/zap.md)
- **Vulnerability database drift turns builds red with no code change.** A scan is a snapshot of the code and the advisory data. An old green run says nothing about the next one. Phase 9 failed on 29 rows from unchanged code. [trivy.md](docs/findings/trivy.md)
- **"Not dev" does not mean "ships".** Build tools listed under `dependencies` count as production, and so do `devOptional` packages. Triage needs its own label for frontend-lockfile findings: build tooling versus browser bundle. [trivy.md](docs/findings/trivy.md)
- **Scanners miss whole classes.** Semgrep missed NoSQL injection, XXE, SSRF and a B2B code execution, probably because it had no rule for those libraries or APIs. A clean result says nothing about logic bugs. [semgrep.md](docs/findings/semgrep.md)
- **An SPA needs the Client Spider, and a browser follows links out of scope.** Without `-j`, ZAP saw 65 endpoints and no API. With it, ZAP followed an open redirect to GitHub, so the network had to be `--internal`. [zap.md](docs/findings/zap.md)
- **The CI token was readable by two scanner containers until phase 9.** `actions/checkout` wrote the token to `$RUNNER_TEMP`, and the gitleaks and trivy jobs mounted that directory into their containers. Nothing needed the token after checkout. [pipeline-hardening.md](docs/findings/pipeline-hardening.md)
- **Tool-level ignores bypass a gate that requires reasons.** zizmor's own ignore comments and config would skip rule 7 with no reason, owner or expiry. Only `triage/waivers.yaml` may hold an exception. [pipeline-hardening.md](docs/findings/pipeline-hardening.md)
- **Dependabot treats each `FROM` on its own.** It moved the installer stage to Node 26 and left the runtime on Node 24, and it never proposes a runtime major, because that is a different image name. [pipeline-hardening.md](docs/findings/pipeline-hardening.md)
- **Reading the output finds what rules don't.** A stack trace on a 403 page leaked server paths. Rule 90022 passed, and no rule reported the leak. [zap.md](docs/findings/zap.md)
- **AI can help group and categorize findings, and so reduce human effort.** Grouping 275 findings into 111 units is plain code: one unit per finding, except Trivy, where one package group is one unit (55 groups hold 219 findings). The model gives each unit a label and a reason, and groups the findings into 21 root-cause clusters. On the first pass the advisor matched 51 of my 87 labels (kappa 0.42). I did not time the work, so this is not a time-saved number. [llm-advisor.md](docs/findings/llm-advisor.md)

## Mistakes and how they were caught

I list them all. None of them leaked a secret. The token exposure reached only our own pinned containers.

- **The repo was created public by mistake.**
  - Caught: the source does not record how it was noticed.
  - Fixed: switched to private on 2026-10-02. Public again on 2026-10-24, when branch protection needed it. [roadmap.md](.claude/plans/roadmap.md)
- **The job token was readable by scanner containers.**
  - Caught: the researcher found the path in phase 9, not a scanner. zizmor rated it Low.
  - Fixed: `persist-credentials: false` on every checkout. [pipeline-hardening.md](docs/findings/pipeline-hardening.md)
- **A local "pass" reused an old scan.**
  - Caught: CI, which scans everything fresh, caught the stale result.
  - Fixed: F2d, a scoped npm override (`a894857`). [trivy.md](docs/findings/trivy.md)
  - Lesson: a DB update invalidates every earlier scan, not only the one you rerun. [trivy.md](docs/findings/trivy.md)
- **A check ran on an image that had not been rebuilt.**
  - Caught: a comparison script found the lockfile and the image disagreeing.
  - Fixed: rebuild, then scan. [trivy.md](docs/findings/trivy.md)
- **A waiver was too broad.**
  - Caught: while fixing F1, the waiver's fingerprint turned out to cover a second copy of the package, which its reason did not describe.
  - Fixed: the waiver was removed when F1 fixed the backend copy. A frontend copy of `proxy-addr` 2.0.7 still appears in the fs scan: it is build stage only (D7), so it doesn't gate. [trivy.md](docs/findings/trivy.md)
- **A test wrote into the real CI step summary.**
  - Caught: while triaging run #21, `test_cli.py` did not clear `GITHUB_STEP_SUMMARY`.
  - Fixed: its own commit. [trivy-drift-2026-12.md](.claude/plans/trivy-drift-2026-12.md)
- **The first build failed on a floating dependency.**
  - Caught: the first build failed, because `@angular/build` 22.2 no longer wrote `stats.json`.
  - Fixed: commit the lockfiles. [roadmap.md](.claude/plans/roadmap.md)
- **zizmor's own ignores would bypass rule 7.**
  - Caught: the code-reviewer, in phase 9 S6.
  - Fixed: `--no-config --no-ignores`, and triage keeps any ignored entry as a finding. [phase-9-lockdown.md](.claude/plans/phase-9-lockdown.md)
- **Checkov silently skipped a workflow.**
  - Caught: run 48985637283 failed the coverage check. The expression in `cancel-in-progress` made Checkov drop the file, with no error.
  - Fixed: move the expression out. [pipeline-hardening.md](docs/findings/pipeline-hardening.md)

## What I'd do differently

- I would harden the workflow in phase 1, not phase 9: SHA pins and `persist-credentials: false` from the first commit (`permissions: {}` was already there from phase 1). The token sat readable by the gitleaks and trivy containers from the phases that added them until phase 9.
- I would add a coverage check next to each scanner from its first CI run, and never trust exit codes.
- I would plan for vulnerability-database drift from day one, with a scheduled run, so drift shows up outside a feature PR.
- I would run triage only on CI artifacts, never on a mix of local scans.
- I would decide repo visibility before the first push.

## Phase by phase

### Phases 0 and 1: setup and the first build

- Docker, a git repo, and Juice Shop v20.2.0 vendored into `app/`. [roadmap.md](.claude/plans/roadmap.md)
- The image builds in 102 s, 513 MB on disk. Upstream's `postinstall` hides 158 `tsc` errors with `|| cd .`.
- Surprise: the floating `@angular/build` broke the build, so the lockfiles were committed.

### Phase 2: Gitleaks v8.30.1

- Format: JSON, with each secret replaced by its sha256. SARIF has no separate secret field to hash, and `--redact` gives every finding the same hash, which breaks fingerprinting.
- Headline: 8 findings. Two bare `.key` files were missed and needed a custom rule.
- Surprise: a clean report means only that nothing matched. [gitleaks.md](docs/findings/gitleaks.md)

### Phase 3: Trivy 0.75.0

- Format: JSON, because `FixedVersion`, `PkgPath` and the dependency type are in it. The image is run directly, not through `trivy-action`, after the March 2026 incident ([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
- Headline: all Critical and High rows are npm packages. 50 of the 55 in the image have a fix.
- Surprise: the image did not follow the lockfile for 11 production packages. `npm dedupe` was the likely cause. [trivy.md](docs/findings/trivy.md)

### Phase 4: Semgrep 1.179.0

- Format: JSON for triage, because SARIF has no severity and the fingerprint is redacted without a login. SARIF comes from the same run for code scanning.
- Headline: 55 findings, cut to 37 by `.semgrepignore`. All 5 first-party `ERROR`s are real and deliberate.
- Surprise: a custom `.semgrepignore` replaces Semgrep's defaults, so they had to be restated. [semgrep.md](docs/findings/semgrep.md)

### Phase 5: Checkov 3.3.22

- Format: JSON for triage, because it carries the framework. SARIF from the same run. Severity is null without an account, so triage never filters on it.
- Headline: 7 checks gate, and CKV_DOCKER_2 is report only. Dockerfile: 324 passed, 3 failed.
- Surprise: with an output path error, Checkov exits 0 and writes nothing. [checkov.md](docs/findings/checkov.md)

### Phase 6: ZAP baseline 2.17.0

- Format: JSON (`-J`), which has no WARN or FAIL level. Triage reads `.zap/rules.tsv` and matches on `pluginid`.
- The Client Spider (`-j`) runs on an `--internal` network, with the pscanrulesBeta v50 add-on pinned by hash.
- Headline: three FAIL rules: 10038 (no CSP), 10028 (open redirect) and 10115 (polyfill.io). [zap.md](docs/findings/zap.md)

### Phase 7: the triage script

- `triage/` in Python. Gating rules 1 to 6 first. Exit codes 0 (pass), 1 (gate failed) and 2 (script error).
- Output: stdout, the step summary, and `reports/triage.json`, with every finding and its gate decision.
- Surprise: the review's first round found 9 issues, including one about the KEV truncated-feed check. [phase-7-triage.md](.claude/plans/phase-7-triage.md)

### Phase 8: fix a few findings

- Five fixes: F1 lockfile refresh, F2 `npm ci`, F3 base images pinned by digest, F4 parameterised search, F5 CSP.
- Surprise: matching the lockfile made the image scan worse by 2 rows, because drift had been hiding two findings. [trivy.md](docs/findings/trivy.md), [semgrep.md](docs/findings/semgrep.md), [zap.md](docs/findings/zap.md), [phase-8-fixes.md](.claude/plans/phase-8-fixes.md)

### Interlude: Trivy DB drift

- A database update turned PR #8 red: 29 blocking rule 3 rows on code that had not changed.
- Handled in seven groups (A to G) in PR #9: four fixed (A, C, D, F) and three waived until 2027-01-16 (B, E, G; E also got a partial mitigation). Each group has its own commit, except B and G, which share one. [trivy-drift-2026-12.md](.claude/plans/trivy-drift-2026-12.md)

### Phase 9: lock down the pipeline

- zizmor 1.33.1, run offline, with five rule 7 audits gating.
- Format: JSON for triage. zizmor writes one format per run, so SARIF needs a second run.
- Headline: 30 `uses:` pinned to commit SHAs, `persist-credentials: false` on all 9 checkouts, Dependabot on 3 ecosystems, Checkov GitHub Actions 324 passed and 0 failed.
- Surprise: zizmor rated the token exposure Low (`artipacked`), and research found it, not a scanner. [pipeline-hardening.md](docs/findings/pipeline-hardening.md), [phase-9-lockdown.md](.claude/plans/phase-9-lockdown.md)

### Interlude: January 2027 CVEs

- PR #20's triage failed on 8 rows (exit 1). The cause was advisory data, not code: the lockfiles didn't change, so the Trivy DB most likely gained these rows after `main`'s last green run (2026-12-14). vite's CVE was already in KEV on 2026-12-11; triage flags KEV only on CVEs Trivy reports.
- vite was the first rule 2 (KEV) block in any triage report I kept locally (6 earlier reports). It is build tooling, but the CI runner holds the job's token, so it still counts as a supply-chain risk.
- Five fixes, one commit each (vite, ws, js-yaml, parse5, http-cache-semantics), merged as PR #21 (`0799e24`), where triage passed (run 53240838995). The docs followed in PR #22 (`3c9ff2a`).
- Lesson: a parent that pins a version exactly can't be fixed by an in-range update, and a waiver matches only the version it names. [trivy.md](docs/findings/trivy.md), [cve-fixes-2027-01.md](.claude/plans/cve-fixes-2027-01.md)

### Phase 10: LLM advisor

- `advisor/` sends each finding, and each Trivy package group, to `claude -p` on my Claude subscription, never the paid API. It gives each one a verdict and a short reason, then groups the findings by root cause. It never gates.
- Headline: 111 units, 112 calls, 0 failures and 21 clusters in the run on the 2026-12-20 reports. Agreement with my labels: 51 of 87 on the first pass (kappa 0.42), then 86 of 87 after my rulings (kappa 0.98). The second figure is close to 1 by construction, because 35 of the 36 rulings took the advisor's label.
- Surprise: I was surprised by how much AI changed my mind on labeling findings. Of the 36 first-pass disagreements, I ruled for the advisor on 35 and for my own label on 1 (`dast:2`). [llm-advisor.md](docs/findings/llm-advisor.md), [phase-10-llm-advisor.md](.claude/plans/phase-10-llm-advisor.md)

## The gate

Rules are in [gating-policy.md](.claude/rules/gating-policy.md). Each blocking finding names its rule number in the report.

1. Any unwaived Gitleaks secret. Rotate it.
2. Any CVE in CISA KEV, at any severity, in any scope.
3. A Critical or High CVE with a fix, in production dependencies or the final image. Frontend build tooling is "build stage only": reported, not gated (D7).
4. A Semgrep `ERROR`, `HIGH` or `CRITICAL` in first-party code.
5. A named list of Checkov checks in `app/Dockerfile` and the workflows. CKV_DOCKER_2 is report only.
6. ZAP FAIL rules: 10038, 10028 and 10115.
7. zizmor findings in five audits, at any severity: `unpinned-uses`, `artipacked`, `template-injection`, `dangerous-triggers` and `excessive-permissions`.

Waivers are in [waivers.yaml](triage/waivers.yaml). Each needs a reason, an owner and an expiry. There are 75 waivers, and all 75 expire on 2027-01-16. The advisor never gates: its verdicts don't change triage's decision. [llm-advisor.md](docs/findings/llm-advisor.md)

## What review caught

Every phase went through the agent pipeline: researcher, plan-writer, human review, implementer and code-reviewer. [feature-pipeline.md](.claude/rules/feature-pipeline.md)

- **Phase 7, round 1:** 9 issues, including the KEV truncated-feed check. [phase-7-triage.md](.claude/plans/phase-7-triage.md)
- **Phase 9, S6:** zizmor's ignore paths bypassed rule 7. The fix was D16. [phase-9-lockdown.md](.claude/plans/phase-9-lockdown.md)
- **Phase 9, S7:** the SARIF guards did not stop the upload. The fix was step `outcome` conditions. [phase-9-lockdown.md](.claude/plans/phase-9-lockdown.md)
- **Phase 9 research:** the token exposure through `$RUNNER_TEMP`. [pipeline-hardening.md](docs/findings/pipeline-hardening.md)
- **Phase 4, confirmed in phase 8 (D8):** upstream's own "correct" answer in `codefixes/` would break search. [semgrep.md](docs/findings/semgrep.md)
- **Phase 10, S10:** the docs said the advisor never sees the gating policy. It sees a one-paragraph summary of the gate's categories and triage's reachability hints. It never sees the policy file itself. [phase-10-llm-advisor.md](.claude/plans/phase-10-llm-advisor.md)
- **Phase 10, S7c:** stale adjudications (ones the advisor's newer answer no longer matched) were counted in the final numbers. D29g stopped that. [phase-10-llm-advisor.md](.claude/plans/phase-10-llm-advisor.md)
- **README update, review round 1:** this update's first draft said the CVE fixes merged as PR #22; git shows PR #21 (`0799e24`) merged the fixes and PR #22 (`3c9ff2a`) only the docs. It also caught a claim that the CISA KEV feed moved: vite's CVE was in KEV on 2026-12-11, before `main`'s last green run, so the Trivy DB most likely changed, not the code. [readme-phase-10.md](.claude/plans/readme-phase-10.md)

## Open items and known limits

- **ZAP spider coverage.** The Client Spider reaches the open-redirect link only on some runs: it missed it on runs 48967372969 and 48978502523, so waiver `dast:10028` was reported stale. The waiver is kept because the redirect is deliberate and still present (D10 in [trivy-drift-2026-12.md](.claude/plans/trivy-drift-2026-12.md)); removing it would let rule 6 block an unrelated PR.
- **Leftovers from D15 (phases 8 and 9).** The Dockerfile build stage still installs `typescript` and `cyclonedx` with version ranges, not pins (phase 9 D15, [pipeline-hardening.md](docs/findings/pipeline-hardening.md)). The `|| cd .` also hides 158 `tsc` errors (phase 8 D15, [phase-8-fixes.md](.claude/plans/phase-8-fixes.md); the count is from [roadmap.md](.claude/plans/roadmap.md)).
- **OIDC publish skipped** (phase 9 D14). There is no publish step. [pipeline-hardening.md](docs/findings/pipeline-hardening.md)
- **Rule limits.** CKV_DOCKER_3 is file-wide, CKV_DOCKER_8 misses `USER 0`, CKV_DOCKER_7 accepts mutable tags, and CKV_GHA_2 covers 17 fixed patterns. [gating-policy.md](.claude/rules/gating-policy.md), [checkov.md](docs/findings/checkov.md)
- **Node majors are bumped by hand** (phase 9 D20). [pipeline-hardening.md](docs/findings/pipeline-hardening.md)
- **Waivers expire on 2027-01-16.** All 75 are re-judged then, or they block again.
- **No advisor CI job.** Part B was dropped, because a CI runner can't use the subscription. The advisor runs by hand, and CI runs only its offline tests. [llm-advisor.md](docs/findings/llm-advisor.md)
- **http-cache-semantics 4.3.0 is tested at the library API level only.** The default config never calls `downloadToFile`, so the real fetch path never ran locally. The CI run is the only end-to-end check. [trivy.md](docs/findings/trivy.md)

## How to run

- Local scanner commands, triage on CI artifacts and the ZAP block: [local-scanning.md](.claude/rules/local-scanning.md).
- The pipeline: [security.yml](.github/workflows/security.yml).
- The gate: [triage.py](triage/triage.py). Exit 0 passes, 1 fails the gate and 2 is a script error.
- A red build names the rule number for each blocking finding. Read that rule in [gating-policy.md](.claude/rules/gating-policy.md), then fix the finding or add a waiver with a real reason. Don't suppress it in the scanner config.
- The advisor, dry run (no model call): `advisor/.venv/bin/python -m advisor REPORT_DIR --dry-run`. A live run spends the subscription, so I run it by hand, with `--max-calls N`.
- The advisor's eval against my labels: `advisor/.venv/bin/python -m advisor.eval REPORT_DIR`. Rules: [advisor.md](.claude/rules/advisor.md).

## Layout

```
app/                  Juice Shop v20.2.0 and its Dockerfile
.github/workflows/    security.yml (no deploy.yml: OIDC was skipped)
triage/               the gate: parsers, policy, waivers and tests
advisor/              LLM advisor (phase 10): advisory, never gates
docs/findings/        one note per scanner
.claude/              rules, agents and plans
```

The full layout is in [layout.md](.claude/rules/layout.md).
