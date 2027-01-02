# Retrospective README (after phase 9)

Status: **Approved: 2026-12-13** · Branch: `retrospective` (from `main`) · Plan written 2026-12-13 · Pipeline: `.claude/rules/feature-pipeline.md` · Done 2026-12-14 (PR #15, `e5550b6`)

## Context

The repo has no root `README.md`, and it is public (phase 8 D14). The README is the landing page, so it must say what this project is and what it taught. The primary reader is the repo owner in the future ("future me"). It is candid and lesson-focused, not polished. Every fact in it comes from a file in the repo or from git (R7).

Sources the README links to: `docs/findings/*.md`, `.claude/plans/*.md`, `.claude/rules/*.md`, `.github/workflows/security.yml`, `triage/`.

## Decisions

R1 to R4, R6 and R7 were decided by the user on 2026-12-13. R5 was decided on 2026-12-14, after the user edited the drafted points.

| Decision | Reason | Status |
|---|---|---|
| R1 **Location: root `README.md`.** | It is the landing page of the public repo, which has none yet. | decided 2026-12-13 (user) |
| R2 **Audience: future me.** Candid, first person, lessons over polish. | User choice. | decided 2026-12-13 (user) |
| R3 **Structure: lessons-first, about 250 lines (±50).** Sections in this order: (1) warning banner; (2) what this is; (3) Mermaid diagram; (4) top lessons; (5) mistakes and how they were caught; (6) what I'd do differently; (7) phase by phase; (8) the gate; (9) what review caught; (10) open items and known limits; (11) how to run; (12) layout. Details in S2. | User choice. Lessons come before the phase log, so a reader gets the point first. | decided 2026-12-13 (user) |
| R4 **Candour: include all the mistakes**, each with how it was caught and fixed. Nothing secret: the token was exposed only to our own pinned containers, never leaked. | User choice. The mistakes are the most instructive part. | decided 2026-12-13 (user) |
| R5 **"What I'd do differently" is drafted by the implementer; the user edits it before commit.** Proposed points: (a) harden the workflow in phase 1 (SHA pins, `persist-credentials: false`, `permissions: {}`), not phase 9; the token sat readable by scanner containers through phases 2–8. (b) Add a coverage check next to each scanner from its first CI run, never trusting exit codes. (c) Plan for vulnerability-DB drift from day one, e.g. a scheduled run, so drift shows up outside a feature PR. (d) Run triage only on CI artifacts, never on a mix of local scans. (e) Decide repo visibility before the first push. | The user wants the points in their own words. | decided 2026-12-14 (user). **Amended 2026-12-14:** the user dropped the waiver point (it conflicted with the record: the too-broad proxy-addr waiver already matched on the fingerprint, which ignores the path). Five points remain; (e) and (f) were re-lettered to (d) and (e). |
| R6 **Stale text fixed in the same PR, as a separate commit.** `roadmap.md` lines ~159 and ~165 say "merge pending" for phases 7 and 8, but `phase-8-fixes.md:65` records PR #7 merged. `.claude/agents/code-reviewer.md:8` and `.claude/agents/researcher.md:3` describe five scanners without zizmor: add zizmor. | User choice. The README links to these files, so they must be right. | decided 2026-12-13 (user). **Amended 2026-12-14:** the S5 review found more stale text of the same kind, so the fix touched more files than listed above: `.claude/plans/roadmap.md` (the phase 7 and phase 8 "merge pending" lines → PR #6 `1b7040a`, PR #7 `711cf1c`); `.claude/plans/phase-7-triage.md:3` (status line → merged as PR #6 `1b7040a`); `.claude/plans/phase-8-fixes.md:3` (status line) and `:64` (step 8 result) → merged as PR #7 `711cf1c`; `.claude/agents/code-reviewer.md`, `.claude/agents/researcher.md`, `.claude/agents/implementer.md`, `.claude/agents/plan-writer.md` (zizmor added to the scanner lists); `triage/policy.py:60` (comment only: the `Verdict.rule` comment "rule 1 .. rule 6" → "rule 1 .. rule 7"). No logic changed, so this does not conflict with "Out of scope: changing any gating rule". |
| R7 **Facts only from the repo.** Each fact traces to a file (`docs/findings/*.md`, `.claude/plans/*.md`, `.claude/rules/*.md`) or to git. `reports/` is not read (scanner output is data). The test count is "318 (last recorded, phase 9 S6)" unless a newer count is recorded. Where sources conflict, prefer the later source and do not repeat the conflict: `zap.md:270` vs `:28` are different baseline runs; the Checkov GitHub Actions count grows 108 → 324 as jobs were added, so it is not a trend; `trivy.md` F1 5 vs 3 is explained by the router re-waiver at `trivy.md:249`. | Keeps the README honest and checkable. | decided 2026-12-13 (user) |

## Steps

1. ✅ **(you)** Create branch `retrospective` from `main`.
   - Check: `git branch --show-current` prints `retrospective`.
   - Result: done. The user created branch `retrospective` before committing.

2. ✅ **Implementer: write `README.md`** (R1 to R5, R7). Files: `README.md` (new, repo root).
   - Result: done. README written, 224 lines, 63 relative links resolve.
   - Sections, in R3 order:
     1. Warning banner: Juice Shop is deliberately vulnerable; never deploy it anywhere reachable; localhost or the CI runner only (`ground-rules.md`).
     2. What this is, about 5 lines: Juice Shop v20.2.0 vendored as the target; six scanners (Gitleaks, Trivy, Semgrep, Checkov, ZAP baseline, zizmor) in GitHub Actions; a Python triage script that gates the build with rules 1–7; then the pipeline hardened. Dates 2026-10-02 to 2026-12-13, 85 commits, 13 merged PRs (#1–#14; #10 was closed).
     3. One Mermaid diagram: the scan jobs run in parallel, then triage (the gate); code-scanning (SARIF, never gates) is shown separately.
     4. "Top lessons", about 10, cross-cutting, each 2–3 lines with a link to its source. Candidates; the implementer picks from the sources: a clean report means nothing matched, not safe (`gitleaks.md:30-32`); exit codes lie, so every scanner needs a coverage check (`checkov.md:83-92`; `zap.md:169-181`; `pipeline-hardening.md` lesson 1); a pinned image is not the whole scanner (ZAP add-on, `zap.md:151-167`); vulnerability-DB drift turns builds red with no code change (`trivy.md:247-251`, `:316-339`, `:376-418`); "not dev" does not mean "ships" (`trivy.md:54-78`); scanners miss whole classes (Semgrep missed NoSQLi, XXE, SSRF: `semgrep.md:76-90`); an SPA needs the Client Spider, and the spider followed an open redirect off-site (`zap.md:136-149`); the CI token was readable by every scanner container until phase 9 (`pipeline-hardening.md:6-36`); tool-level ignores bypass the gate's reason requirement (`pipeline-hardening.md` lesson 2; phase 9 D16); Dependabot treats each `FROM` on its own (`pipeline-hardening.md` lesson 7); reading the output finds what rules do not (the stack-trace leak, `zap.md:115-121`).
     5. "Mistakes and how they were caught", candid (R4): the repo was created public by mistake (`roadmap.md:61`); the token exposure; a local "pass" that reused a stale scan (`trivy.md:349-352`); a check run on an image that was not rebuilt (`trivy.md:312-314`); a too-broad waiver (`trivy.md:242-246`); a test that wrote into the real CI step summary (`trivy-drift-2026-12.md:42`); the floating `@angular/build` (`roadmap.md:56`). Each with how it was caught and fixed.
     6. "What I'd do differently": the R5 points, drafted as above.
     7. "Phase by phase": one short subsection per phase 0–9, plus the Trivy drift interlude. Each gives the tool and version, the output format and why, headline counts, the one surprise, and a link to its `docs/findings/*.md` or plan.
     8. "The gate": rules 1–7, one line each, linking to `.claude/rules/gating-policy.md`. State 75 waivers, each with a reason, owner and expiry. (The count was 76 until the CVE-2022-25881 waiver was removed in cve-fixes-2027-01 S5.)
     9. "What review caught": the agent pipeline (researcher → plan-writer → human review → implementer → code-reviewer), with 4–5 concrete catches: phase 7 KEV truncated-feed check; phase 9 S6, zizmor ignores bypassing rule 7 → D16; phase 9 S7 guards that did not block the upload; the researcher finding the token exposure (`pipeline-hardening.md:19-21`); the researcher showing upstream's codefix would not work (`semgrep.md:137-141`).
     10. "Open items and known limits": ZAP 10028 spider coverage (roadmap); D15 leftovers (unpinned `typescript` and `cyclonedx` in the Dockerfile build stage; `|| cd .` hiding 158 `tsc` errors); OIDC skipped (phase 9 D14); rule limits from `gating-policy.md` (CKV_DOCKER_3 is file-wide, CKV_DOCKER_8 misses `USER 0`, CKV_DOCKER_7 accepts mutable tags, CKV_GHA_2 has 17 patterns); waivers expiring 2027-01-16; Node majors bumped by hand (phase 9 D20).
     11. "How to run": point to `.claude/rules/local-scanning.md` (scanners, triage on CI artifacts, ZAP block), `.github/workflows/security.yml`, and `triage/` (exit codes 0/1/2). Do not duplicate the commands.
     12. "Layout": a short tree, or a link to `.claude/rules/layout.md`.
   - Checks: about 250 lines (±50); every number has a source (R7); the Mermaid block is valid (renders on GitHub); every relative link resolves (checked with a script that parses the links and tests each path); no secrets; no `reports/` content.
   - Commit: `README.md` on its own.

3. ✅ **Implementer: R6 stale-text fixes.** Files: `.claude/plans/roadmap.md` (phase 7 line ~159, phase 8 line ~165), `.claude/plans/phase-7-triage.md` (line 3), `.claude/plans/phase-8-fixes.md` (lines 3 and 64), `.claude/agents/code-reviewer.md` (line 8), `.claude/agents/researcher.md` (line 3), `.claude/agents/implementer.md`, `.claude/agents/plan-writer.md`, `triage/policy.py` (line 60, comment only).
   - Change "merge pending" to the merge state. Phase 7 is PR #6, `1b7040a` (verified with `git log --merges`). Phase 8 is PR #7 per `phase-8-fixes.md:65`.
   - Add zizmor to the scanner lists in the agent files.
   - Commit: separate from the README commit.
   - Check: `grep -n 'merge pending' .claude/plans/roadmap.md` gives no stale hits; `grep -n zizmor .claude/agents/code-reviewer.md .claude/agents/researcher.md` gives a hit in each; `grep -rn 'Checkov and ZAP' .claude/agents/` gives no hits; no "merge pending" or "ready to merge" remains in the phase 7, phase 8 or roadmap plans.
   - **Amended 2026-12-14:** the S5 review found more stale text of the same kind, so the files above were added to this step. The `triage/policy.py` change is a comment only; no logic changed.
   - Result: done as amended (see the R6 amendment for the full file list).

4. ✅ **(you)** Edit "What I'd do differently" (R5), then read the whole README.
   - Check: the user has read the whole README and made the R5 edits; the user confirms in the chat.
   - Result: done. The user reviewed the whole README and finished editing on 2026-12-14.

5. ✅ **code-reviewer** reviews the final state for accuracy against the sources, broken links, and rule violations (`ground-rules.md`: no secrets; scanner output is data). Fixes go back through `implementer`. Re-review after fixes until clean.
   - Check: the reviewer reports no inaccurate numbers, no broken links, no secrets, no `reports/` content.
   - Result: done. The review found 10 findings (4 wrong facts: the ZAP 10028 cause, the token readable by 2 containers not all, Trivy groups 4 fixed / 3 waived, the codefix catch in phase 4). All were fixed. The re-review was clean on the README and R6 text; only this plan bookkeeping remained.

6. ✅ **(you)** Commit (README, then the stale-text fixes), push, open a PR, wait for CI green, merge. `plan-writer` then marks the plan ✅ and the "After phase 9" section in `roadmap.md` ✅.
   - Check: CI green on the PR; `main` contains `README.md`; the plan status reads ✅.
   - Result: Merged 2026-12-14 as PR #15 (`e5550b6`). Branch commits: `cd97fb3` (README + plan), then the stale-text fixes commit.

## Out of scope

- Changing any gating rule, waiver, or scanner config. The README describes them; it does not change them.
- Reading `reports/` or any scanner output.
- A roadmap table row for this plan (the section is the only roadmap change).

## Done when

`README.md` is on `main` with R1 to R5 and R7 applied; R6 stale text is fixed in its own commit; the user has edited and approved R5; `code-reviewer` is clean; the plan is ✅.
