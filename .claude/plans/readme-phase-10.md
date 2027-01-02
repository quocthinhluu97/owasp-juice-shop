# README update for phase 10, plus status wrap-up

Status: **▶ in progress (S3 review fixes)** · Branch: `readme-phase-10` (from `main` at `3323cf1`, after PR #20 merged) · Plan written 2027-01-02 · Pipeline: `.claude/rules/feature-pipeline.md`

Approved: 2027-01-02 (user)

## Context

Phase 10 (PR #20) and the January 2027 CVE fixes (PR #21 fixes, PR #22 docs) are merged. `README.md` is a retrospective in the user's voice, written for future me, built by `retrospective-readme.md`. It still describes the project as ending at phase 9, and the plan and roadmap statuses still say "pending merge".

The researcher stage is skipped: this is a docs change that needs no outside facts. The README's rule from `retrospective-readme.md` (R7) stands: every fact comes from a file in the repo or from git. `reports/` is not a source.

## Decisions

| Decision | Reason | Status |
|---|---|---|
| D1 **Top lessons: the only phase 10 lesson is the user's.** AI can help group and categorize findings, and so reduce human effort. Accuracy: the grouping of 275 findings into 111 units is deterministic code (D6: one unit per Trivy package group; 55 groups hold 219 findings). The categorizing (a label and reason for each unit) and the root-cause clustering (21 clusters in the S8 run) are the model's. After the user's review, the advisor matched 86/87 final labels (kappa 0.98; first pass 51/87 = 0.59, kappa 0.42). Effort was not timed, so the README cites those counts and makes no time-saved claim. Source: `docs/findings/llm-advisor.md` (lines ~16, 28, 73-102). | User choice, for the README's voice. | decided 2027-01-02 (user) |
| D2 **Update the README in place**, in the existing sections, not as a separate addendum. Keep the original header's historical counts ("85 commits and 13 merged PRs before this README"). Add one dated line saying it was updated on 2027-01-02 for phase 10 (through PR #22 and PR #20). | Keeps one landing page; the historical counts stay as written when they were true. | decided 2027-01-02 (user) |
| D3 **Phase 10 "Surprise" bullet, in the user's words:** "I was surprised by how much AI changed my mind on labeling findings." Supporting fact: of the 36 first-pass disagreements, the user ruled for the advisor on 35 and for their own label on 1 (`dast:2`). Source: `docs/findings/llm-advisor.md` (lines 100-101, "you were right: 1, advisor was right: 35"); `advisor/eval/labels.yaml` (line 358, `dast:2`). | The user's own words for the surprise. The counts show the change of mind in numbers. | decided 2027-01-02 (user) |

## Steps

1. ✅ **Implementer: README.md edits** (each fact with a link, as the README already does). Files: `README.md`.
   - "What this is": the last phase is an LLM advisor (phase 10), advisory only, never gating; phase 9 hardened the pipeline.
   - Mermaid diagram plus its paragraph: add the `advisor-tests` job (offline tests, never gates). Check `.github/workflows/security.yml` for its `needs:`. If it has none, it starts at once, and the diagram and paragraph say so.
   - "Top lessons": D1's lesson, linking `docs/findings/llm-advisor.md`.
   - "Phase by phase":
     - "Interlude: January 2027 CVEs": PR #20's triage failed on 8 rows from advisory data that changed, not code. vite was the first rule 2 (KEV) block, in build tooling. 5 fixes, one commit each, merged as PR #21 (fixes) and PR #22 (docs). Links to `docs/findings/trivy.md` and `.claude/plans/cve-fixes-2027-01.md`.
     - "Phase 10: LLM advisor", in the same bullet style as phase 9: what it is (`claude -p` on the subscription, never the paid API; advisory; triage stays the only gate). Headline numbers: 111 units, 112 calls, 0 failures, 21 clusters; agreement 51/87 (kappa 0.42) → 86/87 (kappa 0.98) after adjudication. "Surprise" bullet per D3, with the 35-of-36 count and a link to `docs/findings/llm-advisor.md`. Links to `docs/findings/llm-advisor.md` and `.claude/plans/phase-10-llm-advisor.md`.
   - "The gate": "76 waivers" → 75, all expiring 2027-01-16. Add one line that the advisor never gates.
   - "What review caught": three items, each verified against its plan file before it is written:
     - Phase 10 S10: the docs claimed the advisor never sees the gating policy. It sees a one-paragraph summary plus triage hints.
     - Phase 10 S7c: stale adjudications were counted in the final numbers. Fixed by D29g.
     - README update, review round 1: the first draft's PR #21/#22 attribution and the unsupported "KEV feed moved" claim (sources: git, this plan's S3 round 1 note). The original "early draft said published after" item was dropped: no file or commit records it.
   - "Open items and known limits":
     - The advisor has no CI job (Part B dropped); it runs by hand on the subscription.
     - The http-cache-semantics 4.3.0 override was checked only at the library API level, because the default config never calls `downloadToFile`.
     - Waivers: 75, expiring 2027-01-16.
   - "How to run": `advisor/.venv/bin/python -m advisor REPORT_DIR --dry-run`. A live run spends the subscription and is the user's to run, with `--max-calls`. Also `python -m advisor.eval REPORT_DIR`. Link `.claude/rules/advisor.md`.
   - "Layout": add `advisor/` (LLM advisor, advisory, never gates).
   - Dated update line per D2.
   - Check: every relative link resolves; every number traces to a file; the Mermaid block is valid; no secrets; no `reports/` content.

2. ✅ **Status wrap-up (plan-writer).** Files: `.claude/plans/phase-10-llm-advisor.md`, `.claude/plans/cve-fixes-2027-01.md`, `.claude/plans/roadmap.md`.
   - `phase-10-llm-advisor.md` status → merged as PR #20 (head `14bc7f4`; CI run `53243500094` green).
   - `cve-fixes-2027-01.md`: S8 ✅ (fixes merged as PR #21 `0799e24`, docs as PR #22 `3c9ff2a`; PR #20 then passed triage). Plan status ✅.
   - `roadmap.md`: row 10 → ✅ "merged as PR #20", matching phases 8 and 9. The CVE interlude line → ✅ merged as PR #21 (fixes) and PR #22 (docs). Link this plan from the phase 10 section.
   - Check: `grep -n 'pending merge' .claude/plans/roadmap.md .claude/plans/phase-10-llm-advisor.md` gives no hits; the row 10 status reads ✅.

3. ▶ **code-reviewer: review the final state.** Every README fact is checked against its source file, links resolve, the Mermaid block stays valid, and the voice matches the rest of the README. Fixes go back through `implementer` until clean.
   - Check: the reviewer reports no inaccurate numbers, no broken links, no secrets, no `reports/` content.
   - Then commit when the user asks. The user pushes and opens the PR.
   - Review round 1 (2027-01-02): PR attribution corrected (fixes merged as PR #21, docs as PR #22); unsupported "KEV feed moved" timing claim reworded to the Trivy DB (hedged); dropped "what review caught" item restored; D1 exact words; unit description fixed.
   - Review round 2 (2027-01-02): "triage flags KEV only on CVEs Trivy reports" verified (triage/enrich.py:157-165, policy.py:111); unsourced "early draft" bullet replaced; plan nits fixed. Resolved (user approved 2027-01-02): trivy.md:422 and cve-fixes-2027-01.md:9 reworded to the Trivy DB (hedged).
   - Review round 3 (2027-01-02): README bullet now says the wrong PR #22 was in this update's first draft (no committed plan said it); plan nits fixed.

## Out of scope

- Changing any gating rule, waiver, scanner config, or advisor code.
- Reading `reports/` or any scanner output.
- Making the advisor a CI job (Part B stays dropped).

## Done when

`README.md` has D1 and D2 applied with every fact linked; the status wrap-up in step 2 is done; `code-reviewer` is clean; the user has approved this plan (`Approved: YYYY-MM-DD` recorded here) and the user has committed and merged the PR.
