# Trivy DB drift fix (interlude before phase 9)

Status: ✅ Done 2026-12-12 (approved 2026-12-12) · Branch: `trivy-drift-2026-12` (from `main`) · Blocks: phase 9 PR #8 (`phase-9-lockdown`) · Plan written 2026-12-12 · Pipeline: `.claude/rules/feature-pipeline.md`

## Context

CI run 48967372969 (run #21, on the phase-9-lockdown PR #8) failed triage: **29 blocking findings**, all gating rule 3 (Trivy, Critical/High with a fix available). None is in KEV (catalog 2026.12.11). The cause is Trivy DB drift: new CVEs were published since main's last green run. Phase 9's S1 change (`persist-credentials`) did not cause it. Triage output: `reports/ci-21/triage.json` (gitignored).

Triage also warned that the waiver `dast:10028:http://juice:3000` is stale.

The fix is a separate branch off `main`, merged first. Then `phase-9-lockdown` is rebased onto main and phase 9 continues at S2 (see [phase-9-lockdown.md](phase-9-lockdown.md)).

Groups of the 29 blocking rows, as decided below:

| Group | Rows | Package (installed) | Decision |
|---|---|---|---|
| A | 5 | OS packages: libc6 2.41-12+deb13u4 (CVE-2026-136270), libssl3t64 3.5.7-1~deb13u3 (CVE-2026-107494, CVE-2026-124709), libzstd1 1.5.7+dfsg-1 (CVE-2026-124851), zlib1g (CVE-2026-85091) | D1 |
| B | 13 | tar 6.2.1 at `node_modules/sqlite3/node_modules/tar` | D6 |
| C | 3 | cross-spawn 7.0.6 (CVE-2026-137199 Critical, 137197, 137198) | D2 |
| D | 3 | ws (CVE-2026-140009) | D4 |
| E | 2 | engine.io 4.1.2 via socket.io 3.1.2 (CVE-2026-137200, CVE-2026-144306) | D5 |
| F | 2 | undici 5.29.0 (CVE-2026-109383, CVE-2026-87018) | D3 |
| G | 1 | decode-uri-component 0.2.2 (CVE-2026-118664) | D6 |

Total: 5 + 13 + 3 + 3 + 2 + 2 + 1 = 29.

Facts marked "re-verify" below are leads: confirm them in the step that uses them, before relying on them.

## Decisions

All decisions D1–D8 were made by the user on 2026-12-12 through questions. D9 is a workflow rule. D10 was decided the same day, during S9.

| # | Decision | Reason | Status |
|---|---|---|---|
| D1 | **Group A (OS packages, 5 rows): bump both images.** Runtime: `gcr.io/distroless/nodejs24-debian13:nonroot`, index digest `sha256:5fdb66b60fd1637afb585b529db7d4a3c58df77d6deecae93e6fb918844497fe` (distroless commit 4c2aa745; re-verify). Its `trixie.lock.json` lists the fixed versions: libc6 2.41-12+deb13u6, libssl3t64 3.5.10-1~deb13u1, libzstd1 1.5.7+dfsg-1+deb13u1, zlib1g 1:1.3.dfsg+really1.3.1-1+deb13u1. It ships Node 24.24.0. Installer: `node:24.24.0-trixie@sha256:a9ccfa0a937cdfbe4d6ffe4ed62802b88bdb2fcaf3d4ab7ac300e6d3f006c70d` (re-verify). The new installer becomes the container used for every lockfile edit in this plan. | Keeps phase 8 D6/D7's rule that the installer's Node matches the runtime's Node true. Both digests are re-verified with `docker buildx imagetools inspect`. | decided 2026-12-12 (user) |
| D2 | **Group C (cross-spawn 7.0.6, 3 rows).** Fix: in-range `npm update cross-spawn --package-lock-only --ignore-scripts --no-audit --no-fund` in the root and frontend lockfiles. Expected result: 7.1.2. | All three CVEs are Windows-only, but the fix is easy and in range. | decided 2026-12-12 (user) |
| D3 | **Group F (undici 5.29.0, 2 rows).** Fix: in-range `npm update ai @ai-sdk/openai-compatible` in the root lockfile. Expected: ai 6.0.347, @ai-sdk/openai-compatible 2.0.96, @ai-sdk/provider-utils 4.0.69 (`undici ^6.28.0`), undici 6.29.2. @fastify/busboy probably drops out. The diff must touch only the ai family, undici and their dependencies. | The user accepted a large diff (the ai family moves about 100 patch versions). | decided 2026-12-12 (user) |
| D4 | **Group D (ws CVE-2026-140009, 3 rows): npm `overrides` for all copies.** Root `app/package.json` overrides: `"engine.io": { "ws": "7.5.15" }`, `"engine.io-client": { "ws": "7.5.15" }`, `"ethers": { "ws": "8.23.2" }`. These are the root's first overrides, so check whether an `overrides` key already exists. Frontend `app/frontend/package.json` overrides: `"@ethersproject/providers": { "ws": "8.23.2" }`, `"engine.io-client": { "ws": "7.5.15" }`. Then `npm install --package-lock-only --ignore-scripts` in each directory. | The server-side copy (engine.io 4.1.2's ws 7.4.6) is reachable before login. 7.5.15 and 8.23.2 also fix two newer ws advisories published 2026-12-09 (GHSA-w7p6-25gg-jppr, GHSA-rx28-c24h-x234). All overrides stay within the same major. The existing ws 7.4.6 waivers likely become stale (CVE-2024-37890 is fixed in 7.5.10); their removal is handled in S9. | decided 2026-12-12 (user) |
| D5 | **Group E (engine.io 4.1.2 via socket.io 3.1.2, 2 rows): waive and add a listener.** Waive both CVE-2026-137200 and CVE-2026-144306 until **2027-01-16**, with phase 8 D15's reason: the only fix is engine.io 6.6.12/13, which needs socket.io 3 → 4, a major upgrade that is deferred. 2027-01-16 is the same date as the related socket.io waivers. Also add a server `upgrade` error listener that mitigates CVE-2026-137200: an `upgrade` request to a non-Engine.IO path followed by an early disconnect raises an unhandled ECONNRESET. The listener attaches an `error` handler to each upgrade socket. Place it next to phase 8 D17's listener (the implementer locates it). The waiver reason for CVE-2026-137200 names the mitigation. The mitigation is partial and does not remove the finding, so the waiver is still needed. The `app/` change gets a "Local changes" entry in `app/VENDORED.md`. | Phase 8 D15 (socket.io 3 → 4 deferred); phase 8 D17 (socket.io listener placement). | decided 2026-12-12 (user) |
| D6 | **Groups B and G: waive until 2027-01-16** (14 rows in total). The date lines up with the 9 existing tar waivers (`triage/waivers.yaml` ~207–242), so all deferred items are re-judged together. **B** (13 rows): tar 6.2.1 at `node_modules/sqlite3/node_modules/tar` (sqlite3 5.1.7 → node-gyp 8 / cacache). CVEs: CVE-2026-140118, 140119, 140229, 140230, 140231, 140234, 140236, 140238, 140239, 140240, 140244, 140246, 140247. Reason: install-time only (node-gyp header extraction; nothing in `sqlite3/lib` requires tar, grep-level). The fix is tar 8, which removed streams and would likely break node-gyp 8.4.1's `streamPipeline` use. Even sqlite3 6.0.1 uses tar 7, which is also affected. **G** (1 row): decode-uri-component 0.2.2, CVE-2026-118664 (download 8 → got 8 → cacheable-request → normalize-url 2 → query-string 5). Reason: used only for startup downloads of config/data URLs (`lib/utils.ts` `downloadToFile`), not attacker input. The fix (0.5.1) is ESM-only and outside query-string 5's `^0.2.0` range. Every waiver needs `reason`, `owner` and `expires`, following the existing entries' format and the file header's 90-day maximum. | Deferred items are re-judged together; reasons are grep-level and version-range facts. | decided 2026-12-12 (user) |
| D7 | **Cooldown: accept and record the risk.** ws 7.5.15 and 8.23.2 and both base images were released 2026-12-09 (3 days old). cross-spawn 7.1.2 was released 2026-11-29. Record each release's age and the risk in the findings note (S10). | The user accepts them now, as phase 8 D3 did. | decided 2026-12-12 (user) |
| D8 | **Fix the test_cli leak in this branch, in its own commit.** Pre-existing bug: `triage/tests/test_cli.py` `test_script_runs_as_a_file_from_the_repo_root` (~line 207) does not clear `GITHUB_STEP_SUMMARY`, so its subprocess writes "Triage: error (exit 2)" into the real CI step summary. Fix: `monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)`, or remove the variable from the env passed to the subprocess, whichever fits the test. Check: pytest passes. | Pre-existing bug, found while triaging run #21. | decided 2026-12-12 (user) |
| D9 | One commit per step. The branch is created off `main` by the user. | Commit-per-step keeps each gate change reviewable and revertable. | decided 2026-12-12 (user) |
| D10 | The ZAP waiver `dast:10028:http://juice:3000` is **kept** in S9, not removed. | It went stale because the ZAP Client Spider did not reach the open-redirect link in the last two CI runs (run #21 48967372969 and PR #9 run 48978502523). This is not a fix: `docs/findings/zap.md` says the redirect is deliberate and still present, and 10028 appears in every October CI ZAP report. Removing it would let rule 6 (10028 is FAIL) block an unrelated PR once the spider reaches the link again. Follow-up is in Out of scope. | decided 2026-12-12 (user, by question) |

## Steps

0. ✅ **(you)** Create branch `trivy-drift-2026-12` off `main`.

1. ✅ **S1: D1 image bump.** Files: `app/Dockerfile` (lines 1 and 21).
   - Re-verify both digests with `docker buildx imagetools inspect` (re-verify leads in D1), then edit both `FROM` lines.
   - Grep the repo for `24.22.1`, `016f604a` and `cb606325` in docs and rules (`app/VENDORED.md`, `local-scanning.md`, findings notes). Update the ones that describe current state. Leave historical records alone.
   - Check: image builds; smoke test returns HTTP 200 on `127.0.0.1`; `node --version` in the image is 24.24.0.
   - Commit: `c919516`.

2. ✅ **S2: D2 cross-spawn.** Files: root and frontend lockfiles.
   - Run the D2 `npm update` command in the pinned installer container (D1), in both directories.
   - Check: the lockfile diff touches only cross-spawn (and nothing else); cross-spawn resolves to 7.1.2.
   - Commit: `255c02c`.

3. ✅ **S3: D3 ai family update.** Files: root lockfile.
   - Run the D3 `npm update` command in the installer container.
   - Check: the diff is limited to the ai family, undici and their dependencies, as in D3; `undici` resolves to 6.29.x.
   - Commit: `9d5d269`.

4. ✅ **S4: D4 ws overrides.** Files: `app/package.json`, `app/frontend/package.json` and both lockfiles.
   - Add the overrides in D4 (check first whether an `overrides` key exists in the root `package.json`), then run `npm install --package-lock-only --ignore-scripts` in each directory.
   - Check: `npm ls ws` (or reading the lockfile) shows no 7.4.x, 8.18.0 or 8.21.0 left in either lockfile.
   - Commit: `25955cd`.

5. ✅ **S5: D5 listener, `VENDORED.md` entry, and the two engine.io waivers.** Files: the `app/` file holding phase 8 D17's listener (`app/lib/startup/registerWebsocketEvents.ts` per phase 8 D17; the implementer confirms the location), `app/VENDORED.md`, `triage/waivers.yaml`.
   - Add the `upgrade` error listener next to the D17 listener; add the "Local changes" entry; add the waivers for CVE-2026-137200 and CVE-2026-144306 until 2027-01-16 with the D5 reasons.
   - Check: the app starts (HTTP 200); socket.io still connects; the waiver entries parse (triage loads the file).
   - Commit: `f5a45f2`.

6. ✅ **S6: D6 waivers for groups B and G.** Files: `triage/waivers.yaml`.
   - Add the 14 waivers (13 tar rows, 1 decode-uri-component row) until 2027-01-16 with the D6 reasons, `owner` and `expires`, in the existing format.
   - Check: triage loads the file; no waiver is expired; the 14 fingerprints match the rows in the S8 scan.
   - Commit: `5447dd6`.

7. ✅ **S7: D8 test fix.** Files: `triage/tests/test_cli.py`.
   - Apply the D8 fix to `test_script_runs_as_a_file_from_the_repo_root`.
   - Check: pytest passes; running the test does not write to `$GITHUB_STEP_SUMMARY` (run with that variable set to a temp file and confirm it stays empty).
   - Commit: `9428783`.

8. ✅ **S8 (you): proof, as in phase 8.**
   1. Rebuild the image; `npm ci` must accept both lockfiles.
   2. Run the image-vs-lockfile comparison.
   3. Smoke test: HTTP 200, plus a socket.io connection still works.
   4. Fresh Trivy image **and** fs scans.
   5. Open the PR. CI triage must be green.
   - Proof: CI run 48978502523 (PR #9, head 5447dd6): gate pass, 0 blocking, 75 waived, 0 expired.
   - Lesson from phase 8: DB drift invalidates old scans, so always rescan.

9. ✅ **S9: remove stale waivers.** Files: `triage/waivers.yaml`.
   - Remove the waivers that triage reports as stale on the S8 run, each with a written reason in the commit or note. Expected: the old ws 7.4.6, undici 5.29.0 and @fastify/busboy waivers. Also `dast:10028:http://juice:3000`, flagged stale on run #21.
   - Removing a waiver only tightens the gate. Confirm each one against the fresh reports first.
   - Deviation (D10): 7 of 8 stale waivers removed, 76 waivers remain. `dast:10028:http://juice:3000` is kept, not removed (see D10).
   - Commit: to be committed.

10. ✅ **S10: docs.** Files: `docs/findings/trivy.md`, `app/VENDORED.md`.
    - Add a new section to `docs/findings/trivy.md`: DB drift on 2026-12-12, run #21, the 7 groups (A–G) and what was done to each, the cooldown risk (D7) with each release's age, and before/after proof with run IDs.
    - Update `app/VENDORED.md` "Local changes" for every `app/` change: Dockerfile, both `package.json` and lockfile pairs, the listener.
    - Commit: to be committed.

11. ✅ **S11 (you): review and merge.** Claude runs `code-reviewer` on the final state and fixes what it finds (via `implementer`); the user merges the PR. Then the user rebases `phase-9-lockdown` onto `main` and pushes; phase 9 resumes at S2 (see [phase-9-lockdown.md](phase-9-lockdown.md)).
   - code-reviewer: no bugs or rule violations; 1 risk (WebSocket path untested) closed by a user check (HTTP 101), 3 wording nits fixed. Final CI run 48981778885 (PR #9): gate pass, 0 blocking, 76 waived, 0 warnings. `dast:10028` matched a finding in that run, which confirms D10. Merged as 560ae37 on 2026-12-12. `phase-9-lockdown` rebased onto it.

## Out of scope

- socket.io 4 (deferred, phase 8 D15).
- sqlite3 6.
- Replacing `download`.
- Dependabot: phase 9 S4 adds it, so this fix stays manual.
- ZAP Client Spider coverage of the 10028 redirect link (dast:10028 waiver flagged stale on runs 48967372969 and 48978502523).

## Done when

Each step has its own commit; S8 CI triage is green; the stale waivers from S9 are removed with reasons; S10 docs record the proof with run IDs; `code-reviewer` is clean; the user has merged this branch before phase 9 resumes.
