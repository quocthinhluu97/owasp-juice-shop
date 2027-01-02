# Vendored: OWASP Juice Shop

| | |
|---|---|
| Upstream | https://github.com/juice-shop/juice-shop |
| Tag | `v20.2.0` (released 2026-08-10) |
| Source | https://github.com/juice-shop/juice-shop/archive/refs/tags/v20.2.0.tar.gz |
| sha256 | `880c8d11575f4e4549f263be81987821af7832cd49e3f55b3093d75707a29072` |
| Vendored | 2026-10-02 |

Extracted with `tar -xzf <tarball> -C app --strip-components=1`. The commit that adds this file
contains the release unmodified. Juice Shop is deliberately vulnerable: its findings, including
the fake secrets in its source, are the material this project studies. Don't "clean" them here.

## Local changes

Every change to `app/` after the vendor commit is listed here with its reason.

### Removed: upstream CI and AI-assistant config

- `.github/` (10 upstream workflows, issue/PR templates, `copilot-instructions.md`, `FUNDING.yml`).
  GitHub never runs workflows from a subdirectory, but Checkov's `github_actions` scan and
  Dependabot would treat them as ours and report noise. Our pipeline lives in the root `.github/`.
- `.claude/`, `AGENTS.md`, `.ai/skills/`, `.cursor/`, `.continue/`, `.codeium/`, `.junie/`.
  Instructions for AI assistants working on Juice Shop itself. Claude Code auto-loads a nested
  `.claude/CLAUDE.md` when working in `app/`, which would mix upstream's instructions into this
  project's. This project treats Juice Shop as scanned data, not as a source of instructions.

The Dockerfile copies the whole build context (`COPY . /juice-shop`) and upstream's `.dockerignore`
doesn't exclude these paths, so before this removal they were also copied into the image.

### Added: lockfiles pinned to the release date

- Added `package-lock.json` and `frontend/package-lock.json`.
- Changed `.npmrc` and `frontend/.npmrc` from `package-lock=false` to `package-lock=true`.
- Removed `package-lock.json` from `.gitignore` and `frontend/.gitignore`.

Upstream ships no lockfiles, so every build installs the newest versions matching the `^` ranges in
`package.json`. On 2026-10-02 that broke the build: `@angular/build` 22.2.0 (released 2026-09-23)
no longer writes `frontend/dist/frontend/stats.json`, and the frontend's `sbom` step
(`cyclonedx-esbuild … stats.json`) fails with "Missing metafile". The same frontend built with
22.1.9 writes the file.

The lockfiles were generated so that versions resolve to what was published on npm when v20.2.0 was
released:

```bash
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD/app:/app" node:24 bash -c '
  for d in /app /app/frontend; do cd $d
    npm install --package-lock-only --ignore-scripts --before=2026-08-11 --no-audit --no-fund
  done'
```

`--ignore-scripts` matters: without it npm runs upstream's `postinstall`, which installs `frontend/`
without the `--before` date. Result: `frontend/` resolves `@angular/build` 22.1.3, `@angular/core` 22.1.1.

Both `.npmrc` files need the change: `.dockerignore` excludes only the root `.npmrc`, so
`frontend/.npmrc` is copied into the build and would otherwise make the frontend install ignore its
lockfile.

Side effects: the npm packages in the image are reproducible (`npm ci`, phase 8 F2, below), and
Trivy's `fs` scan can read exact dependency versions. Base images are pinned by digest since phase 8 F3.
**Caveat (phase 3), fixed in phase 8 F2:** until then, 11 production package versions in the image
differed from the lockfile, likely changed by the Dockerfile's `npm dedupe`; see
`docs/findings/trivy.md`. Checked 2026-10-24: the image's npm packages now match the lockfile.
(That count is against the phase 3 lockfile. The lockfile was refreshed in phase 8 F1, below.)
Dependencies stay at their 2026-08 versions until deliberately updated (a phase 8 candidate).

### Changed: lockfile refresh (phase 8, F1)

- Changed `app/package-lock.json` (root lockfile only). `package.json`, `frontend/` and
  `frontend/package-lock.json` are unchanged.
- Run in the pinned `node:24.22.1-trixie` container with `--ignore-scripts`:

  ```bash
  npm update brace-expansion js-yaml compression proxy-addr hbs --package-lock-only --ignore-scripts --no-audit --no-fund
  ```

- Ten in-range version changes, including direct and transitive dependencies. `hbs` 4.2.1 → 4.4.0
  pins `handlebars` 4.7.10. The table and the scanner proof are in `docs/findings/trivy.md` ("Fixed in
  phase 8", F1).
- Why: the committed lockfile was stale. The image had drifted off it, and `npm ci` (F2) without
  this refresh would have shipped the vulnerable versions. These packages are in the image and
  reachable (`compression`, `proxy-addr`, `handlebars`), so the refresh fixes them directly.

### Changed: npm ci instead of npm install + dedupe (phase 8, F2)

- `app/Dockerfile`, installer stage: `RUN npm install --omit=dev` and `RUN npm dedupe --omit=dev`
  replaced by `RUN npm ci --omit=dev`. `npm dedupe` re-resolves duplicated packages from the
  registry, which undoes the lockfile.
- `app/package.json`, `postinstall`: `cd frontend && npm install` changed to `cd frontend && npm ci`.
  Exact strings:

  ```
  before: "postinstall": "cd frontend && npm install && cd .. && npm run build:frontend && (npm run --silent build:server || cd .)"
  after:  "postinstall": "cd frontend && npm ci && cd .. && npm run build:frontend && (npm run --silent build:server || cd .)"
  ```

- Why: `npm ci` installs exactly what the lockfile says and fails on a `package.json` mismatch,
  instead of rewriting the lock. The frontend lockfile is enforced too, not just the root one.
- Proof and the drift it fixed: `docs/findings/trivy.md` ("Fixed in phase 8", F2).

### Changed: lockfile refresh of moment and http-cache-semantics (phase 8, F2b)

- `app/package-lock.json` only: moment 2.30.1 → 2.31.0 and two nested http-cache-semantics copies
  4.2.0 → 4.3.0, via `npm update moment http-cache-semantics --package-lock-only`, all in range.
- Why: once F2 made the image follow the lockfile, these two findings (hidden by the old dedupe
  drift) shipped again. See `docs/findings/trivy.md` (F2b).

### Changed: lockfile refresh of body-parser and zod (phase 8, F2c)

- `app/package-lock.json` only: body-parser 1.20.6 → 1.20.9 (adds nested qs 6.16.1) and zod
  4.4.3 → 4.6.7, via `npm update body-parser zod --package-lock-only`, all in range.
- Why: two High DoS CVEs added to the Trivy DB on 2026-10-24, both reachable. See
  `docs/findings/trivy.md` (F2c).

### Changed: base images pinned by tag and digest (phase 8, F3)

- `app/Dockerfile`: `FROM node:24 AS installer` →
  `FROM node:24.22.1-trixie@sha256:016f604a…1011d3 AS installer`, and
  `FROM gcr.io/distroless/nodejs24-debian13` →
  `FROM gcr.io/distroless/nodejs24-debian13:nonroot@sha256:cb606325…6fb9f8`.
- Why: reproducible builds and scans; clears Checkov CKV_DOCKER_7 (gating rule 5). The installer
  moves from Debian 12 to 13 to match the runtime. See `docs/findings/checkov.md` (F3).

### Changed: parameterised product search (phase 8, F4)

- `routes/search.ts:23`: the search query uses a Sequelize replacement (`LIKE :q`) instead of
  string interpolation. Clears Semgrep `express-sequelize-injection` (gating rule 4).
- **Breaks challenges:** "Union SQL Injection" (`unionSqlInjectionChallenge`) and "Database Schema"
  (`dbSchemaChallenge`) are no longer solvable; the UNION cases in `test/cypress/e2e/search.spec.ts`
  would fail. The SQL-injection cases in `test/api/search.test.ts` (lines 42–143 and 161–177; the two "cannot select" cases still pass) would fail too (not
  run here). Christmas Special (`christmasSpecialChallenge`) and the leaked unsafe product
  (`dlpPastebinDataLeakChallenge`) lose their intended discovery path (search `'))--`). Christmas
  Special can still be solved by guessing the ProductId; the pastebin one's other paths were not
  checked. The `vuln-code-snippet` markers are unchanged, so the coding challenge shows the fixed
  line. See `docs/findings/semgrep.md` (F4).

### Changed: Content-Security-Policy (phase 8, F5)

- `server.ts`: `helmet.contentSecurityPolicy` with an explicit, enforcing policy. Inline scripts are
  allowed by hash (index.html cookie consent, `views/promotionVideo.pug`, serve-index on `/ftp`);
  recompute a hash if its script changes.
- `frontend/angular.json`: production `optimization` is an object with
  `styles.inlineCritical: false`, so the build no longer emits the `onload` stylesheet loader the
  CSP would block.
- `lib/startup/registerWebsocketEvents.ts`: security headers (strict CSP, nosniff, DENY) on
  socket.io's own HTTP responses, which bypass Express.
- Changes the XSS challenges' visible effect (the injected scripts are blocked) but they still
  register as solved; `/profile` keeps the CSP-bypass challenge's own policy. See
  `docs/findings/zap.md` (F5).

### Changed: npm override for zod under @angular/forms (phase 8, F2d)

- `frontend/package.json` `overrides`: added `"@angular/forms": { "zod": "^4.6.6" }`;
  `frontend/package-lock.json` gains one nested `@angular/forms/node_modules/zod` 4.6.7.
- Why: zod 4.4.3 CVE-2023-54404 (High) gated via `@angular/forms`; `@angular/cli` pins zod exactly,
  so no in-range update could fix it. The CLI's own 4.4.3 copy stays (build stage only). See
  `docs/findings/trivy.md` (F2d).

### Changed: base images bumped (trivy drift 2026-12, D1)

- `app/Dockerfile`, installer: `node:24.22.1-trixie@sha256:016f604a…1011d3` →
  `node:24.24.0-trixie@sha256:a9ccfa0a937cdfbe4d6ffe4ed62802b88bdb2fcaf3d4ab7ac300e6d3f006c70d`.
- `app/Dockerfile`, runtime: `gcr.io/distroless/nodejs24-debian13:nonroot@sha256:cb606325…6fb9f8` →
  `gcr.io/distroless/nodejs24-debian13:nonroot@sha256:5fdb66b60fd1637afb585b529db7d4a3c58df77d6deecae93e6fb918844497fe`.
- Why: five OS-package CVEs in the image (libc6, libssl3t64, libzstd1, zlib1g) are fixed in the newer
  runtime. The installer and runtime both stay on Node 24.24.0. See `docs/findings/trivy.md` (trivy
  drift 2026-12, group A). Commit c919516.

### Changed: cross-spawn in both lockfiles (trivy drift 2026-12, D2)

- `app/package-lock.json` and `app/frontend/package-lock.json`: cross-spawn 7.0.6 → 7.1.2 (in range),
  nothing else. Run in the pinned `node:24.24.0-trixie` container with `--ignore-scripts`, in each
  directory:

  ```bash
  npm update cross-spawn --package-lock-only --ignore-scripts --no-audit --no-fund
  ```

- Why: CVE-2026-137199 (Critical) and two others. They are Windows-only, but the in-range fix is cheap.
  See `docs/findings/trivy.md` (group C). Commit 255c02c.

### Changed: ai SDK family in the root lockfile (trivy drift 2026-12, D3)

- `app/package-lock.json` only: ai 6.0.247 → 6.0.347, `@ai-sdk/openai-compatible` 2.0.65 → 2.0.96,
  `@ai-sdk/gateway` 3.0.167 → 3.0.252, `@ai-sdk/provider-utils` 4.0.43 → 4.0.69,
  `@ai-sdk/provider` 3.0.14 → 3.0.19, undici 5.29.0 → 6.29.2. `@fastify/busboy` 2.1.1 drops out (it
  was undici 5's dependency). Nothing else changed.
- Run in the pinned `node:24.24.0-trixie` container with `--ignore-scripts`:

  ```bash
  npm update ai @ai-sdk/openai-compatible --package-lock-only --ignore-scripts --no-audit --no-fund
  ```

- Why: undici 5.29.0 has CVE-2026-109383 and CVE-2026-87018, fixed only on undici 6+. The ai SDK
  (used by `routes/chat.ts`) allows undici 6 in its newer releases. The diff is large; the user
  accepted it. See `docs/findings/trivy.md` (group F). Commit 9d5d269.

### Changed: ws overrides in both package.json files (trivy drift 2026-12, D4)

- `app/package.json`: the first `overrides` key in this file, with `"engine.io": { "ws": "7.5.16" }`,
  `"engine.io-client": { "ws": "7.5.16" }` and `"ethers": { "ws": "8.23.4" }`.
- `app/frontend/package.json`: added `"@ethersproject/providers": { "ws": "8.23.4" }` and
  `"engine.io-client": { "ws": "7.5.16" }` to the existing `overrides`.
- Updated 2027-01-02 (CVE-2026-162250 and CVE-2026-162251, High, DoS): all five override values moved
  to the patched versions, 7.5.15 → 7.5.16 and 8.23.2 → 8.23.4, within the same majors. The parents
  pin `ws` exactly or with `~7.4.2`, so only the overrides could move them. The lockfile refresh
  below describes the 2026-12 state, before this update. See `docs/findings/trivy.md` (CVE fixes,
  January 2027).
- Both lockfiles were then refreshed in each directory, with the pinned `node:24.24.0-trixie`
  container and `--ignore-scripts`:

  ```bash
  npm install --package-lock-only --ignore-scripts --no-audit --no-fund
  ```

  Result: ws 7.4.6 → 7.5.15 under engine.io and engine.io-client (both lockfiles), and the top-level
  ws 8.21.0 (root) and 8.18.0 (frontend) → 8.23.2.
- Why: CVE-2026-140009 on the engine.io copy, which is reachable before login. The same versions also
  fix two ws advisories published 2026-12-09 (GHSA-w7p6-25gg-jppr, GHSA-rx28-c24h-x234). Each override
  stays in the same major. See `docs/findings/trivy.md` (group D). Commit 25955cd.

### Changed: upgrade error listener for CVE-2026-137200 (trivy drift 2026-12, D5)

- `lib/startup/registerWebsocketEvents.ts`: `server.on('upgrade')` attaches an `error` handler to each
  upgrade socket. Partial mitigation (GHSA-v775-f652-7rv6): an upgrade request to a non-Engine.IO path,
  followed by an early disconnect, otherwise crashes the process with an unhandled ECONNRESET. The
  finding stays in the report and is waived until 2027-01-16 (`triage/waivers.yaml`); the real fix is
  engine.io >= 6.6.12 via socket.io 4, deferred (phase 8 D15). Commit f5a45f2.

### Changed: vite override in the frontend (CVE-2026-140097, KEV, 2027-01)

- `frontend/package.json` `overrides`: added `"vite": "8.1.7"`, a global override rather than one
  scoped under `@angular/build`.
- `frontend/package-lock.json`: vite 8.1.5 → 8.1.7; nested `rolldown` 1.1.5 → 1.1.8 with its 15
  `@rolldown/binding-*` entries; a new nested `vite/node_modules/@napi-rs/wasm-runtime` 1.1.6.
- Why: CVE-2026-140097 (Critical) is in CISA KEV, and triage rule 2 gates it even for build tooling.
  `@angular/build` 22.1.x pins vite 8.1.5 exactly, so only a global override moves it. See
  `docs/findings/trivy.md` (CVE fixes, January 2027). Commit 1acc8d1.

### Changed: js-yaml 3.15.3 (CVE-2026-162278, 2027-01)

- `package.json`: `js-yaml` range `^3.14.0` → `^3.15.3`.
- `package-lock.json`: js-yaml 3.15.2 → 3.15.3, and nothing else. The 4.x copies under other
  packages are unchanged.
- Why: CVE-2026-162278 (High, `safeLoad` heap exhaustion). js-yaml is a direct dependency. The
  advisory names `safeLoad`: `data/staticData.ts` uses `safeLoad`, and the YAML upload route
  (`routes/fileUpload.ts:109`) calls `yaml.load`, which the advisory doesn't name. 3.15.3 is the smallest
  fixing version; `npm update` would have picked 3.16.1 under the old range. See
  `docs/findings/trivy.md` (CVE fixes, January 2027). Commit 3fbde05.

### Changed: parse5 8.1.1 in the frontend lockfile (CVE-2026-133245, 2027-01)

- `frontend/package-lock.json`: parse5 8.0.1 → 8.1.1, and its nested `entities` 8.0.0 → 9.0.1. No
  `package.json` change: every parent already allows 8.1.1.
- Why: CVE-2026-133245 (High, crash on consecutive low surrogates). entities 9 escapes `<` and `>`
  in attribute values, so the build's inline script hash was checked against the phase 8 CSP on
  2027-01-02 (it still matches). See `docs/findings/trivy.md` (CVE fixes, January 2027). Commit 8fe90e4.

### Changed: http-cache-semantics override for cacheable-request (CVE-2026-93750, 2027-01)

- `package.json` `overrides`: added `"cacheable-request": { "http-cache-semantics": "4.3.0" }`.
- `package-lock.json`: top-level `http-cache-semantics` 3.8.1 → 4.3.0. The two nested 4.3.0 copies
  (under `make-fetch-happen` and `sqlite3`) dedupe into it, and 3.8.1 is gone.
- Why: CVE-2026-93750 (High, `Vary: *` cache mismatch) is in `cacheable-request` 2.1.4's pinned
  dependency, and 4.3.0 is the only fix. This crosses a major version under an exact pin, so it's
  checked at the library API level only (see `docs/findings/trivy.md`). The startup download path
  isn't exercised by the default config. The waiver `vuln:CVE-2022-25881:http-cache-semantics:3.8.1`
  was removed from `triage/waivers.yaml` because 3.8.1 no longer exists. Commit 9b3c94f.
