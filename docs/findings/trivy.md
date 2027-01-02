# Trivy: vulnerable packages in the image and the lockfiles

## What ran

Trivy **0.75.0**, pinned by digest (`aquasec/trivy:0.75.0@sha256:af6acf9a…855daa`), vuln scanner
only (Gitleaks and Checkov cover secrets and misconfig). JSON output, `--list-all-pkgs`. Run on
2026-10-03 against `juice-shop:local` built from v20.2.0 with the committed lockfiles.

| Scan | Target | Packages | Vulnerability rows |
|---|---|---|---|
| `trivy image` | Debian 13.7 OS packages (distroless base) | 14 | 31 |
| `trivy image` | npm packages installed in the image | 695 | 106 |
| `trivy fs app/` | `package-lock.json` (dev deps excluded by default) | 645 | 114 |
| `trivy fs app/` | `frontend/package-lock.json` (dev deps excluded) | 660 | 39 |

Both scans covered what they should: the OS was detected and every result lists packages. A scan
that silently found nothing to scan would also produce a "clean" JSON file.

**Why pin by digest (Trivy specifically).** In March 2026, Trivy v0.69.4–0.69.6 were published
as malicious builds, and 76 of 77 `trivy-action` tags were force-pushed to code that stole CI
secrets ([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
A tag can be moved; a digest cannot. That's also why CI runs the pinned image directly instead
of `trivy-action`.

## Counts

| | Critical | High | Medium | Low |
|---|---|---|---|---|
| Image: OS packages | 0 | 0 | 23 | 8 |
| Image: npm | 9 | 46 | 43 | 8 |
| fs: `package-lock.json` | 9 | 51 | 46 | 8 |
| fs: `frontend/package-lock.json` | 1 | 13 | 21 | 4 |

- **All Critical/High are in npm packages.** The distroless base is in good shape.
- **50 of the 55 Critical/High in the image have a fix**, so gating rule 3 will block on them in
  phase 7. The build is expected to go red.
- **Nothing is in CISA KEV.** Checked against KEV catalogue 2026.10.02 (1,733 entries). 5 of
  the 155 IDs aren't CVEs (`GHSA-…`, `NSWG-ECO-…`) and can never match KEV; triage must say so,
  not treat them as "not in KEV".
- **`FixedVersion` is a comma-separated list, one fix per release line, not sorted**, e.g.
  `5.3.2, 4.9.4, 6.0.0-rc.5`. The triage parser must keep it as a list.

## Image versus lockfiles

Each finding keyed by CVE + package + installed version:

| In both | Image only | fs only |
|---|---|---|
| 106 | 31 | 36 |

- **The 31 image-only rows are all Debian OS packages** (`libc6` ×21, plus `gcc-14-base`,
  `libgcc-s1`, `libgomp1`, `libstdc++6` and `zlib1g` ×2 each). No lockfile lists them. For npm
  packages, nothing is image-only: the lockfile accounts for every npm finding in the image.
- **28 fs-only are from `frontend/package-lock.json`.** Trivy's "not dev" flag does *not* mean
  "ships to the browser". **23 rows are build/test tooling**, installed in the build stage and
  never reaching a user. They count as production for two different reasons:
  - **12 rows are devDependencies that npm marks `devOptional`** (`undici` 7.29.0 ×10 via
    `jsdom`, plus `vitest` and `@vitest/mocker`). `vitest` and `jsdom` are in the frontend's
    `devDependencies`, but they are also optional peers of `@angular/build`, a production
    dependency. So the lockfile marks them `"devOptional": true` instead of `"dev": true`.
    Trivy only excludes `dev: true`.
  - **11 rows come from build tools listed under `dependencies`.** Juice Shop puts
    `@angular/build`, `@angular/cli`, `@angular/compiler-cli`, `@cyclonedx/cyclonedx-esbuild`,
    `sass` and `typescript` there, not in `devDependencies`, so what they pull in counts as
    production: `fast-uri` ×6 (via `ajv`), `hono` ×4 (via `@modelcontextprotocol/sdk` ←
    `@angular/cli`) and `piscina`.
  - **3 rows plausibly ship in the browser bundle:** `elliptic` (via ethers), `parseuri` (via
    socket.io-client) and `@angular/router`.
  - **2 rows are unverified:** `ws` 8.18.0 via `@ethersproject/providers`. Its browser build
    normally uses the native WebSocket instead.

  **For phase 7:** gating rule 3 blocks on "production dependencies", and Trivy marks all 28 as
  production. Triage needs its own label for frontend-lockfile findings, at least "frontend
  build tooling" versus "browser bundle", and the rule has to say whether build tooling blocks.
  Triage can walk `Packages[].DependsOn` in the fs report (present because of
  `--list-all-pkgs`; e.g. `jsdom@29.1.1` lists `undici@7.29.0`) to find each package's top-level
  parent. It can't see `devOptional`, so for that it needs the lockfile or a rule. The root
  lockfile's prod/dev split has the same `devOptional` gap.
- **8 fs-only are from the root lockfile** (`brace-expansion` ×6, `moment`, `js-yaml`). They
  revealed a real problem, below.

### Finding: the image doesn't fully follow the committed lockfile

The image has different versions than `app/package-lock.json` for **11 production packages**
(compared against the lockfile copied out of the built image). Some went up: `moment` 2.30.1 →
2.31.0, `js-yaml` 3.15.1 → 3.15.2, `brace-expansion` 1.1.18 → 1.1.21 and
`glob/node_modules/brace-expansion` 2.1.4 → 2.1.7 (each accounts for 3 of the 6
`brace-expansion` rows). Some went down: `core-util-is` 1.0.3 → 1.0.2, `lowercase-keys` 1.0.1 →
1.0.0. Two nested copies disappeared (`cacheable-request/node_modules/lowercase-keys`,
`mime-types/node_modules/mime-db`), which is hoisting. Up, down and hoisted together is the
signature of `npm dedupe`, which re-resolves the tree within the `^` ranges. The likely cause is
`RUN npm dedupe --omit=dev` in the Dockerfile, but that's not verified by a build without it.

Why it matters:
- **The build isn't reproducible**, which contradicts the claim in `app/VENDORED.md`. Two builds
  on different days can ship different code.
- **The lockfile scan can be wrong about production.** Here drift happened to *remove* 8
  findings. It could equally add a vulnerable version the lockfile scan never sees. The image
  scan is the ground truth for what ships.

`app/VENDORED.md` still says "builds are reproducible"; it now points here.

**Phase 8 candidate:** `npm ci --omit=dev` instead of `npm install` + `npm dedupe`, then confirm
that the image lockfile equals the repo lockfile. Done in phase 8 F2 (see below).

## Real versus noise

"Imported by first-party code" below is grep-level evidence (`routes/`, `lib/`, `data/`,
`server.ts`), not proof of reachability.

**Real, reachable, deliberate.** These are the vulnerabilities Juice Shop's challenges are built
on. Bumping them breaks challenges. Waive them in phase 7 with that reason.
- `jsonwebtoken` 0.1.0 (via `express-jwt`) and 0.4.0: **CVE-2015-9235**, signature check
  bypass with an altered token. Used by `lib/insecurity.ts` and `routes/verify.ts`. JWT forging
  challenges.
- `sanitize-html` 1.4.2: a direct dependency pinned to an ancient version, used by
  `lib/insecurity.ts`. XSS challenges.

**Real, reachable, not deliberate.**
- `multer` 1.4.5-lts.2 (11 rows, 10 High): direct dependency, used in `server.ts` for file
  uploads. Upload handling is an attack surface. Every fix is on 2.x, so this is a major
  upgrade (1 → 2) that may change the upload API and break upload challenges.

**Present, probably not reachable at runtime.**
- `crypto-js` 3.3.0, two Criticals, pulled in by `pdfkit` 0.11.0, which `routes/order.ts` uses
  for order PDFs. crypto-js code *does* run on every PDF: pdfkit calls `CryptoJS.MD5` in its
  constructor to make the file ID. Neither vulnerable function is reached, though (checked in
  the installed `pdfkit/js/pdfkit.js`):
  - **CVE-2023-46233** (weak PBKDF2): pdfkit never calls `PBKDF2`, encrypted or not. It only
    appears in `pdfkit.standalone.js`, which bundles all of crypto-js.
  - **CVE-2026-71851** (weak `WordArray.random()`): pdfkit only uses it to encrypt a PDF with a
    password, and `routes/order.ts` calls `new PDFDocument()` with none.
- `decompress` 4.2.1 (Critical, **no fix**): pulled in by `download`, which `lib/utils.ts` uses
  to fetch images at startup. `download` only calls `decompress` when asked to extract an
  archive, and Juice Shop doesn't ask. Rule 3 doesn't block it anyway (no fix).
- `tar` 6.2.1 (12 rows, incl. 1 Critical): a direct dependency of `sqlite3` 5.1.7 (and of its
  nested `node-gyp`/`cacache`), not required by anything in `sqlite3/lib` (grep-level), so at most
  it's used at install time and doesn't run when the app runs. Every fix is on the 7.x line. Whether a newer `sqlite3` moves to tar 7 is not checked.

**OS packages.** `libc6` has 21 rows, all Medium/Low. Nothing to do now. They clear when the
distroless base image is updated.

## "Fix available" isn't always something you can act on

`undici` 5.29.0 has 13 rows, 3 of them High, all with a "fix". But every fix is on the 6.x line or
later, and `@ai-sdk/provider-utils` requires `undici ^5.29.0`. Getting the fix means upgrading
the parent package, or overriding the version and hoping nothing breaks. `tar` is the same story
with `sqlite3`.

Gating rule 3 says "blocks if a fix is available". For transitive dependencies, a fix on another
major line isn't always actionable. Consider this for phase 7: triage could report "fix requires
a major upgrade of `<parent>`" so a developer knows what the fix actually costs.

## Notes for phase 7

- **Tell image from fs by `ArtifactType` (`container_image` / `filesystem`) and `Class`, never by
  name.** In CI the image is scanned from a tar (`--input`), so `ArtifactName` and the OS
  `Target` become `/in/juice-shop.tar`, not `juice-shop:local` as in the local reports.
- **Take the parser fixtures from the CI `trivy-reports` artifact**, not from local runs.
- `FixedVersion` is a list (above); non-CVE IDs can't be checked against KEV (above);
  frontend-lockfile findings need their own label (above).

## `.trivyignore`

**Nothing is ignored.** The deliberate findings are gating decisions, and they belong in
`triage/waivers.yaml` (phase 7) with an owner and an expiry date. They don't belong in a scanner
config that hides them from the report. The "probably not reachable" findings stay visible as
well: grep-level evidence is a reason to deprioritise, not to suppress.

## Phase 8 candidates

1. **Reproducible install:** `npm ci --omit=dev` instead of `npm install` + `npm dedupe` (finding
   above). Done in phase 8 F2 (see below).
2. **Dependency bump:** none of the top packages is a simple same-major bump: `multer` needs
   1 → 2, and `undici` and `tar` need parent upgrades. Before picking one, list the High/Critical
   findings whose fix is on the *installed* major line. Those are the cheap bumps.

## Fixed in phase 8

### F1: in-range lockfile refresh (2026-10-24)

**Finding.** Phase 7's triage blocked on five lockfile-only rows, all marked "presence: fs only"
(the image already had fixed versions):

- `brace-expansion` 1.1.18 and 2.1.4: CVE-2026-102276 and CVE-2026-102278 (High), 4 rows.
- `js-yaml` 3.15.1: CVE-2026-84375 (High), 1 row.

Three more were waived until 2026-11-30 as "deferred to phase 8", because they were in the image
and reachable:

- `compression` 1.8.1: CVE-2026-87776 (High), used directly in `server.ts`.
- `proxy-addr` 2.0.7: CVE-2026-90711 (Critical), used by express core.
- `handlebars` 4.7.9: CVE-2026-106445 and CVE-2026-106446 (Critical), used by the `hbs` view
  engine (`server.ts:164`).

**Why it mattered.** The image already shipped `brace-expansion` 1.1.21 / 2.1.7 and `js-yaml`
3.15.2, because `npm install` plus `npm dedupe` drift off the lockfile (the drift section above).
The lockfile was stale. Switching to `npm ci` (F2) without refreshing it first would have put the
vulnerable versions into the image.

**Fix.** Inside the pinned container `node:24.22.1-trixie@sha256:016f604a11c4c725f0a4c62e29ff11adab153d297bf97046c9bf2ddb9f1011d3`,
root lockfile only, `package.json` unchanged:

```bash
npm update brace-expansion js-yaml compression proxy-addr hbs --package-lock-only --ignore-scripts --no-audit --no-fund
```

| Lockfile path | Before | After | Note |
|---|---|---|---|
| `brace-expansion` | 1.1.18 | 1.1.21 | |
| `glob/node_modules/brace-expansion` | 2.1.4 | 2.1.7 | |
| `@typescript-eslint/typescript-estree/node_modules/brace-expansion` | 5.0.9 | 5.0.12 | moved by `npm update` (below) |
| `js-yaml` | 3.15.1 | 3.15.2 | |
| `@eslint/eslintrc/node_modules/js-yaml` | 4.3.1 | 4.3.2 | moved by `npm update` (below) |
| `xmlbuilder2/node_modules/js-yaml` | 4.3.1 | 4.3.2 | moved by `npm update` (below) |
| `compression` | 1.8.1 | 1.8.2 | adds `destroy` 1.2.0, already in the lockfile |
| `proxy-addr` | 2.0.7 | 2.0.8 | |
| `hbs` | 4.2.1 | 4.4.0 | pins `handlebars` 4.7.10 |
| `handlebars` | 4.7.9 | 4.7.10 | |

- `npm update <name>` moves every copy of that name in the tree, so the extra copies of
  `brace-expansion` 5.x and `js-yaml` 4.x moved too.
- `hbs` 4.4.0 was 2 days old when taken. That's an accepted risk (D3). It
  pins `handlebars` 4.7.10 exactly, so no `overrides` entry was needed.

**Proof.** Local Trivy 0.75.0 on the new lockfile (`reports/phase8/`), compared with the phase 7
CI reports (run 38422003321):

- `trivy fs`: the F1 rows are gone, 12 rows across Critical/High/Medium: `brace-expansion` ×6
  (CVE-2026-102276, -102277, -102278), `js-yaml` ×1, `compression` ×1, `handlebars` ×3
  (CVE-2026-106444, -106445, -106446) and `proxy-addr` ×1 (the root copy). One `proxy-addr` row
  remains; see lesson 1.
- `trivy image`: the `compression`, `proxy-addr` and `handlebars` rows are gone (5 rows).
  `brace-expansion` and `js-yaml` were already fixed in the image.
- Image build OK. Smoke test HTTP 200 on `127.0.0.1:3001`, and no errors in the logs.
- Triage dry run (phase 7 CI inputs with the new Trivy reports, `--offline`): 8 → 5 blocking.
  The five F1 rows are gone, and two new `@angular/router` rows are blocking (lesson 2). The four
  removed waivers match nothing now: 0 expired waivers, 0 waiver warnings.

**Lessons.**

1. **`proxy-addr` 2.0.7 still appears in the fs scan.** It's a second copy in the **frontend**
   lockfile, via `@angular/cli` → `express` 5. It's build stage only (D7), so it doesn't gate.
   The removed waiver's fingerprint (CVE + package + version) had silently covered both copies,
   though its reason only described the backend one. A waiver can match more than its reason
   talks about.
2. **The newer Trivy DB added findings F1 didn't cause.** Six days after phase 7 it reported
   `@angular/router` 22.1.1 CVE-2026-111751 and CVE-2026-111752 (High, a frontend direct
   dependency). They gate rule 3; re-waived until 2027-01-16 (plan D13, commit 92ea4d7). It also reported build-stage-only
   `vite` 8.1.5, `@modelcontextprotocol/sdk` 1.29.0 and `hono` 4.13.1 (reported, not gated).
   Scan results move even when the code doesn't.

### F2: install exactly what the lockfile says (2026-10-24)

**Finding.** After F1, the image still didn't follow the committed lockfile (the drift section
above). Compared with `app/package-lock.json`, 14 root packages drifted:

- **12 at a different version.** Three moved down: `mime-db` 1.54.0 → 1.52.0, `core-util-is` 1.0.3
  → 1.0.2, `lowercase-keys` 1.0.1 → 1.0.0. Nine moved up: `moment` 2.30.1 → 2.31.0,
  `sqlite3/…/http-cache-semantics` 4.2.0 → 4.3.0, `@types/node`, `undici-types`, `ansi-regex`,
  `is-core-module`, `@noble/hashes`, `pug-filters/…/resolve`, and `readable-web-to-node-stream/…/readable-stream`.
- **2 lock entries merged away:** `cacheable-request/…/lowercase-keys` and `mime-types/…/mime-db`.

**Why it mattered.** The build wasn't reproducible, and the lockfile scan and the image disagreed.
F1 showed the disagreement goes both ways: the fs scan can miss a finding the image has, or report
one the image doesn't.

**Fix.** Two changes, in `app/Dockerfile` and `app/package.json`:

- Installer stage: `RUN npm install --omit=dev` and `RUN npm dedupe --omit=dev` become
  `RUN npm ci --omit=dev`. `npm dedupe` is dropped because it re-resolves every duplicated package
  from the registry, which undoes the lock (npm's arborist source, read during research).
- Upstream postinstall: `cd frontend && npm install` becomes `cd frontend && npm ci` (phase 8 plan,
  D5). The frontend lockfile is now enforced too: `npm ci` fails on a lock/`package.json` mismatch
  instead of silently rewriting the lock.

**Proof.** The image was built with the F1 lockfile and the new Dockerfile, then scanned with Trivy
0.75.0 (`reports/phase8-f2/`). A stdlib script compared the npm packages in the image under
`juice-shop/node_modules` (Trivy `FilePath`) with the lockfile's non-dev entries:

- before (old Dockerfile): 687 compared, 12 mismatched, 2 missing;
- after: 689 compared, 0 mismatched, 0 missing, 0 extra. The image's npm packages are identical to
  the lockfile.

**Consequence (the lesson).** Matching the lockfile made the image scan worse by 2 rows (140 → 142),
because the drift had been hiding two findings:

- `moment` 2.30.1: CVE-2026-17495 (Medium, fix 2.31.0), via `sequelize` and `finale-rest`.
- `http-cache-semantics` 4.2.0, nested under `sqlite3`: CVE-2026-93748 (High). Trivy lists no fix,
  and 4.3.0 wasn't flagged in the old image, because the advisory has no fixed-version field.

Neither gates. Medium isn't a gating class, and rule 3 only gates a High with a fix listed. The
triage dry run is unchanged at 3 blocking. Both could be refreshed in range like F1
(`npm update moment http-cache-semantics --package-lock-only`). That refresh is a separate
follow-up commit (F2b below), so this commit's proof stays tied to the image that was scanned.

The "no fix listed" gap is worth remembering. Rule 3 trusts Trivy's `FixedVersion`, so a missing
field turns a fixable High into report-only.

**Also.** Upstream's `|| cd .` still hides a failed server compile. Out of scope (phase 8 plan, D15).

### F2b: refresh the two findings the drift had hidden (2026-10-24)

**Fix.** `npm update moment http-cache-semantics --package-lock-only --ignore-scripts --no-audit
--no-fund` in the same pinned `node:24.22.1-trixie` image as F1. Three lockfile changes, all in
range: moment 2.30.1 → 2.31.0, `sqlite3/node_modules/http-cache-semantics` 4.2.0 → 4.3.0, and the
dev-only `make-fetch-happen/node_modules/http-cache-semantics` 4.2.0 → 4.3.0. The waived 3.8.1
copy under `got` 8 didn't move (its parent's range doesn't allow 4.x).

**Proof.** Rebuilt image, Trivy 0.75.0 image scan (`reports/phase8-f2b/`): moment CVE-2026-17495
and http-cache-semantics CVE-2026-93748 gone; image still identical to the lockfile (689/689).
The comparison script also caught a first attempt where the image hadn't been rebuilt: the
lockfile said 2.31.0 / 4.3.0 and the image still had 2.30.1 / 4.2.0. A scan only proves something
about the image it scanned.

**Database drift, again.** The rescan downloaded a newer Trivy DB, which added two gating rows
that F2b didn't cause: body-parser 1.20.6 CVE-2026-111181 and zod 4.4.3 CVE-2023-54404 (both High,
DoS, fix in range). They're handled in the next commit.

### F2c: body-parser and zod, new in the Trivy DB (2026-10-24)

**Finding.** The F2b rescan's newer DB added two High rows on unchanged code, both gating under
rule 3: body-parser 1.20.6 CVE-2026-111181 (DoS via an unhandled decompression stream error, fix
1.20.9; reachable through express) and zod 4.4.3 CVE-2023-54404 (DoS via unbounded array
validation, fix 4.6.6; used by `lib/config.schema.ts` and `routes/chat.ts`).

**Fix.** `npm update body-parser zod --package-lock-only` (same pinned image as F1). In range:
body-parser 1.20.6 → 1.20.9 (root `^1.20.4`, express `~1.20.5`), zod 4.4.3 → 4.6.7 (root `^4.4.3`,
the `ai` SDK packages `^3.25.76 || ^4.1.8`). body-parser 1.20.9 requires `qs ~6.16.0`, so npm added
a nested `body-parser/node_modules/qs` 6.16.1; express keeps its own qs.

**Proof.** Rebuilt image, Trivy 0.75.0 (`reports/phase8-f2c/`): both rows gone, nothing new
(142 → 140). Image identical to the lockfile (690/690, +1 for the nested qs). Smoke test: HTTP 200 on
127.0.0.1:3001, no errors in the logs (zod validates the config at startup). Triage dry run back
to 3 blocking (search.ts:23, CKV_DOCKER_7, ZAP 10038).

**Lesson.** Three times in one day the DB moved under unchanged code (the router CVEs after F1,
these two after F2b). A scan result is a snapshot of code *and* advisory data. Phase 9's
Dependabot and a scheduled scan address the second half.

### F2d: zod in the frontend lockfile, via a scoped npm override (2026-10-24)

**Finding.** The first CI run of this branch (run 40068138288) blocked on one finding: zod 4.4.3
CVE-2023-54404 (High, fix 4.6.6) in `app/frontend/package-lock.json`. F2c had only refreshed the
root lockfile. Top parents `@angular/cli` (build tool) and `@angular/forms` (production), so rule 3
gated it. zod is not in the browser bundle (absent from `3rdpartylicenses.txt` and the built JS),
but the rule can't know that, and a fix exists.

**Why the local run missed it.** The "final" local triage reused the F1 fs scan, made with an
older Trivy DB that predates this CVE. After the DB moved (F2b) only the image was rescanned. A
DB update invalidates *every* earlier scan, not just the one you rerun. CI, which scans everything
fresh, caught it.

**Why an in-range update didn't work.** `npm update zod` in `frontend/` changed nothing:
`@angular/cli` 22.1.3 pins zod **exactly** at 4.4.3, and that one copy also satisfies
`@angular/forms`' `^4.0.10`, so npm keeps a single shared copy.

**Fix.** A scoped override in `app/frontend/package.json` (the project's first use of npm
`overrides` for a security fix):

```json
"@angular/forms": { "zod": "^4.6.6" }
```

then `npm install --package-lock-only --ignore-scripts` in `frontend/` (same pinned node image as
F1). The lockfile diff is one added entry: `@angular/forms/node_modules/zod` 4.6.7. The top-level
zod 4.4.3 stays for `@angular/cli` (and `@modelcontextprotocol/sdk` / `zod-to-json-schema` under
it); overriding the CLI's exact pin was the alternative not taken (plan, F2d).

**Proof.** Rebuilt image (the frontend `npm ci` would refuse a lockfile that disagrees with the
override), smoke HTTP 200, no log errors. Trivy 0.75.0 image + fs with the current DB
(`reports/phase8-f2d/`). Triage on those plus CI run 40068138288's Gitleaks and ZAP reports and
the latest local Semgrep/Checkov: **Gate PASSED, 0 blocking**. zod 4.4.3 is now
`build stage only (via @angular/cli@22.1.3)`, reported, not gated (D7); 4.6.7 isn't flagged.

## Trivy DB drift, 2026-12-12 (blocked phase 9)

**What happened.** Phase 9's PR #8 (CI run 48967372969, "run #21") failed triage with 29 blocking findings, all under gating rule 3 (Critical/High with a fix available). None is in CISA KEV (catalog 2026.12.11), so rules 1, 2 and 4–6 were clean. The phase 9 change (`persist-credentials`) didn't cause them. The Trivy DB had gained rows for CVEs published since main's last green run, and they matched code that hadn't changed. The fix went on its own branch off main, merged before phase 9 resumes, so the lockdown PR stays about the lockdown.

**The 29 rows, in 7 groups.** Each group has its own commit, so it can be reverted alone (B and G share one commit).

| Group | Rows | Package (before) | CVEs | Decision | Commit | Reason |
|---|---:|---|---|---|---|---|
| A | 5 | OS packages in the image: libc6 2.41-12+deb13u4, libssl3t64 3.5.7-1~deb13u3, libzstd1 1.5.7+dfsg-1, zlib1g | CVE-2026-136270, CVE-2026-107494, CVE-2026-124709, CVE-2026-124851, CVE-2026-85091 | Fixed: both base images bumped | c919516 | The fixed versions are in the runtime's trixie lock: libc6 2.41-12+deb13u6, libssl3t64 3.5.10-1~deb13u1, libzstd1 1.5.7+dfsg-1+deb13u1, zlib1g 1:1.3.dfsg+really1.3.1-1+deb13u1. |
| B | 13 | tar 6.2.1 at `node_modules/sqlite3/node_modules/tar` | CVE-2026-140118, -140119, -140229, -140230, -140231, -140234, -140236, -140238, -140239, -140240, -140244, -140246, -140247 | Waived to 2027-01-16 | 5447dd6 | Install-time only: it extracts Node headers during the sqlite3 native build, and nothing in `sqlite3/lib` requires tar (grep-level). Every fix is tar 8, which removed Node.js streams that node-gyp 8.4.1's `streamPipeline` use likely needs; this was not tested. sqlite3 6 uses tar 7, which is also affected. sqlite3 6 is out of scope. |
| C | 3 | cross-spawn 7.0.6, root and frontend | CVE-2026-137199 (Critical), CVE-2026-137197, CVE-2026-137198 | Fixed: in-range update to 7.1.2 | 255c02c | Windows-only CVEs, but the in-range fix is cheap. |
| D | 3 | ws copies in both lockfiles: 7.4.6 under engine.io and engine.io-client, 8.21.0 at the root, 8.18.0 in the frontend | CVE-2026-140009 | Fixed: npm `overrides` to 7.5.15 and 8.23.2 | 25955cd | The engine.io copy is reachable before login. The overrides also cover two ws advisories published 2026-12-09 (GHSA-w7p6-25gg-jppr, GHSA-rx28-c24h-x234). Each override stays in the same major. |
| E | 2 | engine.io 4.1.2 via socket.io 3.1.2 | CVE-2026-137200, CVE-2026-144306 | Waived to 2027-01-16; partial mitigation for 137200 | f5a45f2 | The only fix is engine.io 6.6.12/6.6.13, which needs socket.io 3 → 4, a major upgrade deferred by phase 8 D15. See the partial mitigation below. |
| F | 2 | undici 5.29.0 under `@ai-sdk/provider-utils` | CVE-2026-109383, CVE-2026-87018 | Fixed: ai SDK family updated in range; undici 6.29.2 | 9d5d269 | Every fix is on undici 6+, and the newer ai SDK releases allow it. The diff is large (ai moves about 100 patch versions); the user accepted it. |
| G | 1 | decode-uri-component 0.2.2 (download → got → cacheable-request → normalize-url → query-string 5) | CVE-2026-118664 | Waived to 2027-01-16 | 5447dd6 | Used only for startup downloads of configured URLs (`lib/utils.ts`), not request input. The fix (0.5.1) is ESM-only and outside query-string 5's `^0.2.0` range. |

**Partial mitigation for CVE-2026-137200.** Commit f5a45f2 adds an `error` handler to each upgrade socket in `app/lib/startup/registerWebsocketEvents.ts`. Without it, an upgrade request to a non-Engine.IO path followed by an early disconnect crashes the process with an unhandled ECONNRESET (GHSA-v775-f652-7rv6). The finding stays in the report, because the real fix is still engine.io 6.6.12+ with socket.io 4, so the waiver stays. See `app/VENDORED.md`.

**Cooldown risk (trivy-drift-2026-12 D7).** As in phase 8, these releases were adopted without a waiting period. Age at adoption (2026-12-12):

- ws 7.5.15 and 8.23.2: released 2026-12-09, 3 days old.
- Both base images (`node:24.24.0-trixie` and `distroless/nodejs24-debian13:nonroot`): released 2026-12-09, 3 days old.
- cross-spawn 7.1.2: released 2026-11-29, 13 days old.

The plan records no release dates for the ai family or undici 6.29.2, so their ages aren't listed. A release a few days old can carry a regression that a fresh scan doesn't show. The checks below cover the runtime path only.

**Stale waivers removed (S9).** Seven waivers named versions that the lockfiles no longer contain. Triage reported each as stale on the PR #9 run (a warning, not a failure), and both lockfiles were checked:

- `vuln:CVE-2026-19481:@fastify/busboy:2.1.1`: its only parent was undici 5.29.0, so group F removed it.
- `vuln:CVE-2026-12151:undici:5.29.0`, `vuln:CVE-2026-1526:undici:5.29.0`, `vuln:CVE-2026-2229:undici:5.29.0`: group F.
- `vuln:CVE-2024-37890:ws:7.4.6`, `vuln:CVE-2026-48779:ws:7.4.6`, `vuln:CVE-2026-48779:ws:8.18.0`: group D.

A ZAP waiver (`dast:10028`) was also flagged stale. It is not a Trivy finding and is not part of this fix.

**Proof.**

- Before: run #21 (CI run 48967372969, PR #8): triage FAILED, 29 blocking, all rule 3. Output: `reports/ci-21/triage.json` (gitignored).
- After: CI run 48978502523 (PR #9, head 5447dd6): triage PASSED, exit 0, 0 blocking, 75 waived, 0 expired, KEV catalog 2026.12.11 (downloaded). Output: `reports/ci-pr9/triage.json`.
- Local, on the same commits: the image builds (`npm ci` accepts both lockfiles with the overrides); `docker run … --version` prints v24.24.0; HTTP 200 on 127.0.0.1:3001; the socket.io polling handshake returns `0{"sid":…,"upgrades":["websocket"],…}`; fresh Trivy 0.75.0 image and fs scans (`reports/drift-after/`) triage with 0 Trivy blocking; pytest passes (273); the upgrade-crash mitigation (CVE-2026-137200) was not reproduced: the Docker port proxy sits between host and container, so a host-side reset does not reach the app as ECONNRESET.

  WebSocket path (code-reviewer finding 1): a WebSocket upgrade to `/socket.io/?EIO=4&transport=websocket` returned `HTTP/1.1 101 Switching Protocols` on the rebuilt image, so engine.io 4.1.2 accepts the overridden ws 7.5.15 with the new upgrade listener in place.

**Lesson.** A DB update can turn an unrelated PR red: run #21 failed on code that hadn't changed since main's last green run. A scan is a snapshot of the code and the advisory data, so an old green run says nothing about the next one. Phase 9's Dependabot will keep the base images current, but npm CVE fixes still need this manual loop: update in range, add an override only where a parent pins a range, rebuild, rescan.

## CVE fixes, January 2027 (blocks PR #20)

**What happened.** Phase 10's PR #20 (`llm-advisor`) failed triage on CI run 53236742525 (2027-01-02): exit 1, 8 blocking rows. Seven are gating rule 3 and one is gating rule 2. The phase 10 change doesn't touch any of these packages. The 8 findings were not in `main`'s last green run (2026-12-14): the advisory data changed since, not the code: the lockfiles didn't change, so the Trivy DB most likely gained these rows. vite's CVE was already in KEV on 2026-12-11, and triage flags KEV only on CVEs Trivy reports. The fixes went on branch `fix-cves-2027-01`, off `main`, and will be merged before PR #20 is re-run. Each fix has its own commit, so each can be reverted alone.

| Fix | Rows | Package (before) | CVEs | Gate | Commit | Decision |
|---|---:|---|---|---|---|---|
| vite | 1 | vite 8.1.5 (frontend, build stage) | CVE-2026-140097 (Critical, KEV) | rule 2 | 1acc8d1 | global override to 8.1.7 (D3) |
| ws | 4 | ws 7.5.15 and 8.23.2 | CVE-2026-162250, CVE-2026-162251 (High) | rule 3 | 16ace7f | override values moved, same majors (D4) |
| js-yaml | 1 | js-yaml 3.15.2 (root, direct) | CVE-2026-162278 (High) | rule 3 | 3fbde05 | exact 3.15.3, range floor `^3.15.3` (D2) |
| parse5 | 1 | parse5 8.0.1 (frontend) | CVE-2026-133245 (High) | rule 3 | 8fe90e4 | in-range update to 8.1.1 (D5) |
| http-cache-semantics | 1 | http-cache-semantics 3.8.1 (via cacheable-request 2.1.4) | CVE-2026-93750 (High) | rule 3 | 9b3c94f | scoped override to 4.3.0 across the major (D1) |

**Proof (whole branch).**

- Before: CI run 53236742525 (PR #20, 2027-01-02), triage exit 1, 8 blocking rows. Output: `reports/ci-pr20/triage.json` (gitignored).
- After: run 53240838995 (PR #21, head `9b3c94f` on `fix-cves-2027-01`, 2027-01-02): every job succeeded and triage passed (exit 0), so 0 blocking rows: the 8 rows above are gone and nothing new blocks.
- Local S6 checks on the branch head, 2027-01-02: listed under the http-cache-semantics subsection below, with what ran locally, what ran in CI, and what wasn't run.

### vite 8.1.5 → 8.1.7: rule 2, KEV (2027-01-02)

**Finding.** CVE-2026-140097 (GHSA-p4f5-76q4-ffq7), Critical: a dev-server RCE when the dev server is exposed. It's in CISA KEV (added 2026-12-11), so it's being exploited now. Trivy's path is `@angular/build@22.1.3` and `vitest@4.1.10`, so it's build stage only. Rule 2 gates KEV at any severity and in any scope (D19), so the D7 build-tool exception doesn't apply. This is the first rule 2 block in any triage report kept locally (6 earlier reports, 2026-10-18 to 2026-12-12); `gating-policy.md` notes 0 KEV hits in phases 3-6.

**Why it mattered.** The dev server isn't in the image. But build tooling runs on the CI runner, where the job holds its token, so a KEV CVE there is a supply-chain risk. That's the reason rule 2 covers build tooling.

**Fix.** A global npm override in `app/frontend/package.json`: `"vite": "8.1.7"` (D3). `@angular/build` 22.1.x pins vite 8.1.5 exactly, so a scoped override under `@angular/build` would add a nested copy and leave 8.1.5 at the top for `vitest`. That's the phase 8 F2d pattern. 8.1.7 stays in the 8.1 minor. `@angular/build` 22.1.9 still pins vite 8.1.5, and 22.2+ breaks the `stats.json` SBOM step (`app/VENDORED.md`, "Added: lockfiles"), so moving `@angular/build` wasn't an option.

Lockfile diff (`app/frontend/package-lock.json`, `main` → branch): `node_modules/vite` 8.1.5 → 8.1.7; nested `rolldown` 1.1.5 → 1.1.8 and its 15 `@rolldown/binding-*` entries, also 1.1.5 → 1.1.8; and one new nested `vite/node_modules/@napi-rs/wasm-runtime` 1.1.6. The last one isn't in the commit message, which says "nothing else". There is still one vite copy in the lockfile.

**Release age.** vite 8.1.7: released 2026-11-09 (npm registry `time` field, fetched 2027-01-02). 54 days old at adoption (2027-01-02).

**Proof.** Before: run 53236742525, rule 2 row (`CVE-2026-140097`, `vite@8.1.5`, in KEV, build stage only). After: run 53240838995, triage passed (see above).

### ws 7.5.15 and 8.23.2 → 7.5.16 and 8.23.4: rule 3 (2027-01-02)

**Finding.** CVE-2026-162250 (GHSA-8862-65x6-997w) and CVE-2026-162251 (GHSA-25qv-j4h4-x525), High, both DoS in `ws`. The before run has 4 rows: two CVEs on two copies. The 7.x copy sits under `engine.io` and `engine.io-client`, and the 8.x copy at the root (under `ethers`) and in the frontend (under `@ethersproject/providers`). The copies are in both lockfiles. The WebSocket path is the one that matters: engine.io takes upgrades before login.

**Fix.** The existing overrides moved (D4). The parents pin `ws` exactly or with `~7.4.2`, so an in-range update can't reach the fix. The values changed, and the majors didn't:

- `app/package.json`: `engine.io` and `engine.io-client` 7.5.15 → 7.5.16; `ethers` 8.23.2 → 8.23.4.
- `app/frontend/package.json`: `@ethersproject/providers` 8.23.2 → 8.23.4; `engine.io-client` 7.5.15 → 7.5.16.

Lockfile diff, `main` → branch: root has 3 `ws` entries (`engine.io/node_modules/ws` and `engine.io-client/node_modules/ws` 7.5.15 → 7.5.16, top-level `ws` 8.23.2 → 8.23.4). Frontend has 2 (`engine.io-client/node_modules/ws` 7.5.15 → 7.5.16, top-level `ws` 8.23.2 → 8.23.4). Nothing else moved.

8.23.3 tightened WebSocket handshake validation, which is why the S6 check included a real upgrade, not only the polling handshake. The upgrade returned 101 (see the S6 checks under http-cache-semantics).

**Release age.** ws 7.5.16 and 8.23.4: released 2026-12-18 (npm registry). 15 days old at adoption (2027-01-02).

**Proof.** Before: run 53236742525, 4 ws rows (`ws@7.5.15` and `ws@8.23.2`, each for both CVEs). After: run 53240838995, triage passed (see above).

### js-yaml 3.15.2 → 3.15.3: rule 3 (2027-01-02)

**Finding.** CVE-2026-162278 (GHSA-2xrw-5p2q-h55j), High: heap exhaustion in `safeLoad` through alias fan-out. js-yaml is a direct root dependency (`^3.14.0`), and first-party code imports it in seven non-test files (grep, 2027-01-02): `server.ts`, `data/staticData.ts`, `routes/fileUpload.ts`, `routes/vulnCodeSnippet.ts`, `routes/vulnCodeFixes.ts`, `rsn/rsnUtil.ts` and `lib/scripts/lintConfig.ts`. Three test files under `test/` also import it; they aren't counted. The advisory concerns `safeLoad`. `data/staticData.ts` uses `safeLoad`. `routes/fileUpload.ts:109` uses `yaml.load` on uploaded YAML (the B2B YAML upload challenge). The advisory names only `safeLoad`, so this note doesn't claim the CVE reaches `yaml.load`. Not a build-tool parent, so it gates.

**Fix.** `npm install js-yaml@3.15.3 --package-lock-only` with the D6 flags (`--ignore-scripts --no-audit --no-fund`) in the pinned installer image (D2). Exactly 3.15.3 and not 3.16.1, which `npm update` would pick under `^3.14.0`: 3.15.3 is the smallest fix. The range floor moves to `^3.15.3` in `app/package.json`.

Lockfile diff (`app/package-lock.json`): top-level `node_modules/js-yaml` 3.15.2 → 3.15.3 and the root's declared range. Nothing else. Both 4.x copies (`@eslint/eslintrc`, `xmlbuilder2`) are js-yaml 4.3.2 and dev-only. The fix list includes 4.3.3, but Trivy doesn't report dev dependencies here, so they aren't in triage and are out of scope.

**Release age.** js-yaml 3.15.3: released 2026-12-06 (npm registry). 27 days old at adoption (2027-01-02).

**Proof.** Before: run 53236742525, 1 row (`js-yaml@3.15.2`, fixed 3.15.3). After: run 53240838995, triage passed (see above).

### parse5 8.0.1 → 8.1.1: rule 3 (2027-01-02)

**Finding.** CVE-2026-133245 (GHSA-wp8c-jm64-5g84), High: a crash on consecutive low surrogates. Frontend copy. It gates because `@angular/cdk` isn't in `BUILD_TOOL_PARENTS`, so the D7 exception doesn't apply.

**Fix.** `npm update parse5` in `app/frontend` (D5), with the D6 flags. Every parent allows 8.1.1, so the lockfile changes in range. The update also moves the nested `entities` from 8.0.0 to 9.0.1, because parse5 8.1.1 needs `entities` ^9. `entities` 9 escapes `<` and `>` in attribute values, so the built `index.html` could change. S6 therefore checked the phase 8 D16 CSP hashes (below).

Lockfile diff (`app/frontend/package-lock.json`): `node_modules/parse5` 8.0.1 → 8.1.1 and `parse5/node_modules/entities` 8.0.0 → 9.0.1. Nothing else.

**Release age.** parse5 8.1.1: released 2026-11-07 (npm registry). 56 days old at adoption (2027-01-02).

**Proof.** Before: run 53236742525, 1 row (`parse5@8.0.1`, fixed 8.1.1). After: run 53240838995, triage passed (see above). Local S6 CSP check: below.

### http-cache-semantics 3.8.1 → 4.3.0: rule 3 (2027-01-02, D1)

**Finding.** CVE-2026-93750 (GHSA-f27v-pv5m-c5g6): a `Vary: *` mismatch can serve one client's cached response to another. Trivy rates it High; GitLab rates it Medium 5.9. Chain: `download` 8.0.0 → `got` 8.3.2 → `cacheable-request` 2.1.4, which pins `http-cache-semantics` 3.8.1 exactly. 3.8.1 is the last 3.x, and the only fix is 4.3.0. `download` 8.0.0 is the latest release, so upgrading the parent isn't an option. First-party use: `downloadToFile` in `app/lib/utils.ts`, with 5 call sites that fetch the configured image URLs at startup. Gates under rule 3 because a fix is listed and the package is in production.

**Fix.** The user chose an override across the major over a waiver (D1). `app/package.json` gets `"cacheable-request": { "http-cache-semantics": "4.3.0" }`. A waiver would accept the CVE; the override fixes it.

Lockfile diff (`app/package-lock.json`): top-level `node_modules/http-cache-semantics` 3.8.1 → 4.3.0. The two nested 4.3.0 copies (`make-fetch-happen/` and `sqlite3/`) are removed because they dedupe into the top-level one. 3.8.1 is gone from both lockfiles.

The risk is a major crossed under an exact pin, and behaviour in 4.x is untested. Research checked that every method `cacheable-request` 2.1.4 calls exists in 4.3.0, and 4.3.0 is still CommonJS. There is no 4.x changelog to read. S6 tested the library API directly (below).

**Waiver removed.** `vuln:CVE-2022-25881:http-cache-semantics:3.8.1` (`triage/waivers.yaml`, previously lines 91-94) is removed. It matched only 3.8.1, which is gone, so it would match nothing and would show as a stale-waiver warning.

**Release age.** http-cache-semantics 4.3.0: released 2026-10-04 (npm registry). 90 days old at adoption (2027-01-02).

**S6 checks (2027-01-02, branch head, before the CI run).** What ran locally, what ran in CI, and what didn't:

- **Run locally:**
  - Image rebuilt. HTTP 200 on `127.0.0.1:3001`.
  - socket.io polling handshake returned 200 (`0{"sid":…}`); the WebSocket upgrade returned 101 Switching Protocols (the ws change).
  - The inline script in the built `index.html` still hashes to `sha256-2ADpmZIga9zdrCfzZ7IWyavasltpcKCkxomklfMTCG0=`, which is in the CSP (the parse5 / entities 9 change).
  - An offline `node -e` script in the built image resolved `http-cache-semantics` 4.3.0 from `cacheable-request` and ran the 8 calls `cacheable-request` 2.1.4 makes, with no errors:
    1. `new CachePolicy`, once with a `vary: *` response and once with a plain one;
    2. `storable`;
    3. `satisfiesWithoutRevalidation`;
    4. `responseHeaders`;
    5. `revalidationHeaders`;
    6. `timeToLive`;
    7. `toObject` / `fromObject` round trip;
    8. `revalidatedPolicy`.

    Results: the `vary: *` response is storable (true) but `satisfiesWithoutRevalidation` is false and `timeToLive` is 0. The plain response satisfies (true) with a TTL of about 60 s. `revalidatedPolicy` reports `modified: true`.
- **Run in CI, not locally:** Trivy 0.75.0 image and fs scans, and triage. PR #21 run 53240838995 used the pinned Trivy 0.75.0 with a fresh DB, and triage passed (exit 0). This replaced the plan's local Trivy scans and local triage on CI artifacts.
- **Not run:** the stdlib image-vs-lockfile package check. The Dockerfile's `npm ci --omit=dev` installs exactly the lockfile, and the CI build succeeded, so the check would add little. It is recorded as not run.

**Limitation.** Startup logs show no download at all, so the default config never calls `downloadToFile`. The real `got` / `cacheable-request` fetch path isn't exercised. Only the library API was tested. The CI run is the only end-to-end check of the gate.

**Cooldown risk (trivy-drift-2026-12 D7).** Release ages at adoption (2027-01-02, npm registry dates):

- ws 7.5.16 and 8.23.4 (2026-12-18): 15 days.
- vite 8.1.7 (2026-11-09): 54 days.
- parse5 8.1.1 (2026-11-07): 56 days.
- js-yaml 3.15.3 (2026-12-06): 27 days.
- http-cache-semantics 4.3.0 (2026-10-04): 90 days.

A recent release can carry a regression a fresh scan doesn't show. The S6 checks cover the runtime paths listed above. They don't cover the whole app.

**Proof.** Before: run 53236742525, 1 row (`http-cache-semantics@3.8.1`, fixed 4.3.0). After: run 53240838995, triage passed (see above).

**Lesson.** A parent that pins a version exactly (`cacheable-request` → `http-cache-semantics` 3.8.1, `@angular/build` → `vite` 8.1.5) can't be fixed by an in-range update. Either an override or a fix in the parent is needed. Also, a waiver can only match the version it names. When the version is gone, the waiver is dead, and should be removed with the fix.
