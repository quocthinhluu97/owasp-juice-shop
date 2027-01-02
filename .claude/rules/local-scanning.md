# Running scanners locally (Linux / WSL2 Ubuntu)

Run from the repo root in bash (Linux, or Ubuntu under WSL2). Keep the repo inside the Linux filesystem (e.g. `~/repos/...`), not under `/mnt/c/`, because bind mounts from the Windows side are slow and mess up file permissions. Put all output in `reports/`. Pin image tags to exact versions.

```bash
mkdir -p reports
docker build -t juice-shop:local ./app
docker run -d --rm -p 127.0.0.1:3000:3000 --name juice juice-shop:local

docker run --rm -v "$PWD:/repo" zricethezav/gitleaks:<ver> git /repo --report-format sarif --report-path /repo/reports/gitleaks.sarif   # exploration only; CI's hashed JSON is what triage reads (see security.yml)
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD/reports:/out" aquasec/trivy:<ver> image --scanners vuln --format json -o /out/trivy-image.json juice-shop:local
docker run --rm -v "$PWD:/src" aquasec/trivy:<ver> fs --scanners vuln --format json -o /src/reports/trivy-fs.json /src/app
docker run --rm -v "$PWD:/src" -w /src semgrep/semgrep:<ver> semgrep scan --config p/default --sarif -o reports/semgrep.sarif app
mkdir -p reports/checkov
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/src:ro" -v "$PWD/reports/checkov:/out" bridgecrew/checkov:<ver> -d /src --config-file /src/.checkov.yaml --soft-fail -o cli -o json -o sarif --output-file-path console,/out/results_json.json,/out/results_sarif.sarif
```

## Triage (phase 7) runs on the CI artifacts

Triage can't run on the local scans above: they aren't what CI writes (the local gitleaks report is SARIF or redacted, and triage needs the hashed JSON). Run it on a CI run's artifacts instead. This needs a `gh` login with `actions:read`.

```bash
RUN=<run-id>   # a security.yml run: gh run list --workflow security.yml
rm -rf reports/ci reports/ci-run   # start empty: a leftover file from an older run would hide a missing artifact
gh run download "$RUN" --dir reports/ci -n gitleaks-report -n trivy-reports -n semgrep-reports -n checkov-reports -n zap-report -n zizmor-report
mkdir -p reports/ci-run/checkov reports/ci-run/zap reports/ci-run/zizmor
cp reports/ci/gitleaks-report/gitleaks.json reports/ci/trivy-reports/trivy-image.json reports/ci/trivy-reports/trivy-fs.json reports/ci/semgrep-reports/semgrep.json reports/ci-run/
cp reports/ci/checkov-reports/results_json.json reports/ci-run/checkov/
cp reports/ci/zap-report/zap.json reports/ci-run/zap/
cp reports/ci/zizmor-report/zizmor.json reports/ci-run/zizmor/
python3 triage/triage.py reports/ci-run --waivers triage/waivers.yaml --zap-rules .zap/rules.tsv --app app/   # add --kev-file PATH --offline to skip the KEV download
```

If a scan job failed, its artifact is missing (the download names it), `cp` reports it, and triage exits 2 naming the missing file. This holds only because the block starts by clearing both directories. The `cp` lines are the same in any shell. The ZAP block below is bash (it uses `${PIPESTATUS[0]}`); in zsh use `$pipestatus[1]`, or just read the Gate headline in the triage output.

ZAP baseline (phase 6) runs on its own network, with the pinned add-on. Stop the `juice` container from the block above first, since both use the name `juice`:

```bash
ZAP=ghcr.io/zaproxy/zaproxy:2.17.0@sha256:7aaa659b0d43078febd82e29bad112285c370727e86ab8340444220e17d9f0d2
ZAP_BETA_SHA256=a979f7cd5d8be10e0338b417e006ec1e2f6ec79101010d570ddb5199892e921b

# Add-on (pscanrulesBeta v50, 6 rules): kept outside the repo, downloaded once, hash-checked each run.
ADDON_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/zap-addons"
ADDON="$ADDON_DIR/pscanrulesBeta-beta-50.zap"
mkdir -p "$ADDON_DIR"
curl -fsSL -o "$ADDON" https://github.com/zaproxy/zap-extensions/releases/download/pscanrulesBeta-v50/pscanrulesBeta-beta-50.zap
echo "$ZAP_BETA_SHA256  $ADDON" | sha256sum -c -

mkdir -p reports/zap
cp .zap/rules.tsv reports/zap/      # -c is relative to /zap/wrk, so the rules file goes into the mounted dir
# bash (uses ${PIPESTATUS[0]} below). Run from the repo root.
# Remove a leftover `scan` network first: one created without --internal would give ZAP internet egress.
docker network rm scan 2>/dev/null || true
docker network create --internal scan   # --internal: no internet egress for either container
# Guard: if this prints, stop here (rm failed, e.g. something still attached). Safe to paste: it doesn't exit the shell.
[ "$(docker network inspect -f '{{.Internal}}' scan)" = true ] || { echo "scan network is not internal: stop here" >&2; false; }
docker run -d --rm --network scan --name juice juice-shop:local
until docker run --rm --network scan "$ZAP" curl -sf --max-time 5 -o /dev/null http://juice:3000/; do sleep 3; done
docker run --rm --network scan -v "$PWD/reports/zap:/zap/wrk:rw" \
  -v "$ADDON:/zap/plugin/pscanrulesBeta-beta-50.zap:ro" \
  "$ZAP" zap-baseline.py -t http://juice:3000 -j -z "-silent" -c rules.tsv -J zap.json -r zap.html 2>&1 \
  | tee reports/zap/zap-console.txt
echo "exit ${PIPESTATUS[0]}"   # 0 clean, 1 a FAIL rule fired, 2 WARN only; anything else is an error
docker stop juice; docker network rm scan
```

Notes for Linux:

- Always publish the app on `127.0.0.1` only. Plain `-p 3000:3000` listens on every interface and exposes the deliberately vulnerable app to the local network.
- If host port 3000 is taken (check `docker ps` and `ss -ltn`), map another host port, e.g. `-p 127.0.0.1:3001:3000`. On the user's machine a Grafana container from another project holds 3000; don't stop it.
- ZAP doesn't use a published port. Both steps above run on the `scan` network and ZAP targets `http://juice:3000`. `--internal` matters: without it the Client Spider followed an open redirect out to GitHub (see `docs/findings/zap.md`).
- The add-on isn't in the repo and Dependabot can't see it. When you bump the ZAP image, check the zap-extensions releases for a pscanrulesBeta that supports the new ZAP version, then update the URL and SHA-256 here and `ZAP_BETA_URL` / `ZAP_BETA_SHA256` in `security.yml`. Without `-z "-silent"` the scan tries to download add-ons and fails on the internal network.
- Containers that write into `reports/` may create root-owned files. Add `--user "$(id -u):$(id -g)"` where the image supports it, or `sudo chown -R "$USER" reports/` afterwards. ZAP writes as its own `zap` user (UID 1000), so `reports/zap/` must be writable by it.

## Manual bumps (not in Dependabot)

Dependabot covers the GitHub Actions SHAs, `app/Dockerfile` (except Node majors, ignored by phase 9 D20), `triage/requirements.txt` and `advisor/requirements.txt` (see `.github/dependabot.yml`). The items below are bumped by hand: Dependabot either can't see them or is told to ignore them. Check them by hand, e.g. when a Dependabot PR lands. The `<ver>` placeholders in the commands above are not pins: use the values from `security.yml`. To list every image pin: `grep -n '@sha256:' .github/workflows/security.yml`.

| Item | Pinned in | New version | Re-verify digest |
|---|---|---|---|
| gitleaks `zricethezav/gitleaks:v8.30.1` | `security.yml`, gitleaks job `docker run` | `gh api repos/gitleaks/gitleaks/releases/latest --jq .tag_name` | `docker buildx imagetools inspect zricethezav/gitleaks:v8.30.1`, compare `Digest:` |
| trivy `aquasec/trivy:0.75.0` | `security.yml`, env `TRIVY_IMAGE` | `gh api repos/aquasecurity/trivy/releases/latest --jq .tag_name` | same, with `aquasec/trivy:0.75.0` |
| semgrep `semgrep/semgrep:1.179.0` | `security.yml`, semgrep job `docker run` | `gh api repos/semgrep/semgrep/releases/latest --jq .tag_name` | same, with `semgrep/semgrep:1.179.0` |
| checkov `bridgecrew/checkov:3.3.22` | `security.yml`, env `CHECKOV_IMAGE` | `gh api repos/bridgecrewio/checkov/releases/latest --jq .tag_name` | same, with `bridgecrew/checkov:3.3.22` |
| ZAP `ghcr.io/zaproxy/zaproxy:2.17.0` | `security.yml`, env `ZAP_IMAGE`; the ZAP block above (`ZAP=`) | `gh api repos/zaproxy/zaproxy/releases/latest --jq .tag_name` | same, with `ghcr.io/zaproxy/zaproxy:2.17.0` |
| ZAP add-on `pscanrulesBeta-beta-50.zap` | URL and SHA-256 in `security.yml` (env `ZAP_BETA_URL`, `ZAP_BETA_SHA256`) and in the ZAP block above (`curl` URL, `ZAP_BETA_SHA256`, file name in `ADDON`) | `gh api repos/zaproxy/zap-extensions/releases --jq '.[].tag_name' \| grep pscanrulesBeta \| head`; check the release notes name a supported ZAP version | not a container: download, then `sha256sum` the file and compare with `ZAP_BETA_SHA256` in both places |
| zizmor `ghcr.io/zizmorcore/zizmor:1.33.1` | `security.yml`, zizmor job | `gh api repos/zizmorcore/zizmor/releases/latest --jq .tag_name` | `docker buildx imagetools inspect ghcr.io/zizmorcore/zizmor:1.33.1`, compare `Digest:`. Confirm the five rule 7 audit idents (`unpinned-uses`, `artipacked`, `template-injection`, `dangerous-triggers`, `excessive-permissions`) still exist in the new version's audit docs. |
| actionlint `rhysd/actionlint:1.7.12` (local only, D12) | not in CI; run by hand in S0 and S9 | `gh api repos/rhysd/actionlint/releases/latest --jq .tag_name` | `docker buildx imagetools inspect rhysd/actionlint:1.7.12`, compare `Digest:` |
| Node major, both `FROM` lines (phase 9 D20; both must move together) | `app/Dockerfile:1` (installer `node:24.24.0-trixie@sha256:…`) and `app/Dockerfile:21` (runtime `gcr.io/distroless/nodejs24-debian13:nonroot@sha256:…`) | stay inside `engines.node` in `app/package.json` (currently `22 - 26`), and check that a `gcr.io/distroless/nodejsNN-debian13` image exists for the target major | `docker buildx imagetools inspect` on both images (`node:NN.x.y-trixie` and `gcr.io/distroless/nodejsNN-debian13:nonroot`), compare `Digest:`. Then `grep -n '@sha256:' app/Dockerfile` shows the new digests on lines 1 and 21; rebuild, rescan (Trivy image) and read the triage diff |
| KEV feed URL | `triage/enrich.py:20` (not versioned; fetched at run time) | none: check the URL still serves the catalog (`curl -sfI <url>`) | n/a |

After a bump: change the tag and digest in every place the table lists, then run `grep -n '@sha256:' .github/workflows/security.yml` to confirm the old digest is gone, and rerun the scanner locally if the version changed.
