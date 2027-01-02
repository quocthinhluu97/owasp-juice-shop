# Layout (target)

```
.claude/
  CLAUDE.md               project overview
  rules/                  topic rules (this directory)
  agents/                 subagents (researcher.md: read-only research; code-reviewer.md: review, no edits;
                          implementer.md: code from a plan; plan-writer.md: persists plans)
  plans/                  persisted plans (roadmap.md: all phases)
app/                      Juice Shop source (vendored at a pinned tag) + Dockerfile
.github/workflows/
  security.yml            build + scan jobs (gitleaks, trivy, semgrep, checkov, zap, zizmor run in parallel) → triage job (phase 7) decides pass/fail; code-scanning job uploads SARIF (phase 9, never gates); advisor-tests (phase 10, offline tests, never gates)
  deploy.yml              (optional) OIDC-authenticated deploy, final phase only
.github/dependabot.yml    keeps pinned action SHAs and base images up to date
triage/
  triage.py               CLI entry point (exit 0 pass, 1 gate failed, 2 script error)
  model.py                Finding model, explicit per-tool severity mapping
  parsers/                one module per scanner (gitleaks, trivy, semgrep, checkov, zap, zizmor) + common.py
  dedupe.py               fingerprint dedupe; Semgrep secrets merged into Gitleaks
  enrich.py               CISA KEV lookup, cached in triage/.cache/ (gitignored)
  reachability.py         labels only: dependency type, image/fs presence, grep-level imports
  policy.py               the gating rule (rules 1–7)
  waivers.py              loads and applies waivers.yaml
  waivers.yaml            accepted exceptions
  report.py               step summary and reports/triage.json
  requirements.txt        pinned pytest and PyYAML
  tests/                  pytest, with real scanner output trimmed into fixtures/
advisor/                  LLM advisor (phase 10): advisory only, never gates; `claude -p` on the subscription
  __main__.py             CLI: python -m advisor REPORT_DIR [--dry-run | --max-calls N]
  run.py                  verdicts per unit, then one clustering call; call budget and failure rule
  llm.py                  one `claude -p` call per unit: argv, env allowlist, preflight, init check
  prompt.py               system prompts; per-unit data in <scanner_data>, escaped
  schema.py               JSON schema for the structured output (labels as the D4 enum)
  verdict.py              verdict model, LABELS (D4), clean_text() for model output
  units.py                triage.json to units: one per finding, one per Trivy package group
  context.py              ±15 lines from app/ for Semgrep and Checkov; Gitleaks redaction
  titles.py               CVE titles from the trivy-*.json files next to triage.json
  cluster.py              root-cause clusters from the model; code validates the ids
  report.py               advisor.json (keyed by fingerprint) and advisor.md (escaped)
  eval/                   agreement with your labels: __main__.py (CLI), score.py, labels.yaml
  spike/                  phase 10 S1a and S1b scripts (claude flags, canary); run by hand
  tests/                  offline pytest: fake claude, injection strings; the advisor-tests CI job runs them
  requirements.in, .txt   pinned, hash-locked dependencies (pydantic, PyYAML, pytest)
reports/                  raw scanner output (gitignored)
docs/findings/            one note per scanner: what it found, what was noise, what was fixed
.gitleaks.toml  .semgrepignore  .trivyignore  .checkov.yaml  .zap/rules.tsv
```

Update this file when the real layout changes.
