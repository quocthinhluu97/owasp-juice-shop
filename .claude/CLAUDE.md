# CLAUDE.md

This is a DevSecOps learning project. OWASP Juice Shop is the target app. The project adds six security scanners to a GitHub Actions pipeline, one at a time: Gitleaks, Trivy, Semgrep, Checkov and ZAP in phases 2–6, and zizmor in phase 9. A Python triage script combines their output and decides whether the build fails. Phase 9 also hardens the pipeline itself. The last step, phase 10, is an LLM advisor: advisory only, it never gates.

The goal is learning, not a green build. Reading and judging findings is the work. Suppressing them to make CI pass defeats the purpose.

## Rules

Detailed instructions live in `.claude/rules/`, one file per topic:

| File | Topic | Loaded |
|---|---|---|
| `ground-rules.md` | Non-negotiables: safety, suppression, secrets, scanner output | always |
| `working-conventions.md` | How Claude works on this repo, shell (Linux/bash) | always |
| `feature-pipeline.md` | researcher → plan-writer → human review → implementer → code-reviewer | always |
| `layout.md` | Target repo layout | always |
| `phases.md` | The ten phases and each scanner's setup | always |
| `local-scanning.md` | Running scanners locally on Linux / WSL2 | always |
| `gating-policy.md` | The rules that fail the build, and waivers | always |
| `fixing-findings.md` | How to pick, fix and document findings | always |
| `triage-script.md` | Triage implementation: model, dedupe, enrich, output, tests | `triage/**` |
| `ci-workflows.md` | GitHub Actions conventions and pipeline hardening | `.github/**` |
| `advisor.md` | LLM advisor (phase 10): advisory only, subscription only, context isolation, eval labels | `advisor/**` |

Keep this table in sync when rule files are added, renamed or rescoped.
