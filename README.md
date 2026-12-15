<div align="center">

# Ship Safe

**Security guardrails, heuristic static scanner, and pre-deploy gate for AI-assisted ("vibe-coded") apps — works in any coding agent, or standalone in CI.**

[![Skill Format](https://img.shields.io/badge/Agent_Skill-SKILL.md-blue)](#installation)
[![Scanner](https://img.shields.io/badge/Scanner-Python_3_(stdlib_only)-3776AB)](#standalone-scanner)
[![Tests](https://img.shields.io/badge/Self--Tests-57_passing-brightgreen)](#testing--contributing)
[![Scope](https://img.shields.io/badge/Stacks-Web_%7C_BaaS_%7C_LLM_%7C_Extensions-purple)](#whats-inside)
[![Latest Release](https://img.shields.io/github/v/release/Odion-Sonny/ship-safe)](https://github.com/Odion-Sonny/ship-safe/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

[Quick Start](#installation) • [How It Works](#three-modes) • [Scanner CLI](#standalone-scanner) • [CI Gate](#github-actions-gate) • [What It Checks](#whats-inside) • [Drop-In Rules](assets/project-rules.md)

</div>

---

## Why `ship-safe` exists

Audits of deployed AI-built applications show that roughly **9 in 10** contain at least one vulnerability, and about **two-thirds** of findings are Critical or High—concentrated in **broken access control, injection, and authentication** (see [references/research-notes.md](references/research-notes.md)).

The root cause is rarely that models *cannot* write secure code. It is behavioral:

- **Hidden security rules** — users ask for a feature, not *"prevent user A from reading user B's rows."*
- **Function-fix side effects** — a 401/403, RLS denial, CORS error, or CSP block gets "fixed" by disabling the check.
- **Incomplete change propagation** — auth middleware gets added to a new router while old routes stay open.
- **Demo shortcuts & forgotten TODOs** — mock auth, base64 "encryption", or `// TODO: verify password` reaches launch.
- **Awareness–action gap** — agents often spot a flaw and still ship it with a warning comment.

`ship-safe` turns those failure modes into explicit workflow invariants, stack-specific checklists, and a zero-dependency scanner. It works three ways, with no vendor lock-in: as a skill in your coding agent, as drop-in rules in your project instructions, or as a standalone scanner in CI.

---

## Key Features

- **Three operational modes (`BUILD`, `AUDIT`, `GATE`)** plus a **60-second fast gate** when speed is requested.
- **Zero-dependency Python 3 scanner** ([`scripts/scan.py`](scripts/scan.py)) covering secrets, auth bypasses, SQL/PostgREST/command/XSS/SSRF sinks, Supabase RLS & column-level escalation, Edge Functions, Firebase rules, Chrome MV3 extensions, MCP/agent configs, and GitHub Actions workflows.
- **Slopsquatting & registry checks (`--check-registry`)** verifying npm and PyPI packages actually exist and aren't brand-new or low-usage traps.
- **Git history secret scan (`--history`)** catching high-confidence credentials (cloud keys, LLM keys, `service_role` JWTs, DB URLs with passwords) removed from HEAD but still in commit history.
- **Portable drop-in rules** ([`assets/project-rules.md`](assets/project-rules.md)) for tools that don't load `SKILL.md` skills (Lovable, Bolt, v0, Replit, plain `.cursor/rules`).
- **Runs anywhere** — skill hosts, drop-in rules for any agent, or a standalone CLI scanner in CI/pre-commit. No account, no network, no lock-in.

---

## Installation

`ship-safe` works with any AI coding tool — and with no AI tool at all. Pick the row that matches yours:

| Your setup | How to use Ship Safe |
|---|---|
| **Claude Code, Codex, Gemini CLI, Cursor, or any skills host** | Clone into your skills directory (see below) — the skill activates automatically |
| **Lovable, Bolt, v0, Replit** | Copy [`assets/project-rules.md`](assets/project-rules.md) into your project instructions |
| **Cursor rules / Copilot / Windsurf** | Copy the rules file into `.cursor/rules/`, `.github/muse-instructions.md`, or your rules folder |
| **No agent — CI / pre-commit / terminal only** | Run the standalone scanner: `python3 scripts/scan.py .` |
| **Team-wide via shared instructions** | Commit `AGENTS.md` / `CLAUDE.md` (from [`assets/project-rules.md`](assets/project-rules.md)) to your repo root |

### As a skill (Claude Code, Codex, Gemini CLI, Cursor, …)

Shared with anyone working on the project:

```bash
# Project-scoped — in your repo's skills folder
git clone https://github.com/Odion-Sonny/ship-safe.git .claude/skills/ship-safe

# Or the cross-tool .agents/ convention your host reads
git clone https://github.com/Odion-Sonny/ship-safe.git .agents/skills/ship-safe
```

Available in every project on your machine:

```bash
# User-scoped
git clone https://github.com/Odion-Sonny/ship-safe.git ~/.claude/skills/ship-safe
```

Restart your coding agent and the `ship-safe` skill activates automatically whenever code is written, reviewed, or prepared for launch.

**Where each host looks for skills** (verified against each vendor's docs; clone the repo into the folder as `ship-safe/`):

| Host | Personal (all projects) | Project (this repo only) |
|------|-------------------------|--------------------------|
| Claude Code | `~/.claude/skills/ship-safe/` | `.claude/skills/ship-safe/` |
| Codex | `~/.agents/skills/ship-safe/` | `.agents/skills/ship-safe/` (also searched in parent dirs up to the repo root) |
| Gemini CLI | `~/.gemini/skills/ship-safe/` (or `~/.agents/skills/`) | `.gemini/skills/ship-safe/` (or `.agents/skills/`) |
| Cursor & other SKILL.md hosts | Check your version's docs — format-compatible, paths vary | Same |

Other hosts that read the open Agent Skills format ([agentskills.io](https://agentskills.io)) work the same way: place the `ship-safe/` folder (with `SKILL.md` at its root) wherever that host scans for skills.

### Without git: download the package

Download [`ship-safe.skill`](https://github.com/Odion-Sonny/ship-safe/releases/latest/download/ship-safe.skill) from the [Releases page](https://github.com/Odion-Sonny/ship-safe/releases) — a ZIP with a `.skill` extension containing the full `ship-safe/` folder (`SKILL.md`, `scripts/`, `references/`, `assets/`, `skill.json`). Extract it and copy the folder into your tool's skills directory (for example `.claude/skills/ship-safe/` or `~/.claude/skills/ship-safe/`), making sure `SKILL.md` sits at the root of the `ship-safe/` folder.

---

## Three Modes

Once installed, the skill activates automatically whenever code is written, reviewed, or prepared for launch—or you can invoke it explicitly:

| Mode | When it triggers | What the agent does |
|------|------------------|---------------------|
| **BUILD** | Writing or modifying features | Fingerprints stack → reads matching references *before* coding → applies non-negotiables → runs scanner & verifies |
| **AUDIT** | *"Review this repo / is this secure?"* | Runs `scripts/scan.py` → inventories entry points → audits matching areas → fixes or reports with `file:line` |
| **GATE** | *"Deploy / ship it / ready for prod?"* | Runs the full [pre-deploy gate](references/predeploy-gate.md); blocks launch on any open `BLOCKER` or unacknowledged `HIGH` |

### Example Prompts

- *"Build a multi-tenant notes API on Supabase and Next.js using `ship-safe`."*
- *"Audit this repo for security issues and check all routes and RLS policies."*
- *"Run the `ship-safe` pre-deploy gate before I publish this."*
- *"Verify our dependencies for hallucinated or brand-new packages."*

---

## Standalone Scanner

[`scripts/scan.py`](scripts/scan.py) requires **Python 3** (standard library only—no `pip install` needed). It reads files only and never executes project code.

```bash
# Human-readable report (exits non-zero on HIGH or BLOCKER by default)
python3 scripts/scan.py /path/to/your-project

# Structured JSON output (includes entry-point inventory)
python3 scripts/scan.py /path/to/your-project --json

# Check npm/PyPI dependencies against registries for slopsquatting (requires network)
python3 scripts/scan.py /path/to/your-project --check-registry

# Scan recent git history (last 300 commits) for leaked high-confidence secrets
python3 scripts/scan.py /path/to/your-project --history
```

### CLI Options

| Flag | Default | Description |
|------|---------|-------------|
| `--json` | `false` | Emit JSON (`summary`, `findings`, `entry_points`, `notes`, `suppressed`) |
| `--fail-on` | `high` | Minimum severity to exit with code `1`: `blocker`, `high`, `medium`, `low`, `never` |
| `--check-registry` | `false` | Query npm & PyPI for missing (`BLOCKER`), `<30`-day-old (`HIGH`), or low-download (`MEDIUM`) packages |
| `--history` | `false` | Scan recent git diffs for high-confidence keys, `service_role` JWTs, and DB URLs |
| `--exclude GLOB ...` | `[]` | Skip matching paths (a trailing `/` skips an entire directory) |
| `--max-findings N` | `200` | Maximum findings printed in text mode |

### Sample Output

```text
ship-safe scan: /path/to/my-saas-app
files scanned: 42   suppressed: 0
findings: BLOCKER=1  HIGH=2  MEDIUM=1  LOW=1  INFO=0
verdict: BLOCKED  (heuristic scan; absence of findings is not proof of safety)

== BLOCKER (1) ==
[rls-missing] supabase/migrations/001_init.sql:4  Table 'projects' has no Row Level Security enabled
    why: With a public Supabase key, a table without RLS is readable/writable by anyone.
    fix: alter table public.projects enable row level security; then add per-command policies on auth.uid().

== Entry-point inventory: 3/5 show auth evidence (heuristic; verify by reading) ==
  POST    /api/billing/portal              NO-AUTH-EVIDENCE  app/api/billing/portal/route.ts
  POST    server action deleteProject      NO-AUTH-EVIDENCE  app/actions.ts
  GET     /api/notes                       auth?             app/api/notes/route.ts
```

### Suppressing Reviewed False Positives

Suppress a benign finding on the same line or the line immediately above with a one-line reason:

```ts
// ship-safe: ignore html-sink — sanitized via DOMPurify above
element.innerHTML = cleanHtml;
```

```sql
-- ship-safe: ignore rls-missing — deliberately public read-only catalog
create table public.countries (code text primary key, name text not null);
```

- Supported prefixes: `//`, `#`, `/*`, `<!--`, `--` (the legacy `vibe-security: ignore` prefix is also accepted).
- JSON files (`package.json`, `.mcp.json`, `manifest.json`) cannot hold comments—pass `--exclude <path>` and record the exclusion under **Not covered** in the report.

---

## GitHub Actions Gate

Run the scanner as a pre-deploy check in your project's CI — no agent required (pin third-party actions to commit SHAs in your own workflows):

```yaml
name: Ship Safe Gate
on: [pull_request]

permissions:
  contents: read

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Run ship-safe scanner
        run: python3 path/to/ship-safe/scripts/scan.py . --fail-on high
```

**GitLab CI** — the same gate in `.gitlab-ci.yml`:

```yaml
ship-safe:
  stage: test
  script:
    - git clone --depth 1 https://github.com/Odion-Sonny/ship-safe.git /tmp/ship-safe
    - python3 /tmp/ship-safe/scripts/scan.py . --fail-on high --check-registry
```

**pre-commit** — fail fast on your own machine before anything is committed. This repo ships a ready-made hook definition ([`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml)); reference it from your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Odion-Sonny/ship-safe
    rev: v1.0.0
    hooks:
      - id: ship-safe
```

...or inline it, pointing at your local clone:

```yaml
repos:
  - repo: local
    hooks:
      - id: ship-safe
        name: ship-safe scanner
        entry: python3 /path/to/ship-safe/scripts/scan.py
        language: system
        pass_filenames: false
        always_run: true
        args: [--fail-on, high]
```

The three layers complement each other: pre-commit gives the developer fast feedback while writing; CI is the authoritative gate nobody can skip; the skill/`AGENTS.md` instructions help your agent *fix* what the gate flags correctly instead of weakening the control to make it pass.

---

## What's Inside

The agent loads only the reference modules matching your app's stack fingerprint:

| Area | Covers | Reference |
|------|--------|-----------|
| **Access Control** | IDOR/BOLA, default-deny guards, mass assignment, multi-tenancy, cron & WebSocket auth | [`references/access-control.md`](references/access-control.md) |
| **Injection** | Parameterized SQL/NoSQL, PostgREST filter injection, XSS, SVG uploads, IPv6-safe SSRF, path traversal | [`references/injection.md`](references/injection.md) |
| **Auth & Sessions** | Argon2id/bcrypt, JWT algorithm pinning, HttpOnly cookies, constant-time compare, OAuth linking | [`references/auth-sessions.md`](references/auth-sessions.md) |
| **Secrets & Crypto** | Browser vs server keys, public env prefixes, `.gitignore` hygiene, real CSPRNG/AEAD | [`references/secrets-crypto.md`](references/secrets-crypto.md) |
| **BaaS & Config** | Supabase RLS, column-level privilege escalation, `SECURITY DEFINER`, Edge Functions, Firebase, CSP/CORS | [`references/baas-config.md`](references/baas-config.md) |
| **Supply Chain** | Slopsquatting, lockfiles, lifecycle scripts, CI SHA pinning, `pull_request_target` | [`references/supply-chain.md`](references/supply-chain.md) |
| **LLM Features** | Server-side keys, denial-of-wallet caps, prompt injection & lethal trifecta, tenant-isolated RAG | [`references/ai-features.md`](references/ai-features.md) |
| **Agent & MCP Tooling** | Inline MCP secrets, unpinned `npx`/`uvx`, hidden Unicode in rules files, blanket approvals | [`references/agent-tooling.md`](references/agent-tooling.md) |
| **Chrome Extensions** | MV3 CSP, `host_permissions`, `externally_connectable`, `postMessage` & `onMessage` sender checks | [`references/chrome-extensions.md`](references/chrome-extensions.md) |
| **Pre-Deploy Gate** | A–I launch checklist (automated scan, TODO sweep, two-user/anon/role tests, ops & truth reporting) | [`references/predeploy-gate.md`](references/predeploy-gate.md) |
| **Research Notes** | Empirical findings, failure-mode weights, source caveats | [`references/research-notes.md`](references/research-notes.md) |

---

## Repository Structure

```text
ship-safe/
├── SKILL.md                        # Core skill definition, modes, 9 non-negotiables, workflow & report format
├── AGENTS.md                       # Drop-in project instructions (works in tools that read AGENTS.md)
├── .pre-commit-hooks.yaml          # pre-commit framework hook definition
├── README.md                       # This file
├── LICENSE                         # MIT license
├── CITATION.cff                    # Citation metadata (GitHub "Cite this repository")
├── skill.json                      # Skill manifest (name, version, entry points)
├── assets/
│   ├── project-rules.md            # Drop-in rules for CLAUDE.md / AGENTS.md / Lovable / Bolt / Cursor
│   └── social-preview.png          # GitHub social-preview image (1280×640)
├── references/                     # Stack-specific checklists loaded on demand
│   ├── access-control.md
│   ├── agent-tooling.md
│   ├── ai-features.md
│   ├── auth-sessions.md
│   ├── baas-config.md
│   ├── chrome-extensions.md
│   ├── injection.md
│   ├── predeploy-gate.md
│   ├── research-notes.md
│   ├── secrets-crypto.md
│   └── supply-chain.md
└── scripts/
    ├── scan.py                     # Zero-dependency heuristic static scanner
    └── selftest.py                 # 57 regression tests (fake credentials only)
```

---

## Citation

If you use `ship-safe` in your research, blog post, or project, please cite it via GitHub's "Cite this repository" button or the [CITATION.cff](CITATION.cff) file.

---

## Testing & Contributing

Run the regression suite and verify the project scans cleanly with zero self-findings:

```bash
python3 scripts/selftest.py
python3 scripts/scan.py .
```

When adding a new rule to `scripts/scan.py`:

1. Add its lowercase prefilter tokens to `RULE_NEEDS` and match `SKILL.md` severity definitions.
2. Add both positive and negative regression assertions to `scripts/selftest.py`.
3. Re-run `python3 scripts/selftest.py` and `python3 scripts/scan.py .` to confirm all tests pass and the skill itself remains finding-free.

---

## Boundaries & Disclaimer

- **Defensive use only:** Use `ship-safe` on code and systems you own or are explicitly authorized to test.
- **Heuristic guarantee:** A clean scanner run is **not** proof of security; it assists manual review, authorization testing (two-user, anonymous, and role-escalation tests), and pre-deploy verification.
- **License:** MIT.
