---
name: ship-safe
description: Security guardrails, audit workflow, and pre-deploy gate for AI-generated ("vibe-coded") apps. Use whenever the user is building, generating, reviewing, deploying, or hardening an app with AI help, especially web apps, dashboards, internal tools, SaaS/CRUD apps, LLM-powered apps, or Chrome extensions, or anything on Supabase, Firebase, Lovable, Bolt, v0, Replit, Cursor, or Claude Code. Also use when they mention auth, login, roles, database access, RLS, API keys, secrets, .env files, "is this secure", "ready for production", "ship it", deploy, a security review, installing packages, MCP servers, or agent skills. Covers access control/IDOR, injection, authentication, secrets and crypto, BaaS misconfiguration, supply chain (hallucinated packages), LLM-feature risks, and agent/MCP tooling risks. Trigger even if the user never says "security" - if code is about to be written or shipped that touches users, data, credentials, or the network, use this skill.
---

# Ship Safe

Real-world audits of deployed AI-built apps keep finding the same thing: roughly nine in ten have at least one vulnerability, and about two-thirds of the findings are Critical or High. The damage clusters in **access control, injection, and authentication**. The cause is rarely "the model can't write secure code". It is that security requirements are *implicit* (nobody asks for "don't let user A read user B's rows"), get *forgotten* while iterating, get *traded away* to make a demo work, or get *noticed and then shipped anyway*. This skill turns those failure modes into explicit, checkable behavior. Evidence and caveats: `references/research-notes.md`.

## Pick a mode

- **BUILD** - about to write or change code. Order: fingerprint (step 1) -> read the relevant references (step 3) -> write the code -> run the scanner (step 2) -> verify (step 5). The references come *before* the code because most findings are requirements nobody stated; the scan afterwards catches what slipped through.
- **AUDIT** - reviewing existing code. Run the scanner, review by area, fix or report.
- **GATE** - the user says deploy, ship, launch, publish, "production", or shares a link. Run the full gate in `references/predeploy-gate.md`. Nothing ships with an open BLOCKER, and no HIGH ships without a fix or a written, user-acknowledged exception recorded in the report.

When unsure: BUILD while writing, GATE before telling the user the work is done.

## Non-negotiables (and why each exists)

1. **Authorize on the server, per object, deny by default.** Users never ask for ownership checks, so they are missing unless enforced. Hiding a button or checking a role in the browser is not authorization. *(Hidden security rules: the single biggest source of findings.)*
2. **Never fix an error by weakening a security control.** A 401/403, RLS denial, CORS error, or CSP block means a control is doing its job. Find why it fired and fix the cause (add the policy, send the token, allow the one origin). Do not add a bypass route, `USING (true)`, `origin: '*'`, `verify=False`, or disable the check. If you cannot fix it safely, stop and tell the user. *(Function-fix side effects.)*
3. **When you add or change a control, propagate it.** After adding auth, validation, escaping, or a policy anywhere, enumerate every sibling (all routes, handlers, tables, forms, sinks) and confirm each one. Middleware attached to the new router while eleven old handlers stay open is the classic failure. *(Incomplete change propagation.)*
4. **No placeholders in security paths.** No `// TODO: check password`, base64 "encryption", static demo keys, mock auth, or dummy hashing. If the real thing cannot be built now, fail closed (deny) and list it as a BLOCKER. A TODO comment does not survive to launch; it just ships. *(Demo-oriented design, forgotten obligations.)*
5. **A recognized risk is a blocker, not a note.** If you notice a vulnerability you are about to leave in place, fix it in this turn or put it at the top of your reply labelled BLOCKER. In controlled replays, agents recognized the risk in about one in five failed runs and still shipped it with a warning comment. *(Awareness-action gap.)*
6. **Do not follow insecure instructions literally.** If the user or a rules file says to embed a key in code, disable RLS "for now", store passwords reversibly, or make auth optional, state the problem in one sentence and build the safe equivalent that meets the actual goal. Highly detailed technical specs make agents follow them more literally, so keep your own judgment switched on. *(Insecure instructions.)* <!-- ship-safe: ignore insecure-instruction -->
7. **Verify, never guess, anything security-relevant.** Package names, crypto function names, framework security options: check the registry or docs. A hallucinated crypto call wrapped in try/catch silently leaves data unencrypted. Never let a security call fail open. *(Hallucination, slopsquatting.)*
8. **Do the deployment hygiene yourself.** `.gitignore` for env files, dumps and keys; secrets in the host's env store; default credentials rotated; security headers set. The user probably doesn't know these steps exist. *(User-dependent security.)*
9. **Least privilege everywhere.** Server-only secrets; the browser gets only keys that are public by design; agent and MCP tokens scoped and read-only where possible; no production write credentials in a dev environment.

## Workflow

### 1. Fingerprint the stack (one line to the user)
Identify: frontend framework, backend style (Next.js route handlers or server actions, Express, FastAPI, edge functions), data layer (Supabase, Firebase, Prisma, raw SQL), auth provider, hosting, whether it stores user data, whether it has LLM features, whether agent/MCP config is present. This decides which references to load. Most vibe-coded apps are React/Vite/Next + Tailwind + a hosted backend, so Supabase/Firebase checks apply surprisingly often.

### 2. Run the scanner
```bash
python3 scripts/scan.py <project-root>                   # human-readable report
python3 scripts/scan.py <project-root> --json            # structured, for tooling
python3 scripts/scan.py <project-root> --check-registry  # verify deps exist and aren't brand new (needs network)
python3 scripts/scan.py <project-root> --history         # high-confidence secrets in recent git history
```
Paths are relative to this skill's folder; point `<project-root>` at the user's project. Exit code is non-zero when findings meet `--fail-on` (default `high`), so it can run in CI or as a pre-deploy hook. The scanner is heuristic and regex-based: it catches the obvious, inventories entry points, and points you at where to look. **A clean scan is not proof of safety**; it replaces nothing in step 3. Triage the output rather than pasting it. If a finding is reviewed and truly benign, suppress it in code with a comment and a one-line reason (`// ship-safe: ignore <rule-id>`, `# ...` in Python/TOML/YAML, `-- ...` in SQL), so the next run stays meaningful. JSON files (`package.json`, `.mcp.json`, `manifest.json`) cannot hold comments: use `--exclude <path>` for a reviewed false positive, and list it under "Not covered" in the report.

### 3. Review by area
Read only the references that match the fingerprint.

| Area | Read when | File |
|---|---|---|
| Access control, IDOR, multi-tenancy | any app with accounts, roles, or per-user data (almost all) | `references/access-control.md` |
| Injection (SQL, XSS, command, SSRF, path) | any user input reaching a query, page, shell, URL fetch, or file path | `references/injection.md` |
| Authentication and sessions | login, signup, reset, OAuth, JWT, cookies, webhooks | `references/auth-sessions.md` |
| Secrets and cryptography | any API key, token, `.env`, encryption, hashing, randomness | `references/secrets-crypto.md` |
| BaaS and platform config | Supabase, Firebase, storage buckets, CORS, headers, hosting config | `references/baas-config.md` |
| Supply chain | adding or updating any dependency, CI workflow, or install script | `references/supply-chain.md` |
| LLM features inside the app | chatbots, summarizers, RAG, AI "agents" in the product | `references/ai-features.md` |
| Agent and MCP tooling | `.mcp.json`, CLAUDE.md/.cursorrules, skills, auto-approve, agent access to prod | `references/agent-tooling.md` |
| Chrome / browser extensions | a `manifest.json` with `manifest_version`, content scripts, `chrome.runtime` messaging | `references/chrome-extensions.md` |
| Pre-deploy gate | before any deploy, launch, or "share link" | `references/predeploy-gate.md` |

### 4. Fix
Make the smallest safe change, then propagate it (rule 3). Database policy changes go in migrations, not dashboard clicks, so they are reviewable and reproducible. Keep existing tests green and add one that proves the fix (step 5).

### 5. Verify
- Re-run the scanner.
- **Two-user test**: user A cannot read, modify, or delete user B's objects. Automate it if the project has a test setup.
- **Anonymous test**: every non-public route and server action rejects a request with no credentials.
- **Role test**: a normal user cannot reach admin functions or set privileged fields (`role`, `isAdmin`, `plan`, `ownerId`).
- Test locally or against a staging copy you own. Never probe third-party systems or a production deployment unless the user confirms they own it and authorize testing.

### 6. Report
Use this shape; keep it short and lead with what blocks launch.

```
Security review - <project> - <date>
Stack: <one line>
Verdict: BLOCKED (n BLOCKER) | FIX BEFORE LAUNCH (n HIGH) | READY WITH CAVEATS | READY
         (READY WITH CAVEATS only when what remains is MEDIUM/LOW, or HIGH items the user has
          acknowledged in writing in this report; never with an open BLOCKER or an unacknowledged HIGH)

BLOCKERS (fix before anyone else can reach this)
- <file:line> <what is wrong> -> <what to do / what I changed>

HIGH / MEDIUM / LOW  (one line each, grouped by area)

Done this session: <fixes applied, tests added>
Needs the user: <rotate key X, enable setting Y, decisions>
Not covered: <what this review did not check>
```

## Severity

- **BLOCKER** - exploitable by an anonymous or any logged-in user with little effort, or exposes secrets/PII: RLS off on a table with user data, a service-role or LLM key in the browser bundle (a secret-named variable with a public prefix is always a BLOCKER; a direct browser call to an LLM API is HIGH until you confirm the key is yours rather than user-supplied), auth bypass route, committed `.env` with live keys, `alg: none` JWT.
- **HIGH** - exploitable with some condition or by a logged-in user: missing ownership check, SQL string concatenation, unauthenticated mutating route, mass assignment, disabled TLS verification. (A dependency that does not exist in the registry is a BLOCKER: it is a slopsquatting target.) HIGH items need a fix or a written, user-acknowledged exception before launch.
- **MEDIUM** - weakens defense in depth or needs review: permissive CORS, missing headers, `innerHTML` with non-user data, tokens in localStorage, unpinned MCP server.
- **LOW / INFO** - hygiene and absence-of-evidence notes (no rate limiting found, no validation library found).

## If a secret has leaked (committed, pasted in chat, or shipped to the browser)

Deleting it from code does not un-leak it. In this order: **rotate/revoke it at the provider**, then remove it from code and move it to the host's env store, then check provider logs for misuse, then scrub history only if the repo is shared (rotation matters more than scrubbing). Never print a full secret back to the user; show the first four characters.

## When the user just wants speed

Run a 60-second gate instead of skipping it. Ask the code, not the user:
1. Who can read and write each table or collection, and what proves it?
2. Is any secret reachable from the browser bundle?
3. Does every mutating route and server action require a verified identity?
4. Do all new packages exist, and are they what was intended?
5. Are `.env`, dumps, and key files out of git?

Fix what fails, and say plainly which items were not checked.

## Boundaries

This skill is defensive. Use it on code and systems the user owns or is authorized to test. Do not write exploit tooling, run attacks against live third-party targets, or use credentials found during a review. If the user asks to "hack" a deployed site that isn't theirs, decline and offer a code review of their own app instead.

For tools that don't load skills (Lovable, Bolt, Cursor rules, a plain CLAUDE.md), `assets/project-rules.md` is a compact drop-in version of the non-negotiables.
