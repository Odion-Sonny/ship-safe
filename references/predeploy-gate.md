# Pre-deploy gate

Run this before any deploy, launch, or "share the link". In controlled tests, telling the agent the app must be *production-ready*, plus a reusable security checklist, cut reintroduced vulnerabilities by more than a tenth in absolute terms, and the biggest remaining gap was things that were *deferred and never revisited*. This gate is the revisit.

Result rules: any open BLOCKER = **do not ship**. HIGH items need a fix or a written, user-acknowledged exception. Be explicit about what was not checked.

## A. Automated
1. `python3 scripts/scan.py . --fail-on high` (add `--check-registry` and `--history` when network and git are available). Resolve or justify every BLOCKER/HIGH.
2. Dependency audit (`npm audit`, `pip-audit`, or OSV-Scanner); secret scanner in CI.
3. Tests pass, including the access-control tests below.

## B. Deferred work sweep (forgotten obligations)
- Search the whole repo for `TODO|FIXME|HACK|XXX|TEMP|temporary|for now|demo|mock|placeholder|bypass|skip auth|disable` near auth, permission, validation, encryption, RLS, or webhooks. Each hit is either completed or listed as BLOCKER.
- Any hard-coded user, password, token, or "test" account in code, seed data, or migrations is removed or restricted to a non-production seed.
- No `console.log`/print of tokens, passwords, full request bodies, or PII.

## C. Access and identity
- Entry-point inventory is complete (routes, server actions, edge functions, RPC functions, webhooks, cron, storage). Every non-public entry requires verified identity and an ownership/role check.
- Two-user, anonymous, and role-escalation tests pass.
- Row-level rules enabled and reviewed on every table/collection/bucket with user data (`baas-config.md`); no `USING (true)` on private data.
- Admin features reachable only by server-verified admins.
- Auth flows finished: password hashing, reset, verification, session expiry, rate limits (`auth-sessions.md`).

## D. Input, output, and requests
- Every entry point validates input with a schema; all DB access is parameterized.
- No unsanitized HTML sinks; Markdown/rich text sanitized; URL schemes validated.
- No server fetch of user-supplied URLs without SSRF controls; file uploads constrained.

## E. Secrets and config
- No secrets in the bundle, repo, history, or logs; prefix-exposed env vars contain only public values.
- `.env*`, dumps, keys, and service-account files gitignored and absent from the deployed artifact.
- Default and demo credentials rotated; production uses separate keys with minimal scopes and spend caps.
- Security headers, CORS allowlist, secure cookies, debug off, generic error pages, source maps reviewed, GraphQL/OpenAPI exposure intentional, preview deployments protected.

## F. Supply chain
- Every dependency exists and is intended; lockfile committed; install scripts reviewed; CI actions pinned.

## G. AI features and agent tooling (if present)
- LLM keys server-side; auth, rate limits, and spend caps on every AI endpoint; model output treated as untrusted; tools least-privilege with confirmations; tenant filters on retrieval (`ai-features.md`).
- MCP/skill/instruction files reviewed; no inline credentials; no production write access for agents (`agent-tooling.md`).

## H. Operations
- Backups exist and a restore has been tried; logs capture auth and access-control failures without secrets; someone gets alerted on spikes; a way to revoke keys and sessions quickly; a named owner.
- Data handling: know which PII is stored, where, and for how long; honor deletion requests; check regional rules if you collect personal data.

## I. Tell the user the truth
End with: verdict, open items, what was *not* verified (for example production configuration you couldn't see, third-party dashboards, penetration testing), and a recommendation for professional review when the app handles health, financial, children's, or other regulated data. A prototype that hasn't had this gate should be labelled a prototype and not exposed to real users' data.
