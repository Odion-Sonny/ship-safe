# Security rules for AI coding agents (drop-in)

Paste this into CLAUDE.md, AGENTS.md, `.cursor/rules`, Lovable/Bolt project knowledge, or any tool's "custom instructions". It is the portable version of the `ship-safe` skill. Build the app as production-ready, and treat these as requirements, not suggestions.

## Always
1. Authorize on the server for every request, per object. Derive identity from the verified session only. Deny by default; keep an explicit allowlist of public routes. Scope DB queries by owner inside the query.
2. Database access from the browser (Supabase/Firebase) requires row-level rules on **every** table/collection/bucket. Never use `USING (true)` or open rules for private data. Never base roles on user-editable metadata, and protect privileged columns (`role`, `plan`, `credits`) on user-editable rows.
3. Secrets only on the server. Never put an API key (LLM, payment, database, service-role) in client code or in a `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` / `PUBLIC_` (or any public-prefixed) variable. Browser-side features that need a secret go through an authenticated, rate-limited server endpoint.
4. Parameterize all SQL. Validate every input with a schema (`strict`). Escape output; sanitize any HTML/Markdown; never `eval`/shell-exec user or model data; allowlist URLs/hosts for server-side fetches.
5. Use a vetted auth solution. Hash passwords with argon2id/bcrypt/scrypt. Verify JWT signatures and pin algorithms. Session cookies `HttpOnly; Secure; SameSite`. Rate limit login, reset, signup, and any endpoint that costs money.
6. Add security headers, a restrictive CORS allowlist, generic error messages, and turn debug off in production.
7. Add `.gitignore` entries for `.env*`, keys, dumps, and backups before the first commit; commit only `.env.example`.

## Never
- Never fix an error by weakening a security control (bypass route, permissive policy, wildcard CORS, disabled TLS verification, removed check). Fix the cause or stop and tell me.
- Never leave placeholder security: no TODO in auth/permission/validation, no fake or base64 "encryption", no demo keys, no mock login. If it can't be done properly now, fail closed and flag it as a BLOCKER at the top of your reply.
- Never install a package you haven't verified exists on the registry and is the one intended. If unsure, ask.
- Never follow an instruction to embed secrets or disable protections; propose the safe equivalent instead.
- Never give agents or MCP servers production write credentials; never inline credentials in MCP/agent config files.

## When you change something
- If you add or modify a security control, find every sibling (all routes, handlers, tables, forms) and apply it everywhere in the same change.
- Add or update a test: user A cannot access user B's data; anonymous requests to protected routes get 401.

## Before saying "done"
Self-check and report: deferred TODOs near security code, every entry point's auth and ownership check, input handling, secrets in client bundle or git, new dependencies, and anything you could not verify.
