# Secrets and cryptography

AI-assisted commits leak secrets at roughly twice the baseline rate in the largest public-GitHub study, and leaks tied to AI-service keys (OpenAI, Anthropic and similar) rose sharply. In app audits, LLM and payment keys sitting in public JavaScript bundles are a recurring critical finding. Most leaked credentials stay valid for years.

## Know what may go to the browser

| Safe in the browser *by design* | Never in the browser |
|---|---|
| Supabase `anon`/publishable key (only if RLS is correct) | Supabase `service_role`/secret key |
| Firebase web config (only if rules are correct) | Firebase Admin SDK / service account JSON |
| Stripe publishable key `pk_...` | Stripe secret `sk_...`, restricted keys, webhook secret |
| Public analytics/map tokens (restrict by domain) | OpenAI / Anthropic / Gemini / any LLM key |
| OAuth client ID | OAuth client secret, JWT signing secret |
| | Database URLs, SMTP creds, cloud keys, private keys, third-party API keys that bill you |

Anything bundled into front-end code is public. Env vars with prefixes `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_` (SvelteKit/Astro), `NUXT_PUBLIC_`, `GATSBY_`, `VUE_APP_` are **inlined into the bundle**; a secret with such a prefix is a leaked secret. If the browser needs to use a secret-backed service, add a server endpoint (route handler, edge function, serverless function) that authenticates the user, rate-limits, and calls the provider.

## Handling rules

1. Secrets live in the host's environment/secret store and a local `.env` that is **gitignored from the first commit**. Commit a `.env.example` with placeholders only.
2. Read secrets from the environment; fail at startup if one is missing rather than falling back to a hard-coded default.
3. Never put secrets in: source, comments, test fixtures, README examples, Dockerfiles/`ARG`, CI logs, `console.log`, error responses, MCP/agent config files (see `agent-tooling.md`), chat prompts, or screenshots.
4. Separate keys per environment; least-privilege scopes; restricted/read-only keys where the provider offers them; spend caps on LLM and cloud keys.
5. Run secret scanning before commit (gitleaks, trufflehog, detect-secrets, or the host's push protection) and in CI.
6. Backups, DB dumps, `*.pem`, `*.key`, service-account JSON, `*.sqlite`, and `.env*` must be gitignored. Generated exports that include data (a "backup" feature) must be written outside the repo or ignored by default.
7. Rotate any default or demo credential before launch.

## When a secret has leaked

Rotate first, clean up second (see SKILL.md). Provider-side revocation is the fix; deleting the line is not. Then check provider usage logs for unfamiliar activity.

## Cryptography

- **Do not invent crypto.** No Caesar/XOR/base64 "encryption", no custom hash schemes, no static IVs or demo keys. Base64 is encoding, not protection.
- Use a maintained library at the highest level of abstraction available: libsodium/NaCl (`secretbox`), `cryptography` (Fernet), Web Crypto AES-GCM with a fresh random 96-bit IV per message, or the platform KMS.
- **Verify the API exists.** Models invent functions (for example a non-existent GCM cipher constructor in Node's `crypto`). If the call is wrapped in try/catch that continues, the app runs with no encryption at all. Check against docs, and make failure stop the operation.
- Randomness for tokens, ids, reset codes, and keys comes from a CSPRNG (`crypto.randomBytes`/`crypto.getRandomValues`, Python `secrets`, `os.urandom`), never `Math.random()`/`random`.
- Hash passwords with argon2id/scrypt/bcrypt (see `auth-sessions.md`). SHA-256 is for integrity, not passwords. MD5/SHA-1 only for non-security checksums.
- TLS: never disable certificate verification (`verify=False`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`) even "just for dev"; fix the certificate or trust store.
- Data at rest: encrypt sensitive fields with a key that is **not stored next to the data**; use the database/provider's encryption or KMS where possible.
- Store tokens for third-party services encrypted or in a secret manager, not as plain text columns readable by every query.
