# Authentication and sessions

About half of audited vibe-coded apps had authentication failures. The pattern is rarely sophisticated cryptography gone wrong; it is **auth that was never finished or was bypassed to get past an error**.

## Prefer a vetted provider over hand-rolled auth

Use the hosting platform's auth (Supabase Auth, Firebase Auth, Clerk, Auth0, Auth.js/NextAuth, Lucia-style session libraries, framework built-ins like Django auth). Hand-rolled login is where TODOs, demo shortcuts, and weak hashing creep in. If you must roll your own, follow every point below.

## Common failures

- **Unfinished login**: password check left as a TODO because the column didn't exist yet; the route accepts any password.
- **Bypass routes** added to work around an auth error (`/bypass-login`, `/dev-login`, hard-coded test credentials) and never removed.
- **Plaintext or fast-hash passwords**: MD5/SHA-1/SHA-256 without salt or work factor, or reversible "encryption".
- **JWT mistakes**: `jwt.decode()` used where `verify()` is needed; `alg: none` accepted; algorithm not pinned; no `exp`/`aud`/`iss` checks; secret hard-coded or trivially guessable; token never invalidated.
- **Tokens in `localStorage`** (readable by any XSS). Prefer httpOnly, Secure, SameSite cookies for session tokens.
- **No rate limiting** on login, signup, password reset, OTP, and any endpoint that sends email/SMS.
- **Weak recovery flows**: guessable or non-expiring reset tokens, reset links that reveal whether an email exists, reset that doesn't invalidate sessions.
- **Missing email verification** before granting access tied to the email domain or invitations.
- **OAuth without `state`/PKCE**, or redirect URIs that accept wildcards.
- **Unsigned webhooks**: Stripe, GitHub, Clerk, Supabase, and similar callbacks that change data without verifying the signature.

## Requirements checklist

1. Passwords: **argon2id** (preferred), scrypt, or bcrypt with a sane cost; per-user salt is built in; never log or return them; constant-time compare via the library.
2. Sessions: cryptographically random ids or signed tokens from a maintained library; `HttpOnly; Secure; SameSite=Lax` (or `Strict`) cookies; sensible expiry; rotate on login and privilege change; invalidate server-side on logout and password change.
3. JWT: verify signature, pin the algorithm list, check `exp`, `aud`, `iss`; short-lived access tokens; secret from env with high entropy (or asymmetric keys); never put sensitive data in the payload (it is only encoded, not encrypted).
4. CSRF: if cookies authenticate requests, use SameSite plus a CSRF token or Origin/Referer verification for state-changing requests.
5. Rate limit with **progressive backoff** per IP *and* per account on login/reset/OTP, plus alerts on bursts. Avoid hard, indefinite lockouts: they let anyone lock a victim out by guessing their email (account-targeted denial of service). Use uniform error messages ("invalid credentials") and similar timing.
6. Reset/verification tokens: random, single-use, short expiry, stored hashed, invalidate existing sessions after use.
7. Roles and privileges come from server-side data (a roles table, `app_metadata`), never from client-editable fields (for Supabase: not `user_metadata`).
8. Webhooks: verify the provider's signature over the raw body; reject stale timestamps; make handlers idempotent.
9. Admin and sensitive actions: re-authenticate or require MFA where the provider supports it.
10. Compare secrets (API keys, webhook signatures, cron tokens, reset codes) in **constant time**: `crypto.timingSafeEqual` (equal-length buffers), Python `hmac.compare_digest`. Plain `===`/`==` leaks length and prefix through timing.
11. OAuth account linking: never auto-merge a social login into an existing account by email unless the provider asserts `email_verified: true` *and* you trust that provider for that domain; otherwise an attacker registers your victim's email at a lax provider and takes over the account.

## Fail-closed patterns

```ts
// Never let verification failure fall through to "ok"
let user;
try {
  user = await verifyJwt(token, { algorithms: ['RS256'], audience: AUD, issuer: ISS });
} catch {
  return new Response('Unauthorized', { status: 401 });   // deny, don't continue
}
```
```python
# Password check: no TODOs, no skipping when a field is missing
user = db.get_user_by_email(email)
if not user or not argon2.verify(user.password_hash, password):   # one message for both cases
    raise HTTPException(401, "Invalid credentials")
```

## When an auth error blocks you

Do not add a bypass. Typical real causes: cookie not sent (CORS `credentials`, SameSite, cross-origin dev setup), token expired, wrong environment variable, missing RLS policy, wrong redirect URL. Diagnose the cause; if it can't be fixed safely, tell the user instead of disabling the check.
