# Backend-as-a-service and platform configuration

Lovable, Bolt, v0, and similar tools commonly generate a React front end that talks **directly to Supabase or Firebase from the browser**. In that architecture the database rules *are* the backend. The best-documented real incidents (a high-severity CVE across many Lovable-generated apps, and the Moltbook breach of about 1.5 million API tokens) were all "key is public by design, but the rules behind it were missing".

## Supabase

The `anon`/publishable key ships to every visitor. What protects data is **Row Level Security (RLS)** plus correct grants.

Checklist:
1. **RLS enabled on every table in an exposed schema** (`public` by default), including join tables, logs, and anything added later. A table with RLS off is readable and writable by anyone holding the public key.
2. **Policies per command, not `USING (true)`.** Separate SELECT/INSERT/UPDATE/DELETE; UPDATE needs both `USING` and `WITH CHECK`. Specify roles (`to authenticated`). `true` is acceptable only for deliberately public read-only data.
3. **Never base authorization on `user_metadata`** (users can edit it). Use `app_metadata` set server-side, or a roles table.
4. **`service_role`/secret key only in server code.** Using it in a request handler bypasses RLS, so you must add manual ownership checks there.
5. **`SECURITY DEFINER` functions** run with the owner's rights. Set `search_path`, validate inputs, check `auth.uid()` inside, and `REVOKE EXECUTE ... FROM public, anon` (Postgres grants EXECUTE to PUBLIC by default). Prefer `SECURITY INVOKER`.
6. **Views bypass RLS** unless created `WITH (security_invoker = true)` (Postgres 15+).
7. **Storage**: buckets private by default; add policies on `storage.objects`; do not rely on "unguessable" file names for private data; public buckets only for truly public assets.
8. **Edge functions** (`supabase/functions/*`, `[functions.*] verify_jwt` in `supabase/config.toml`): keep `verify_jwt = true` unless the function is a webhook that verifies its own signature. Remember the platform check only proves *a* valid JWT was sent, and **the public anon key is itself a valid JWT**, so any visitor passes it. Inside the function, call `auth.getUser()` with the caller's token, enforce ownership, validate input, and never echo secrets. The scanner inventories each function and flags `verify_jwt = false` without a signature check.
9. **Columns, not just rows**: see "Column-level privilege escalation" below. An UPDATE policy lets a user change *every column* of their own row, including `role`, `is_admin`, `plan`, and `credits`.
10. **Realtime/RPC/GraphQL**: the same rules apply; anything exposed through the REST layer is exposed.
11. **Filter injection**: PostgREST filters built by interpolating user input (`.or(`name.eq.${q}`)`) let callers append extra conditions. Use the typed helpers (`.eq()`, `.ilike()`) with bound values.
12. Turn off unused features, email-signup if not needed, and review the "Security Advisor" in the dashboard after each schema change.

Policy template (this protects rows; read the next section before you consider the table safe):
```sql
alter table public.notes enable row level security;

create policy notes_select_own on public.notes for select to authenticated
  using ((select auth.uid()) = user_id);
create policy notes_insert_own on public.notes for insert to authenticated
  with check ((select auth.uid()) = user_id);
create policy notes_update_own on public.notes for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy notes_delete_own on public.notes for delete to authenticated
  using ((select auth.uid()) = user_id);
```

### Column-level privilege escalation (the trap that survives correct RLS)

A policy such as `using (auth.uid() = id) with check (auth.uid() = id)` on `profiles` is correct for rows, yet a signed-in user can run `supabase.from('profiles').update({ role: 'admin', credits: 9999 }).eq('id', myId)` from the browser console and it will succeed. Pick one of:

```sql
-- 1) Best: keep privileged fields out of user-editable tables (e.g. public.billing / public.roles with no UPDATE policy; write them only from server code).

-- 2) Column-level privileges: remove blanket UPDATE, grant only the safe columns.
revoke update on public.profiles from authenticated;
grant  update (display_name, avatar_url) on public.profiles to authenticated;

-- 3) Trigger guard (works when you can't split the table).
create or replace function public.protect_profile_columns() returns trigger
language plpgsql set search_path = '' as $$
begin
  if current_user in ('authenticated', 'anon')
     and (new.role is distinct from old.role or new.plan is distinct from old.plan or new.credits is distinct from old.credits) then
    raise exception 'protected column';
  end if;
  return new;
end $$;
create trigger profiles_protect before update on public.profiles
  for each row execute function public.protect_profile_columns();
```
Check inserts too: an INSERT policy with `with check (auth.uid() = id)` lets a new user pick their own `role` at signup. Default it server-side (column default or trigger) and don't accept it from the client.

Audit queries (run against your own project):
```sql
-- tables without RLS
select schemaname, tablename from pg_tables where schemaname = 'public' and not rowsecurity;

-- policies that grant everything
select tablename, policyname, cmd, roles, qual, with_check
from pg_policies where schemaname = 'public'
  and (qual = 'true' or with_check = 'true');

-- security-definer functions callable by anon/authenticated
select p.oid::regprocedure as fn,
       has_function_privilege('anon', p.oid, 'EXECUTE')          as anon_can_run,
       has_function_privilege('authenticated', p.oid, 'EXECUTE') as authed_can_run
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.prosecdef;
```

## Firebase

- Never ship test-mode rules (`allow read, write: if true` or a date-limited version). Rules must tie access to `request.auth.uid` and to the document's owner.
- Apply the same discipline to **Storage rules** and Realtime Database rules (`".read": true` is public).
- Enable App Check for abuse resistance; Admin SDK and service-account JSON are server-only.
- Validate shape in rules (`request.resource.data` field checks) so clients can't write arbitrary fields such as `role`.

```
match /users/{uid}/{doc=**} {
  allow read, write: if request.auth != null && request.auth.uid == uid;
}
```

## Web security configuration (any stack)

- **Security headers**: `Content-Security-Policy` (start restrictive; avoid `unsafe-inline`/`unsafe-eval` where feasible), `X-Content-Type-Options: nosniff`, `frame-ancestors` (or `X-Frame-Options`), `Referrer-Policy`, `Strict-Transport-Security`, `Permissions-Policy`. Helmet (Express), `next.config` headers, `vercel.json`/`_headers` do this in a few lines.
- **CORS**: allow specific origins, not `*`; never combine a reflected/wildcard origin with credentials.
- **Cookies**: `HttpOnly`, `Secure`, `SameSite`.
- **Errors**: generic messages to clients, details to server logs; no stack traces, SQL, or secrets in responses. Debug mode off in production (`DEBUG=False`, Flask `debug=False`, no dev servers in prod).
- **Exposed surfaces**: disable GraphQL introspection and public OpenAPI/Swagger docs in production unless intended; remove admin consoles, sample data, `/debug`, `/test`, and `.git`/`.env` exposure from deploy output; don't publish source maps with secrets.
- **Rate limiting** on auth, signup, search, file upload, and any endpoint that costs money (email, SMS, LLM, image generation).
- **Preview deployments** are public by default on many hosts; protect them or keep them free of real data and production keys.
- **Public buckets and links** (S3, GCS, R2): check ACLs and listing; no private data behind "unlisted" URLs.
- **Logging and monitoring**: log auth events and access-control failures (without secrets or full PII); alert on spikes. Missing logging is a common low-severity finding and turns small incidents into long ones.
