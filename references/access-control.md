# Access control

The largest category in audits of deployed AI-built apps: about 64% of apps had at least one finding, and it was the biggest share of all vulnerabilities. Most were server-side (missing or partial authorization checks). Treat this file as the default review for any app with accounts or per-user data.

## Failure patterns to look for

1. **IDOR / BOLA**: CRUD endpoints keyed by id (often sequential) with no ownership check. `GET /api/records/42` returns it to anyone.
2. **Partial propagation**: auth middleware added to the newest router, while older handlers stay open. Compare coverage across *all* handlers, not just the file you are editing.
3. **UI-only authorization**: admin buttons hidden, role checked in the browser, but the endpoint behind it is open.
4. **Mass assignment**: `User.update(req.body)` or `...req.body` lets a caller set `role`, `isAdmin`, `plan`, `ownerId`, `emailVerified`.
5. **Client-supplied identity**: `userId` read from the body, query string, or a header instead of the verified session.
6. **Privileged client in request handlers**: Supabase `service_role`, Firebase Admin SDK, or a DB superuser connection bypasses row-level rules, and no manual check replaces them.
7. **Multi-tenant leaks**: queries missing `org_id`/`tenant_id`; caches or vector stores keyed without the tenant.
8. **Unprotected entry points other than routes**: Next.js server actions (`"use server"`), Supabase edge functions with JWT verification off, RPC/SQL functions, GraphQL resolvers, websocket handlers, cron and webhook endpoints, storage buckets.
9. **Admin by obscurity**: `/admin`, `/internal`, or a secret URL as the only protection.

## Procedure

1. **Inventory every entry point.** Build a table: entry | method | who may call | how identity is proven | authorization rule | object-ownership check. A blank cell is a finding. `scripts/scan.py` prints a seed inventory of routes and server actions with "auth evidence" yes/no; verify it by reading, since it is heuristic.
2. **Derive identity only from a verified session or token on the server.** Never from request data the caller controls.
3. **Deny by default.** Put one guard at the top (global middleware, router-level dependency, Next.js middleware plus per-handler check) that rejects everything except an explicit public allowlist. New routes then inherit protection instead of needing someone to remember it.
4. **Scope queries by owner inside the query.** `WHERE id = $1 AND owner_id = $2` beats "fetch then compare", which is easy to forget and racy. Return 404 (not 403) for other people's objects when existence is itself sensitive.
5. **Allowlist writable fields.** Parse input through a schema with explicit fields; never spread the raw body into an ORM call.
6. **Centralize role checks** in one function or policy so they can be reviewed and tested once.
7. **Propagate.** After fixing one handler, grep for its siblings (same table, same resource, same verb) and fix them in the same change.

## Patterns

Express, default-deny with an explicit public list:
```js
const PUBLIC = new Set(['GET /health', 'POST /auth/login', 'POST /auth/signup']);
app.use((req, res, next) => {
  if (PUBLIC.has(`${req.method} ${req.path}`)) return next();
  return requireUser(req, res, next);          // verifies session/JWT, sets req.user
});
```

Owner-scoped query (Prisma) and allowlisted update:
```ts
const Patch = z.object({ title: z.string().max(200).optional(), done: z.boolean().optional() }).strict();

// Next.js 15+: `params` is a Promise. Older versions pass a plain object.
export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser(req);                       // throws 401
  const data = Patch.parse(await req.json());                // throws 400, drops unknown fields
  const { count } = await db.todo.updateMany({
    where: { id, ownerId: user.id },                         // ownership inside the query
    data,
  });
  if (count === 0) return new Response('Not found', { status: 404 });
  return Response.json({ ok: true });
}
```

FastAPI, protection by dependency on the router (so new routes inherit it):
```python
router = APIRouter(prefix="/notes", dependencies=[Depends(current_user)])

@router.get("/{note_id}")
def get_note(note_id: int, user=Depends(current_user), db=Depends(get_db)):
    note = db.query(Note).filter(Note.id == note_id, Note.owner_id == user.id).first()
    if not note:
        raise HTTPException(404)
    return note
```

Next.js server action: it is a public POST endpoint. Check identity inside every exported action.
```ts
"use server";
export async function deleteProject(id: string) {
  const user = await requireUser();            // never assume the page that renders the button protects it
  await db.project.deleteMany({ where: { id, ownerId: user.id } });
}
```

Cron and internal endpoints (`/api/cron/*`, queue workers, "run now" URLs): they are public URLs. Require the platform's secret (for example a `CRON_SECRET` bearer token) and compare it in constant time (`crypto.timingSafeEqual`); never rely on the path being hard to guess.

WebSockets and server-sent events: authenticate during the upgrade/connection request (cookie or token), not just in a later "hello" message, and re-check authorization per message/subscription (a user subscribing to `room:123` must be a member of room 123). Channel names are not secrets.

Row-level rules in a BaaS: see `baas-config.md`. If the app uses Supabase from the browser, RLS *is* the authorization layer.

## Verify (automate when a test harness exists)

- **Two-user test**: create users A and B. As A, create an object. As B, try to read, update, delete it by id; expect 404/403 each time. Also try listing endpoints and search endpoints, which leak more often than detail endpoints.
- **Anonymous test**: call every non-public entry point with no credentials; expect 401.
- **Escalation test**: as a normal user, submit `{"role":"admin"}`, `{"ownerId":"<other id>"}`, `{"plan":"pro"}` to create/update endpoints; the fields must be ignored or rejected.
- **Coverage count**: protected handlers / total handlers. Anything under 100% needs a written reason per handler.
