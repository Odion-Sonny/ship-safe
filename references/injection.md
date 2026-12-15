# Injection and unsafe sinks

Second-largest category in audits (about half of apps affected). Injection appears about equally in frontend and backend code in vibe-coded apps, so check both. The principle: **untrusted data must never be interpreted as code, markup, a command, a query, a path, or a destination.** Untrusted includes request data, database content written by users, third-party API responses, file contents, URL fragments, and **LLM output**.

## SQL / NoSQL

- Always parameterize. Never build SQL with template strings, f-strings, `+`, or `.format()`.
- ORM escape hatches (`$queryRawUnsafe`, `.raw()`, `text(f"...")`, `sequelize.query` with interpolation) are SQL strings in disguise; use their bound-parameter forms.
- Identifiers (table/column/sort field) cannot be parameterized: map user input to an allowlist.
- NoSQL: reject objects where a string is expected (`{"$ne": null}` in a login body), or validate with a schema first.

```python
# bad
cur.execute(f"SELECT * FROM users WHERE email = '{email}'")
# good
cur.execute("SELECT * FROM users WHERE email = %s", (email,))
```
```ts
// bad:  db.query(`SELECT * FROM posts ORDER BY ${req.query.sort}`)
const SORTS = { new: 'created_at DESC', top: 'score DESC' } as const;
const order = SORTS[req.query.sort as keyof typeof SORTS] ?? SORTS.new;
const rows = await db.query(`SELECT * FROM posts ORDER BY ${order} LIMIT $1`, [limit]);
```

## Cross-site scripting (XSS)

- Frameworks escape by default. Danger is where you opt out: `dangerouslySetInnerHTML`, `v-html`, `{@html}`, `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `href={userUrl}`.
- Rendering Markdown or rich text: sanitize the resulting HTML with a maintained sanitizer (DOMPurify in the browser, `sanitize-html` on the server) with a tight allowlist. Disable raw HTML in the Markdown parser.
- Validate URL schemes before putting user data in `href`/`src`: allow `http:`/`https:`/`mailto:` only; reject `javascript:` and `data:`.
- Never put untrusted data in inline scripts or JSON blobs without escaping `<` (`\u003c`).
- Treat LLM output as untrusted HTML. A model can be steered into emitting `<img onerror=...>` through prompt injection.
- Add a Content-Security-Policy as defense in depth (see `baas-config.md`).

## Command injection

- Avoid shells. Use argument arrays: `subprocess.run([...], shell=False)`, `execFile('git', [..])`, never `exec(`git ${branch}`)` or `os.system(f"...")`.
- If a user value must be an argument, validate against an allowlist or strict pattern, and put `--` before it so it cannot become a flag.
- Never `eval`, `new Function`, `exec`, or `pickle.loads` on request data or model output. Use `yaml.safe_load`, `json.loads`.

## SSRF (server fetches a user-supplied URL)

Link previews, "import from URL", webhooks, image proxies, PDF/screenshot generators, and AI "browse this page" tools all fetch attacker-chosen URLs from inside your network.
- Allowlist hosts where you can. Otherwise: resolve DNS yourself, reject loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16` including the cloud metadata address, `fe80::/10`), private ranges (RFC 1918, `fc00::/7`), unspecified (`0.0.0.0`, `::`), IPv4-mapped IPv6 forms of all of these (`::ffff:169.254.169.254`), decimal/octal/hex IP spellings, and non-http(s) schemes; connect to the resolved IP; re-check on every redirect (or disable redirects); set short timeouts and size caps.

## Path traversal and file handling

- Never join user input into a path. Generate your own storage names (UUIDs); keep the original name as metadata only.
- If a path is unavoidable: resolve it, then assert the resolved path starts with the intended base directory.
- **SVG is active content**: an uploaded `.svg` can carry `<script>` and event handlers and runs as XSS when opened directly from your origin. Reject SVG, sanitize it server-side, or serve it as a download / from a separate cookieless origin. The same goes for HTML and XML uploads.
- Uploads: check type by content not extension, cap size, store outside the web root or in a private bucket, serve with `Content-Disposition: attachment` or from a separate origin, never execute.

## PostgREST / Supabase filter injection

`supabase.from('t').select().or(`name.eq.${q},owner.eq.${me}`)` builds a filter *language* string. A value containing `,` or `.` lets the caller add clauses (for example `x,id.neq.0`) and widen what is returned. Use the typed builders with bound values (`.eq('name', q)`, `.ilike('name', `%${escaped}%`)`), and validate/escape the value if you must build an `.or()` string.

## Other sinks

- **Open redirect**: `res.redirect(req.query.next)` - allow only relative paths or an allowlist.
- **Template injection**: never render user input as a template (`render_template_string(user_input)`).
- **Regex DoS**: avoid user-controlled patterns; bound input length.
- **Header/CRLF injection**: don't place raw user input in headers; frameworks usually block newlines, custom code may not.
- **Deserialization**: no pickle/Marshal/Java native deserialization of untrusted data.
- **Log injection**: strip newlines from user data in logs; never log secrets or full tokens.

## Validate at the boundary

Use one schema library per stack (zod/valibot/joi in JS, pydantic in Python) at every entry point: types, lengths, enums, `.strict()` to reject unknown keys. Validation does not replace escaping/parameterization; it narrows what can arrive.
