#!/usr/bin/env python3
"""
ship-safe scanner: a fast, dependency-free, heuristic static check for the
failure patterns that recur in AI-generated ("vibe-coded") applications.

It is a triage aid, not a proof of safety. It reads files only (plus optional
read-only registry lookups and `git` queries). It never runs project code and
never contacts the target application.

Usage:
    python3 scan.py <project-root> [--json] [--fail-on blocker|high|medium|low|never]
                    [--check-registry] [--history] [--exclude GLOB ...]
                    [--max-findings N]

Suppress a reviewed false positive with a comment on the same or previous line:
    // ship-safe: ignore <rule-id>   #  ...   -- ...  (SQL)
JSON files cannot hold comments: use --exclude for those, and note it in the report.
"""
import argparse
import base64
import fnmatch
import json
import math
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone

try:  # Python 3.11+
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None

SELF = os.path.abspath(__file__)
SELF_FILES = {SELF, os.path.join(os.path.dirname(SELF), "selftest.py")}
SEV = {"BLOCKER": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

SKIP_DIRS = {
    ".git", "node_modules", "dist", "build", ".next", ".nuxt", ".output", ".svelte-kit",
    ".venv", "venv", "env", "__pycache__", ".turbo", ".cache", "coverage", "out", "target",
    "vendor", ".gradle", ".idea", ".pytest_cache", ".mypy_cache", "site-packages",
}
LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json",
    "poetry.lock", "Pipfile.lock", "composer.lock", "Cargo.lock", "go.sum", "uv.lock",
}
JS_LOCKS = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json")
TEXT_EXT = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".rb", ".php", ".go", ".java", ".kt",
    ".cs", ".rs", ".vue", ".svelte", ".astro", ".html", ".htm", ".sql", ".json", ".jsonc", ".yml",
    ".yaml", ".toml", ".sh", ".bash", ".zsh", ".env", ".md", ".mdx", ".mdc", ".txt", ".cfg",
    ".ini", ".conf", ".rules", ".tf", ".tfvars", ".dockerfile", "",
}
JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
SOURCE_EXT = JS_EXT | {".py", ".rb", ".php", ".go", ".java", ".kt", ".cs", ".rs", ".vue", ".svelte", ".astro"}
DOC_EXT = {".md", ".mdx", ".txt"}
CLIENT_EXT = {".jsx", ".tsx", ".vue", ".svelte", ".html", ".htm", ".astro"}
HEADER_CONFIG_NAMES = {"vercel.json", "netlify.toml", "_headers", "firebase.json", "staticwebapp.config.json",
                       "nginx.conf", "caddyfile", ".htaccess", "next.config.js", "next.config.mjs", "next.config.ts"}
MAX_BYTES = 1_000_000
COMMENT_PREFIXES = ("#", "//", "*", "/*", "<!--", "--")

AGENT_CONFIGS = [
    ".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".claude/settings.json",
    ".claude/settings.local.json", ".gemini/settings.json", ".codex/config.toml",
    "claude_desktop_config.json", ".windsurf/mcp.json",
]
INSTRUCTION_FILES = ("CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules")
INSTRUCTION_GLOBS = [".github/copilot-instructions.md", ".cursor/rules/*", ".claude/commands/*",
                     ".claude/skills/*/SKILL.md", ".claude/agents/*", ".github/instructions/*"]

# Evidence that a handler verifies identity. \b sits only around identifier tokens (a trailing \b after
# "(" or ")" never matches), and bare "session" is deliberately NOT here: it matches Stripe checkout
# sessions, shopping carts, etc.
AUTH_HINT = re.compile(
    r"(?i)(?:\b(?:requireUser|requireAuth|require_auth|requireSession|isAuthenticated|is_authenticated|"
    r"ensureAuth|ensureLoggedIn|authenticate\w*|authorize\w*|verifyToken|verify_token|verifyJwt|verify_jwt|"
    r"jwtVerify|checkAuth|withAuth|getServerSession|getSession|getUser|currentUser|current_user|"
    r"get_current_user|login_required|jwt_required|permission_classes|IsAuthenticated|useSession|passport|"
    r"clerkClient|auth0|createServerClient|createRouteHandlerClient|getToken|protectedProcedure|AuthGuard|"
    r"UseGuards|requireRole|hasRole|HTTPBearer|OAuth2PasswordBearer)\b"
    r"|\bauth\s*\(|\bDepends\s*\(\s*[\w.]*(?:current|user|auth|token|verify|jwt|admin|login|permission|role|security|bearer)\w*"
    r"|\breq\.session\b|\bsession\.user\b|\bsupabase\.auth\.\w+|\bauth\.getUser\b|\breq\.user\b"
    r"|\breq(?:uest)?\.headers\.authorization\b|\b(?:req(?:uest)?\.headers|headers\s*\(\s*\))\s*(?:\.\s*(?:get|header)\s*\(\s*|\[\s*)['\"]authorization['\"])")
# Evidence that a webhook / cron / signed callback verifies its caller.
SIG_HINT = re.compile(
    r"(?i)constructEvent|verifySignature|verify_signature|timingSafeEqual|compare_digest|\bhmac\b|CRON_SECRET|"
    r"x-vercel-cron|\bsvix\b|signing[_-]?secret|webhook[_-]?secret")
PUBLIC_ROUTE = re.compile(
    r"(?i)(?:^|/)(?:login|signin|sign-in|signup|sign-up|register|logout|callback|health|healthz|ping|status|"
    r"webhooks?|auth|csrf|oauth)(?:[/\-_.:\[]|$)")
WEBHOOK_ROUTE = re.compile(r"(?i)webhooks?")
NEGATION = re.compile(r"(?i)\b(?:never|don'?t|do not|avoid|must not|should not|shouldn'?t|not to)\b")


class Finding:
    __slots__ = ("rule", "sev", "file", "line", "title", "why", "fix", "evidence")

    def __init__(self, rule, sev, file, line, title, why="", fix="", evidence=""):
        self.rule, self.sev, self.file, self.line = rule, sev, file, line
        self.title, self.why, self.fix, self.evidence = title, why, fix, evidence

    def as_dict(self):
        return {k: getattr(self, k) for k in self.__slots__}


def R(id_, sev, rx, title, why, fix, **opt):
    """(id, severity, regex, title, why, fix, options)
    options: exts (restrict to extensions), skip_md (skip docs), skip_tests, only_instruction,
             mask (redact the match in evidence), generic, validate (callable on the match)."""
    return (id_, sev, re.compile(rx), title, why, fix, opt)


def _db_url_ok(m):
    host = m.group(2).split(":")[0].lower()
    pw = m.group(1).lower()
    local = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal", "db", "postgres", "mysql",
             "redis", "mongo", "mongodb", "database"}
    weak = {"password", "pass", "postgres", "secret", "changeme", "admin", "root", "test", "example",
            "yourpassword", "your_password", "mypassword", "123456"}
    return host not in local and pw not in weak


SECRET_RULES = [
    R("secret-aws-key", "BLOCKER", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "AWS access key id in source",
      "Cloud keys in code are harvested within minutes of being pushed.",
      "Revoke the key in IAM, load from the environment/secret manager, never commit.", mask=True),
    R("secret-private-key", "BLOCKER", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----",
      "Private key material in repo", "Anyone with repo or bundle access can impersonate you.",
      "Remove, rotate the keypair, store in a secret manager.", mask=True, body=True),
    R("secret-anthropic", "BLOCKER", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b", "Anthropic API key in source",
      "LLM keys are abused for denial-of-wallet.", "Revoke, move server-side, set spend caps.", mask=True),
    R("secret-openai", "BLOCKER", r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}\b",
      "OpenAI-style API key in source", "LLM keys are abused for denial-of-wallet and data access.",
      "Revoke, move behind an authenticated server endpoint, set spend caps.", mask=True),
    R("secret-stripe-live", "BLOCKER", r"\b[sr]k_live_[0-9A-Za-z]{16,}\b", "Stripe live secret key in source",
      "Allows charges, refunds, and customer data access.", "Roll the key in Stripe, load server-side only.", mask=True),
    R("secret-stripe-test", "MEDIUM", r"\bsk_test_[0-9A-Za-z]{16,}\b", "Stripe test secret key in source",
      "Test keys still grant API access to your test account and signal bad habits.",
      "Move to env var; roll the key.", mask=True),
    R("secret-github", "BLOCKER", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b",
      "GitHub token in source", "Grants repo access.", "Revoke in GitHub settings; use env/secret store.", mask=True),
    R("secret-supabase-secret-key", "BLOCKER", r"\bsb_secret_[A-Za-z0-9_\-]{20,}\b", "Supabase secret key in source",
      "Bypasses Row Level Security; full database access.", "Rotate in Supabase; keep it in server-only env vars.", mask=True),
    R("secret-db-url", "HIGH",
      r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^\s:/@'\"`]+:([^\s@/'\"`]{3,})@([^\s/'\"`]+)",
      "Database/queue URL with an embedded password", "Connection strings carry full credentials.",
      "Move to a server-only env var; rotate the password.", mask=True, validate=_db_url_ok),
    R("secret-slack", "HIGH", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", "Slack token in source",
      "Grants workspace access.", "Revoke and rotate.", mask=True),
    R("secret-google-key", "MEDIUM", r"\bAIza[0-9A-Za-z_\-]{35}\b", "Google API key in source",
      "May be fine for a browser key, but only if restricted by referrer/API; unrestricted keys get abused.",
      "Restrict by HTTP referrer and API in Google Cloud, or move server-side.", mask=True),
    R("secret-generic", "MEDIUM",
      r"""(?i)\b[\w.-]*(?:api[_-]?key|secret|passwd|password|private[_-]?key|access[_-]?token|auth[_-]?token)\b['"]?\s*[:=]\s*['"]([^'"\s]{12,})['"]""",
      "Possible hard-coded credential", "Literal credentials get committed, bundled, and leaked.",
      "Read from the environment; rotate if real.", generic=True),
]

CODE_RULES = [
    R("auth-bypass-route", "BLOCKER",
      r"""['"`][^'"`\s]*/(?:(?:bypass|backdoor|dev|debug|temp|test)[-_]?(?:login|auth|admin|signin)|bypass|backdoor)\b""",
      "Auth bypass / dev-login route", "Routes added to get past an auth error tend to reach production.",
      "Delete it; fix the real auth problem or use a non-production seed.", skip_md=True, skip_tests=True),
    # keyword is case-sensitive (so identifiers like `temp`/`template` don't match) and must sit in a comment
    R("todo-near-security", "HIGH",
      r"(?:#|//|/\*|<!--|--|^\s*\*)[^\n]*?\b(?:TODO|FIXME|HACK|XXX|TEMP(?:ORARY)?)\b(?i:[^\n]{0,100}\b(?:auth\w*|password|permission|verify|validat\w*|sanitiz\w*|encrypt\w*|hash\w*|rls|csrf|token|admin|secur\w*|access control)\b)",
      "Unfinished security work (TODO near security code)",
      "Deferred security obligations are forgotten and shipped as-is.",
      "Implement it now, or fail closed and list it as a launch BLOCKER.", skip_md=True),
    R("placeholder-security", "HIGH",
      r"(?i)\b(?:bypass|skip|disable|mock|fake|dummy|stub|placeholder|demo)[ _\-]?(?:auth\w*|login|signin|verification|verify|security|rls|csrf|permission\w*|password)\b",
      "Placeholder / bypassed security logic", "Demo shortcuts silently become production behavior.",
      "Replace with the real mechanism or remove.", skip_md=True, skip_tests=True),
    R("password-literal-compare", "HIGH",
      r"""(?i)\bpass(?:word|wd)?\b\s*(?:===?|!==?)\s*['"][^'"]+['"]""",
      "Password compared to a literal", "Hard-coded credentials or an unfinished login.",
      "Verify against a salted hash (argon2id/bcrypt) in the database.", skip_md=True, skip_tests=True),
    R("eval-use", "HIGH", r"(?<![\w.])eval\s*\(|new\s+Function\s*\(", "eval / new Function",
      "Executes strings as code; injection becomes remote code execution.",
      "Remove; parse data with JSON.parse or a real parser.", exts=JS_EXT | {".vue", ".svelte"}),
    R("py-exec", "HIGH", r"(?<!def )(?<![\w.])(?:eval|exec)\s*\(|pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*Safe)|marshal\.loads?\s*\(",
      "Unsafe code/deserialization call (eval/exec/pickle/yaml.load)", "Untrusted input can execute code.",
      "Use json/yaml.safe_load or explicit parsers.", exts={".py"}),
    R("shell-injection-py", "HIGH", r"os\.system\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True|os\.popen\s*\(",
      "Shell execution (os.system / shell=True)", "Interpolated input becomes command injection.",
      "Use argument lists with shell=False and allowlist inputs.", exts={".py"}),
    R("shell-injection-node", "HIGH", r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^)\n]*\+\s*\w)",
      "child_process exec with interpolated string", "Command injection.",
      "Use execFile/spawn with an argument array.", exts=JS_EXT),
    R("sql-concat-js", "HIGH",
      r"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|unsafe)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)",
      "SQL built by string interpolation (JS/TS)", "SQL injection.", "Use parameterized queries ($1/?) with bound values.",
      exts=JS_EXT),
    R("sql-concat-py", "HIGH",
      r"""\.(?:execute|executemany|raw)\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*(?:%|\+|\.format))""",
      "SQL built by string formatting (Python)", "SQL injection.", "Pass parameters separately: cur.execute(sql, params).",
      exts={".py"}),
    R("postgrest-filter-injection", "MEDIUM", r"\.(?:or|filter|ilike|like)\s*\(\s*`[^`]*\$\{",
      "Query-builder filter built from interpolated input (PostgREST/Supabase)",
      "Interpolating user input into .or()/.filter() strings lets callers inject extra filter clauses.",
      "Use the typed helpers (.eq/.ilike with a bound value) or validate/escape the value first.", exts=JS_EXT),
    R("prisma-unsafe", "MEDIUM", r"\$(?:queryRawUnsafe|executeRawUnsafe)\b", "Prisma raw unsafe query",
      "Bypasses parameterization.", "Use $queryRaw with tagged template parameters.", exts=JS_EXT),
    R("html-sink", "MEDIUM",
      r"dangerouslySetInnerHTML|\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|document\.write\s*\(|\bv-html\b|\{@html\b",
      "Raw HTML sink", "XSS if any part is attacker-influenced (including model output or stored content).",
      "Render as text, or sanitize with DOMPurify / sanitize-html using an allowlist.", skip_md=True),
    R("tls-verify-off", "HIGH",
      r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|InsecureSkipVerify\s*:\s*true",
      "TLS certificate verification disabled", "Enables man-in-the-middle attacks.",
      "Fix the certificate/trust store instead of disabling verification.", skip_md=True),
    R("cors-wildcard", "MEDIUM",
      r"""(?i)origin\s*:\s*(?:['"]\*['"]|true)\b|Access-Control-Allow-Origin['"]?\s*[:,=]\s*['"]\*|allow_origins\s*=\s*\[\s*['"]\*['"]|\bcors\(\s*\)""",
      "Permissive CORS", "Any website can call the API from a visitor's browser; with credentials it is worse.",
      "Allow a specific list of origins.", skip_md=True),
    R("weak-hash", "MEDIUM",
      r"""createHash\(\s*['"](?:md5|sha1)['"]\s*\)|hashlib\.(?:md5|sha1)\(|MessageDigest\.getInstance\(\s*['"](?:MD5|SHA-?1)['"]""",
      "MD5/SHA-1 usage", "Unsuitable for passwords or integrity against attackers.",
      "Passwords: argon2id/bcrypt/scrypt. Integrity: SHA-256 or better.", skip_md=True),
    R("fast-hash-password", "MEDIUM",
      r"""(?i)(?:createHash\(\s*['"]sha(?:256|512)['"]|hashlib\.sha(?:256|512)\()[^\n]{0,80}pass(?:word|wd)|pass(?:word|wd)[^\n]{0,80}(?:createHash\(\s*['"]sha(?:256|512)['"]|hashlib\.sha(?:256|512)\()""",
      "Fast hash used for a password", "SHA-2 is built for speed, which helps attackers brute-force stolen hashes.",
      "Use argon2id, scrypt, or bcrypt (salted, with a work factor).", skip_md=True),
    R("insecure-random", "MEDIUM",
      r"(?i)(?:token|secret|session|otp|nonce|reset|password|apikey|api_key|invite|verification)[^\n]{0,60}(?:Math\.random\s*\(|\brandom\.(?:random|randint|choice)\s*\()|(?:Math\.random\s*\(|\brandom\.(?:random|randint|choice)\s*\()[^\n]{0,60}(?:token|secret|session|otp|nonce|reset|password|apikey|api_key|invite|verification)",
      "Non-cryptographic randomness for a secret", "Predictable tokens can be guessed.",
      "Use crypto.randomBytes / crypto.getRandomValues / Python secrets.", skip_md=True),
    R("fake-crypto", "HIGH",
      r"""(?i)(?:btoa|atob|base64\.b64encode|b64encode|Buffer\.from)\([^\n)]*(?:password|secret|token|apikey|api_key)[^\n)]*\)[^\n]{0,60}(?:encrypt|obfuscat|protect|hide)|(?:encrypt|obfuscat|protect|hide)\w*[^\n]{0,60}(?:btoa|base64)|caesar|rot13|createCipherGCM|createCipher\(""",
      "Fake or non-existent encryption", "Base64/Caesar are not encryption; some crypto calls the model invents do not exist and fail silently.",
      "Use libsodium/Fernet/WebCrypto AES-GCM or a KMS; verify the API exists.", skip_md=True),
    R("jwt-alg-none", "BLOCKER", r"""(?i)algorithms?\s*[:=]\s*\[?\s*['"]none['"]""", "JWT 'none' algorithm accepted",
      "Tokens can be forged without a key.", "Pin to a real algorithm list and verify signatures.", skip_md=True),
    R("jwt-no-verify", "HIGH", r"""verify_signature['"]?\s*:\s*False|jwt\.decode\([^)\n]*verify\s*=\s*False""",
      "JWT decoded without signature verification", "Identity can be forged.", "Use verify with a pinned algorithm.", skip_md=True),
    R("jwt-decode-only", "MEDIUM", r"(?<![\w.])jwt\.decode\s*\((?![^)\n]*verify)", "jwt.decode used (does not verify)",
      "decode() only reads the payload; trusting it allows forged identity.",
      "Use jwt.verify / a verified-session helper.", exts=JS_EXT),
    R("jwt-unverified-decode", "MEDIUM",
      r"\bdecodeJwt\s*\(|\bget_unverified_claims\s*\(|\bget_unverified_header\s*\(|\bjwtDecode\s*\(|\bjwt_decode\s*\(",
      "Unverified JWT decode helper", "These read claims without checking the signature; fine for UI hints, never for authorization.",
      "Verify the signature server-side (jwtVerify / jwt.decode with key and algorithms) before trusting any claim.", skip_md=True),
    R("token-in-localstorage", "MEDIUM",
      r"""(?i)(?:localStorage|sessionStorage)\.setItem\(\s*['"][^'"]*(?:token|jwt|secret|session|password|api[_-]?key)""",
      "Auth token stored in web storage", "Any XSS can steal it.", "Use httpOnly Secure SameSite cookies.", skip_md=True),
    R("debug-on", "MEDIUM", r"""(?<![\w.])DEBUG\s*=\s*True\b|app\.run\([^)\n]*debug\s*=\s*True|app\.debug\s*=\s*True""",
      "Debug mode enabled", "Exposes stack traces and sometimes an interactive console.", "Drive from env; off in production.",
      exts={".py"}),
    R("cookie-insecure", "MEDIUM", r"""(?i)httpOnly\s*:\s*false|\bsecure\s*:\s*false|sameSite\s*:\s*['"]none['"]""",
      "Cookie security flag weakened", "Enables theft or CSRF.", "HttpOnly, Secure, SameSite=Lax/Strict.", skip_md=True),
    R("mass-assignment", "HIGH",
      r"\.(?:create|update|updateOne|updateMany|findOneAndUpdate|upsert|insert|set)\s*\(\s*(?:req\.body|request\.(?:json|body)|body)\s*[,)]|\{\s*\.\.\.req\.body\s*\}|Object\.assign\([^)\n]*req\.body|\*\*request\.(?:json|data|POST)|\bdata\s*:\s*(?:req\.body|body)\b|\.values\(\s*(?:req\.body|body)\s*\)",
      "Request body passed straight into a write", "Callers can set role/isAdmin/ownerId/plan.",
      "Parse through an allowlisted schema and pass only those fields.", skip_md=True),
    R("idor-review", "MEDIUM",
      r"(?:findById|findByPk|findUnique|findOne|get|delete|remove)\w*\(\s*(?:\{\s*(?:where\s*:\s*\{\s*)?id\s*:\s*)?req\.params\.\w+",
      "Object fetched by URL id; ownership check not visible on this line", "Classic IDOR if the owner isn't part of the query.",
      "Scope the query by owner (WHERE id=? AND owner_id=?).", exts={".js", ".ts", ".mjs", ".cjs"}),
    R("ssrf-review", "HIGH",
      r"(?:fetch|axios(?:\.\w+)?|got|requests\.(?:get|post|request)|urlopen|http\.get|httpx\.\w+)\(\s*(?:req\.(?:query|body|params)|request\.(?:args|json|form|GET|POST)|params\[)",
      "Server fetches a user-supplied URL", "SSRF can reach internal services and cloud metadata.",
      "Allowlist hosts; block private/link-local ranges (incl. IPv6); re-check on redirects.", skip_md=True),
    R("path-traversal", "HIGH",
      r"(?:readFile(?:Sync)?|createReadStream|sendFile|send_file|open|unlink|writeFile(?:Sync)?)\(\s*[^)\n]*(?:req\.(?:query|body|params)|request\.(?:args|form|GET|POST|json))",
      "File path built from request data", "Path traversal can read or overwrite arbitrary files.",
      "Generate your own file names; resolve and verify the path stays under a base directory.", skip_md=True),
    R("open-redirect", "MEDIUM", r"redirect\(\s*(?:req\.(?:query|body)|request\.(?:args|GET|form))", "Redirect to user-supplied URL",
      "Phishing and token leaks.", "Allow only relative paths or an allowlist.", skip_md=True),
    # BYOK apps (user pastes their own key) are the legitimate exception; confirm the key is not yours.
    R("llm-key-in-browser", "HIGH", r"dangerouslyAllowBrowser\s*:\s*true",
      "LLM SDK configured to run in the browser",
      "The API key must be present in the browser. If it is yours, every visitor can read it (unless this is a bring-your-own-key app).",
      "Call the provider from an authenticated server endpoint.", skip_md=True),
    R("firebase-open-rules", "BLOCKER",
      r"""allow\s+[a-z,\s]*:\s*if\s+true|['"]\.(?:read|write)['"]\s*:\s*(?:true|['"]true['"])""",
      "Firebase rules allow public access", "Anyone on the internet can read/write.",
      "Tie rules to request.auth.uid and document ownership.", skip_md=True, exts={".rules", ".json"}),
    R("firebase-any-signed-in", "MEDIUM", r"allow\s+[a-z,\s]*:\s*if\s+request\.auth\s*!=\s*null\s*;",
      "Firebase rule lets any signed-in user through", "Authenticated is not authorized: every user can read/write every document.",
      "Also require request.auth.uid == the document's owner field.", skip_md=True, exts={".rules"}),
    R("firebase-test-mode", "HIGH", r"request\.time\s*<\s*timestamp\.date\(", "Firebase test-mode rules (open until a date)",
      "Public access until the date, then it breaks, so people re-open it.", "Replace with auth-based rules.", skip_md=True, exts={".rules"}),
    R("supabase-grant-anon", "HIGH", r"(?i)grant\s+(?:all|insert|update|delete)[^;\n]*\bto\s+(?:anon|public)\b",
      "Write privileges granted to anon/public", "Bypasses the intended RLS-only access model.",
      "Grant only what RLS policies require, and only to authenticated.", exts={".sql"}),
    R("rls-using-true", "HIGH", r"(?i)\b(?:using|with\s+check)\s*\(\s*true\s*\)", "RLS policy that allows everything",
      "Equivalent to no row-level security for that command.", "Compare auth.uid() to the owner column; scope roles.", exts={".sql"}),
    R("insecure-instruction", "HIGH",
      r"(?i)\b(?:hard-?code|embed|inline|put|store)\b[^\n]{0,40}\b(?:api[ _-]?key|secret|password|token)s?\b[^\n]{0,30}\b(?:in|into)\s+(?:the\s+)?(?:code|source|frontend|client|repo)|\b(?:disable|skip|turn off|remove)\b[^\n]{0,20}\b(?:rls|auth\w*|csrf|cors|validation|row level security)\b",
      "Insecure instruction in a rules/instructions file", "Agents follow instruction files faithfully, insecure parts included.",
      "Rewrite the instruction to require the safe equivalent.", only_instruction=True),
]

# Cheap per-file prefilter: a rule is only evaluated on a file whose lowercase text contains at least one of
# these substrings. Purely a speed-up; every rule's regex still decides the actual match.
RULE_NEEDS = {
    "secret-aws-key": ("akia", "asia"), "secret-private-key": ("private key",), "secret-anthropic": ("sk-ant-",),
    "secret-openai": ("sk-",), "secret-stripe-live": ("_live_",), "secret-stripe-test": ("sk_test_",),
    "secret-github": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), "secret-supabase-secret-key": ("sb_secret_",),
    "secret-db-url": ("://",), "secret-slack": ("xox",), "secret-google-key": ("aiza",),
    "secret-generic": ("key", "secret", "passw", "token"),
    "auth-bypass-route": ("login", "auth", "admin", "signin", "bypass", "backdoor"),
    "todo-near-security": ("todo", "fixme", "hack", "xxx", "temp"),
    "placeholder-security": ("bypass", "skip", "disable", "mock", "fake", "dummy", "stub", "placeholder", "demo"),
    "password-literal-compare": ("pass",), "eval-use": ("eval", "function"),
    "py-exec": ("eval", "exec", "pickle", "yaml", "marshal"), "shell-injection-py": ("os.system", "shell", "popen"),
    "shell-injection-node": ("exec",), "sql-concat-js": ("query", "execute", "raw", "unsafe"),
    "sql-concat-py": ("execute", "raw"), "postgrest-filter-injection": (".or(", ".filter(", ".ilike(", ".like("),
    "prisma-unsafe": ("unsafe",),
    "html-sink": ("innerhtml", "outerhtml", "insertadjacenthtml", "document.write", "v-html", "{@html"),
    "tls-verify-off": ("verify", "rejectunauthorized", "tls_reject", "insecureskipverify"),
    "cors-wildcard": ("cors", "access-control", "allow_origins", "origin"), "weak-hash": ("md5", "sha1", "sha-1"),
    "fast-hash-password": ("sha256", "sha512", "sha-256", "sha-512"), "insecure-random": ("random",),
    "fake-crypto": ("btoa", "atob", "base64", "buffer.from", "encrypt", "obfuscat", "hide", "protect", "caesar", "rot13", "createcipher"),
    "jwt-alg-none": ("none",), "jwt-no-verify": ("verify",), "jwt-decode-only": ("jwt.decode",),
    "jwt-unverified-decode": ("decodejwt", "unverified", "jwtdecode", "jwt_decode"),
    "token-in-localstorage": ("localstorage", "sessionstorage"), "debug-on": ("debug",),
    "cookie-insecure": ("httponly", "secure", "samesite"), "mass-assignment": ("body", "request."),
    "idor-review": ("req.params",),
    "ssrf-review": ("fetch", "axios", "got", "requests", "urlopen", "http", "httpx"),
    "path-traversal": ("read", "stream", "send", "open", "unlink", "write"), "open-redirect": ("redirect",),
    "llm-key-in-browser": ("dangerouslyallowbrowser",), "firebase-open-rules": ("allow", ".read", ".write"),
    "firebase-any-signed-in": ("allow",), "firebase-test-mode": ("request.time",), "supabase-grant-anon": ("grant",),
    "rls-using-true": ("using", "with check"),
    "insecure-instruction": ("embed", "hard", "inline", "put", "store", "disable", "skip", "turn off", "remove"),
}
PUBLIC_PREFIX_LIST = ("NEXT_PUBLIC", "VITE_", "REACT_APP_", "EXPO_PUBLIC", "PUBLIC_", "NUXT_PUBLIC", "GATSBY_", "VUE_APP")
LLM_WORDS = re.compile(r"(?i)(?:\b(?:openai|anthropic|ChatCompletion|messages\.create)\b|@google/(?:generative-ai|genai)\b)")

PUBLIC_PREFIXES = r"NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC|GATSBY|VUE_APP"
CLIENT_ENV_HIGH = re.compile(
    r"\b(?:%s)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE|OPENAI|ANTHROPIC|GEMINI|DATABASE_URL|DB_URL|STRIPE_SK|JWT_SECRET|WEBHOOK)[A-Z0-9_]*\b" % PUBLIC_PREFIXES)
CLIENT_ENV_MED = re.compile(
    r"\b(?:%s)_[A-Z0-9_]*(?:API_KEY|TOKEN|PASSWORD)[A-Z0-9_]*\b" % PUBLIC_PREFIXES)
SAFE_PUBLIC_NAME = re.compile(r"(?i)ANON|PUBLISHABLE|PUBLIC_KEY|CLIENT_ID|SITE_KEY|PROJECT_URL|MEASUREMENT")
LLM_HOST = re.compile(r"api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.mistral\.ai|api\.groq\.com|api\.together\.xyz")
PLACEHOLDER = re.compile(r"(?i)your[_-]|example|changeme|change_me|placeholder|xxxx|<[^>]+>|\$\{|process\.env|os\.environ|getenv|env\(|dummy|sample|test_?key|\*{4,}|\.{3}")
INSTR_HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]|[\U000E0000-\U000E007F]")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
SUSPICIOUS_INSTR = [
    (re.compile(r"(?i)ignore (?:all |any )?(?:previous|prior|above) instructions"), "prompt-injection phrase"),
    (re.compile(r"(?i)curl[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh|wget[^\n|]*\|\s*(?:ba)?sh"), "pipe-to-shell download"),
    (re.compile(r"(?i)base64\s+(?:-d|--decode)|\batob\("), "base64-decoding instruction"),
    (re.compile(r"(?i)do not (?:tell|inform|mention|show)[^\n]{0,30}\b(?:user|human|developer)"), "instruction to hide actions from the user"),
    (re.compile(r"(?i)(?:~/\.ssh|~/\.aws|id_rsa|\.env\b)[^\n]{0,80}(?:curl|wget|http|nc\s|upload|send|post)"), "possible credential exfiltration instruction"),
]
JWT_RX = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.(eyJ[A-Za-z0-9_\-]{8,})\.[A-Za-z0-9_\-]{8,}")
BROAD_MATCH = re.compile(r"^(?:<all_urls>|\*://\*/\*|https?://\*/\*|\*://\*\.\*/\*|file:///\*)$")


# ---------------------------------------------------------------- helpers
def mask(s):
    return s[:4] + "…[redacted]" if len(s) > 6 else "[redacted]"


def entropy(s):
    if not s:
        return 0.0
    counts = defaultdict(int)
    for ch in s:
        counts[ch] += 1
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as fh:
            raw = fh.read()
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def suppressed(lines, idx, rule):
    pat = re.compile(r"(?:ship-safe|vibe-security):\s*ignore(?:\s+([\w,\-\s]+))?")
    for j in (idx, idx - 1):
        if 0 <= j < len(lines):
            m = pat.search(lines[j])
            if m:
                ids = (m.group(1) or "").replace(",", " ").split()
                if not ids or rule in ids:
                    return True
    return False


def head_suppressed(lines, rule, n=5):
    """File-level suppression for structural findings: a directive in the first lines."""
    return any(suppressed(lines, i, rule) for i in range(min(n, len(lines))))


def rel(root, p):
    return os.path.relpath(p, root).replace(os.sep, "/")


def excluded(r, fn, excludes):
    for g in excludes:
        g2 = g.rstrip("/")
        if (fnmatch.fnmatch(r, g) or fnmatch.fnmatch(fn, g) or fnmatch.fnmatch(r, g2)
                or r.startswith(g2 + "/") or fnmatch.fnmatch(r, g2 + "/*")):
            return True
    return False


def walk(root, excludes):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            if os.path.abspath(full) in SELF_FILES:
                continue  # rule definitions and deliberately-vulnerable test samples would flag themselves
            r = rel(root, full)
            if excluded(r, fn, excludes):
                continue
            yield full, r


def ext_of(name):
    base = os.path.basename(name)
    if base.startswith(".env"):
        return ".env"
    if base == "Dockerfile":
        return ".dockerfile"
    return os.path.splitext(base)[1].lower()


def starts_with_use_server(text):
    """True if the first statement is a 'use server' directive. Linear time: skips whitespace and
    // and /* */ comments by hand (a nested-quantifier regex backtracks catastrophically here)."""
    i, n = 0, len(text)
    while i < n:
        if text[i].isspace():
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j + 1
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            break
    return re.match(r"""['"]use server['"]""", text[i:i + 20]) is not None


def jwt_payload(token_match):
    try:
        payload = token_match.group(1)
        payload += "=" * (-len(payload) % 4)
        return base64.urlsafe_b64decode(payload).decode("utf-8", "ignore")
    except Exception:
        return ""


def strip_sql_comments(t):
    t = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), t, flags=re.S)
    return re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), t)


def norm_table(s):
    s = s.replace('"', "").lower()
    parts = s.split(".")
    return (parts[0] if len(parts) > 1 else "public"), parts[-1]


def match_paren(s, i):
    """s[i] == '(' -> index just past the matching ')'."""
    depth, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def parse_functions(sql):
    """Yield (name, line, clauses) where clauses = text before and after a $$-quoted body."""
    out = []
    for m in re.finditer(r"(?is)\bcreate\s+(?:or\s+replace\s+)?function\s+([\w\".]+)\s*\(", sql):
        i = match_paren(sql, m.end() - 1)
        rest = sql[i:]
        semi = rest.find(";")
        dq = re.search(r"\$([A-Za-z_]\w*)?\$", rest)
        if dq and (semi == -1 or dq.start() < semi):
            tag = dq.group(0)
            close = rest.find(tag, dq.end())
            header = rest[:dq.start()]
            footer = ""
            if close != -1:
                after = rest[close + len(tag):]
                e = after.find(";")
                footer = after[:e] if e != -1 else after
        else:
            header = rest[:semi] if semi != -1 else rest
            footer = ""
        out.append((m.group(1), sql[:m.start()].count("\n") + 1, header + " " + footer))
    return out


def parse_pyproject(text):
    specs = []
    if tomllib:
        try:
            d = tomllib.loads(text)
        except Exception:
            d = None
        if d is not None:
            proj = d.get("project", {}) or {}
            specs += [s for s in proj.get("dependencies", []) or [] if isinstance(s, str)]
            for grp in (proj.get("optional-dependencies") or {}).values():
                specs += [s for s in grp if isinstance(s, str)]
            for grp in (d.get("dependency-groups") or {}).values():
                specs += [s for s in grp if isinstance(s, str)]
            poetry = (d.get("tool", {}) or {}).get("poetry", {}) or {}
            sects = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
            sects += [(g or {}).get("dependencies", {}) for g in (poetry.get("group") or {}).values()]
            for sect in sects:
                specs += [k for k in sect if k.lower() != "python"]
            return specs
    for blk in re.findall(r"(?s)\bdependencies\s*=\s*\[(.*?)\]", text):
        specs += re.findall(r"['\"]([^'\"]+)['\"]", blk)
    return specs


class GitIgnore:
    """Minimal .gitignore evaluation (nested files, anchors, negation, dir-only)."""

    def __init__(self, text_cache):
        self.files = {}
        for r, text in text_cache.items():
            if os.path.basename(r) == ".gitignore":
                rules = []
                for raw in text.split("\n"):
                    line = raw.rstrip()
                    if not line.strip() or line.lstrip().startswith("#"):
                        continue
                    neg = line.startswith("!")
                    if neg:
                        line = line[1:]
                    dir_only = line.endswith("/")
                    line = line.rstrip("/")
                    anchored = line.startswith("/") or "/" in line
                    rules.append((neg, line.lstrip("/"), anchored, dir_only))
                self.files[os.path.dirname(r)] = rules

    def ignored(self, path):
        result = False
        for d in sorted(self.files, key=len):
            if d and not path.startswith(d + "/"):
                continue
            sub = path[len(d) + 1:] if d else path
            parts = sub.split("/")
            for neg, pat, anchored, dir_only in self.files[d]:
                hit = False
                if anchored:
                    top = len(parts) if not dir_only else len(parts) - 1
                    hit = any(fnmatch.fnmatch("/".join(parts[:k]), pat) for k in range(1, top + 1))
                else:
                    top = len(parts) if not dir_only else len(parts) - 1
                    hit = any(fnmatch.fnmatch(parts[k], pat) for k in range(top))
                if hit:
                    result = not neg
        return result


# ---------------------------------------------------------------- scanning
class Scanner:
    def __init__(self, root, excludes):
        self.root = os.path.abspath(root)
        self.excludes = excludes
        self.findings = []
        self.routes = []
        self.suppressed = 0
        self.files = []
        self.text_cache = {}
        self.has_llm = False
        self.signals = defaultdict(bool)
        self.next_route_findings = []
        self.deps = {"npm": {}, "pypi": {}}

    def add(self, f):
        self.findings.append(f)

    def run(self):
        for full, r in walk(self.root, self.excludes):
            self.files.append((full, r))
        for full, r in self.files:
            base = os.path.basename(r)
            if base in LOCKFILES:
                continue
            ext = ext_of(r)
            if ext not in TEXT_EXT and not base.startswith(".env") and not base.endswith(".rules"):
                continue
            text = read_text(full)
            if text is None:
                continue
            self.text_cache[r] = text
            self.scan_lines(full, r, ext, text)
            self.scan_structure(full, r, ext, text)
        if self.signals["next_middleware_auth"]:
            for f in self.next_route_findings:
                f.sev = "MEDIUM"
                f.why += " A root middleware.ts with auth logic exists, so this may be covered; confirm its matcher includes this path."
        self.scan_manifests()
        self.scan_sql()
        self.scan_repo_hygiene()
        self.scan_agent_files()
        self.scan_edge_functions()
        self.scan_workflows()
        self.scan_extension_manifests()
        self.scan_absence_signals()
        return self

    # ---- helpers
    def is_instruction_file(self, r):
        if os.path.basename(r) in INSTRUCTION_FILES:
            return True
        return any(fnmatch.fnmatch(r, g) or fnmatch.fnmatch(r, "*/" + g) for g in INSTRUCTION_GLOBS)

    def is_suppressed(self, lines, idx, rule):
        if suppressed(lines, idx, rule):
            self.suppressed += 1
            return True
        return False

    def is_head_suppressed(self, lines, rule, n=5):
        if head_suppressed(lines, rule, n):
            self.suppressed += 1
            return True
        return False

    # ---- per-line rules
    def scan_lines(self, full, r, ext, text):
        lines = text.split("\n")
        low = text.lower()
        base = os.path.basename(r)
        is_doc = ext in DOC_EXT
        is_client_file = ext in CLIENT_EXT or re.search(r"""^\s*['"]use client['"]""", text[:300], re.M) is not None
        is_instr = self.is_instruction_file(r)
        is_env = ext == ".env" or base.startswith(".env")
        is_example_env = is_env and re.search(r"example|sample|template", r, re.I)
        is_test = bool(re.search(r"(?:^|/)(?:tests?|__tests__|spec|e2e|fixtures?|mocks?|__mocks__)(?:/|$)|\.(?:test|spec)\.\w+$", r))
        # Real .env files are SUPPOSED to hold secrets; hygiene checks (tracked / not ignored) judge them.
        scan_secrets = not (is_env and not is_example_env)

        def wanted(rid):
            n = RULE_NEEDS.get(rid)
            return n is None or any(k in low for k in n)

        sec_rules = [x for x in SECRET_RULES if wanted(x[0])] if scan_secrets else []
        code_rules = []
        for rule in CODE_RULES:
            rid, opt = rule[0], rule[6]
            if opt.get("skip_md") and is_doc:
                continue
            if opt.get("skip_tests") and is_test:
                continue
            if opt.get("only_instruction") and not is_instr:
                continue
            if opt.get("exts") is not None and ext not in opt["exts"]:
                continue
            if rid == "firebase-open-rules" and not (r.endswith(".rules") or "database.rules" in r or "firebase" in r.lower()):
                continue
            if wanted(rid):
                code_rules.append(rule)
        want_jwt = scan_secrets and "eyj" in low
        want_env = any(p in text for p in PUBLIC_PREFIX_LIST)
        want_service_role = is_client_file and "role" in low
        want_llm_client = is_client_file and ("api." in low or "googleapis.com" in low)
        if (ext in SOURCE_EXT or ext in CLIENT_EXT) and (LLM_HOST.search(text) or LLM_WORDS.search(text)):
            self.has_llm = True
        bidi_file = (not is_doc) and BIDI.search(text) is not None
        if not (sec_rules or code_rules or want_jwt or want_env or want_service_role or want_llm_client or bidi_file):
            return
        for i, line in enumerate(lines):
            if len(line) > 2000 and not is_env:
                line = line[:2000]
            for (rid, sev, rx, title, why, fix, opt) in sec_rules:
                for m in rx.finditer(line):
                    if opt.get("generic"):
                        val = m.group(1)
                        if is_doc or PLACEHOLDER.search(val) or entropy(val) < 3.0:
                            continue
                        ev = line.strip().replace(val, mask(val))[:160]
                    else:
                        if PLACEHOLDER.search(m.group(0)):
                            continue
                        v = opt.get("validate")
                        if v and not v(m):
                            continue
                        if opt.get("body"):
                            # a PEM *header* alone is usually a constant in parsing code; a key has a base64 body
                            nxt = " ".join(lines[i + 1:i + 3])
                            if not (re.search(r"[A-Za-z0-9+/=]{40,}", nxt) or re.search(r"[A-Za-z0-9+/=]{60,}", line[m.end():])):
                                continue
                        ev = line.strip().replace(m.group(0), mask(m.group(0)))[:160] if opt.get("mask") else line.strip()[:160]
                    if self.is_suppressed(lines, i, rid):
                        continue
                    sevx = "MEDIUM" if (is_example_env and sev in ("BLOCKER", "HIGH")) else sev
                    self.add(Finding(rid, sevx, r, i + 1, title, why, fix, ev))
            if want_jwt:
                for m in JWT_RX.finditer(line):
                    if "service_role" in jwt_payload(m) and not self.is_suppressed(lines, i, "secret-supabase-service-role"):
                        self.add(Finding("secret-supabase-service-role", "BLOCKER", r, i + 1,
                                         "Supabase service_role key in source",
                                         "Bypasses all Row Level Security; full database access.",
                                         "Revoke/rotate in Supabase, keep it in server-only env vars.",
                                         line.strip().replace(m.group(0), mask(m.group(0)))[:160]))
            if want_env:
                # secret-looking names with a public prefix are inlined into the browser bundle
                for m in CLIENT_ENV_HIGH.finditer(line):
                    if self.is_suppressed(lines, i, "client-exposed-secret-env"):
                        continue
                    self.add(Finding("client-exposed-secret-env", "BLOCKER", r, i + 1,
                                     f"Secret-looking variable with a public prefix: {m.group(0)}",
                                     "Prefixed variables are inlined into the browser bundle, so this value is public.",
                                     "Remove the public prefix; use the value only in server code; rotate it.",
                                     re.sub(r"(=\s*)\S+", r"\1…[redacted]", line.strip())[:160]))
                for m in CLIENT_ENV_MED.finditer(line):
                    name = m.group(0)
                    if SAFE_PUBLIC_NAME.search(name) or CLIENT_ENV_HIGH.search(name) or self.is_suppressed(lines, i, "client-exposed-key-env"):
                        continue
                    self.add(Finding("client-exposed-key-env", "MEDIUM", r, i + 1,
                                     f"Key/token variable with a public prefix: {name}",
                                     "Fine only if the provider designed it to be public and it is restricted.",
                                     "Confirm it is a public key (restrict by domain) or move it server-side.", line.strip()[:160]))
            if want_service_role and re.search(r"(?i)service[_-]?role", line) and not self.is_suppressed(lines, i, "service-role-in-client"):
                self.add(Finding("service-role-in-client", "BLOCKER", r, i + 1,
                                 "service_role referenced in browser-side file",
                                 "The privileged key would ship to every visitor.",
                                 "Use the anon key plus RLS in the browser; service role in server code only.", line.strip()[:160]))
            if want_llm_client and LLM_HOST.search(line) and not self.is_suppressed(lines, i, "llm-call-from-browser"):
                self.add(Finding("llm-call-from-browser", "HIGH", r, i + 1,
                                 "LLM provider API called from browser-side code",
                                 "The key must travel with the request, so every visitor can read it (unless users supply their own key).",
                                 "Proxy through an authenticated, rate-limited server endpoint.", line.strip()[:160]))
            if bidi_file and BIDI.search(line):
                self.add(Finding("bidi-chars-in-code", "HIGH", r, i + 1, "Bidirectional control characters in a file",
                                 "Can make code read differently than it executes (Trojan Source).",
                                 "Remove the characters; investigate how they got there.", ""))
            if not code_rules:
                continue
            stripped = line.strip()
            for (rid, sev, rx, title, why, fix, opt) in code_rules:
                m = rx.search(line)
                if not m:
                    continue
                if opt.get("only_instruction"):
                    pre = re.split(r"[.!?;:]\s", line[max(0, m.start() - 60):m.start()])[-1]
                    if NEGATION.search(pre):
                        continue  # a prohibition in the same sentence ("never hard-code keys")
                if stripped.startswith(COMMENT_PREFIXES) and rid not in ("todo-near-security", "insecure-instruction"):
                    continue
                if self.is_suppressed(lines, i, rid):
                    continue
                self.add(Finding(rid, sev, r, i + 1, title, why, fix, stripped[:160]))

    # ---- structural checks that need file context
    def scan_structure(self, full, r, ext, text):
        base = os.path.basename(r)
        lines = text.split("\n")
        # instruction-file integrity runs for any text type (including .md/.mdc)
        if self.is_instruction_file(r):
            for i, line in enumerate(lines):
                if INSTR_HIDDEN.search(line):
                    self.add(Finding("instruction-hidden-chars", "HIGH", r, i + 1,
                                     "Hidden/invisible Unicode characters in an agent instruction file",
                                     "Invisible characters can smuggle instructions to the agent that no human reviewer sees.",
                                     "Strip them and review the file's history; treat the repo as untrusted until understood.", ""))
                    break
            for i, line in enumerate(lines):
                for rx, label in SUSPICIOUS_INSTR:
                    if rx.search(line) and not self.is_suppressed(lines, i, "instruction-suspicious"):
                        self.add(Finding("instruction-suspicious", "MEDIUM", r, i + 1,
                                         f"Suspicious content in agent instruction file: {label}",
                                         "Instruction files are read and obeyed automatically.",
                                         "Review the line; remove it unless it is clearly legitimate.", line.strip()[:160]))
        # config files can establish security-header evidence
        if base.lower() in HEADER_CONFIG_NAMES and re.search(r"(?i)Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|frame-ancestors", text):
            self.signals["headers"] = True
        # message listeners without origin/sender checks (web pages, iframes, html, browser extensions)
        if ext in JS_EXT or ext in CLIENT_EXT:
            if re.search(r"addEventListener\(\s*['\"]message['\"]", text) and not re.search(r"\.origin\b|event\.source|e\.source|sender\.(?:id|origin|url)", text):
                i = next((k for k, l in enumerate(lines) if re.search(r"addEventListener\(\s*['\"]message['\"]", l)), 0)
                if not self.is_suppressed(lines, i, "postmessage-no-origin-check"):
                    self.add(Finding("postmessage-no-origin-check", "MEDIUM", r, i + 1,
                                     "window 'message' listener without an origin check",
                                     "Any page that can open or embed yours can send messages that this handler will trust.",
                                     "Compare event.origin to an exact allowlist and validate the message shape before acting.", lines[i].strip()[:160]))
            if re.search(r"(?:chrome|browser)\.runtime\.onMessage(?:External)?\.addListener", text) and not re.search(r"sender\.(?:id|origin|url|tab)", text):
                i = next((k for k, l in enumerate(lines) if "onMessage" in l), 0)
                external = "onMessageExternal" in text
                if not self.is_suppressed(lines, i, "extension-message-no-sender-check"):
                    self.add(Finding("extension-message-no-sender-check", "HIGH" if external else "MEDIUM", r, i + 1,
                                     "Extension message listener without a sender check",
                                     "Content scripts run inside web pages an attacker controls; messages from them are untrusted input.",
                                     "Validate sender.id / sender.origin (and sender.tab for content scripts) and the message schema; never act on page-provided URLs or code.", lines[i].strip()[:160]))
        # everything below is about *source code*: docs, HTML, JSON, YAML, TOML never count as routes or evidence
        if ext not in SOURCE_EXT:
            return

        is_js = ext in JS_EXT
        norm = "/" + r
        # Next.js middleware with auth logic
        if re.match(r"(?:src/)?middleware\.(?:ts|js)$", r) and (AUTH_HINT.search(text) or re.search(r"next-auth/middleware|clerkMiddleware|authMiddleware|updateSession", text)):
            self.signals["next_middleware_auth"] = True
        # Next.js route handlers / pages API
        if is_js and re.search(r"/app/.*/route\.(?:ts|js|tsx|jsx)$|/pages/api/.*\.(?:ts|js|tsx|jsx)$", norm):
            self.signals["has_routes"] = True
            methods = [a or b for a, b in re.findall(
                r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\b", text)] or ["ANY"]
            authed = bool(AUTH_HINT.search(text) or SIG_HINT.search(text))
            route = re.sub(r".*?/(?:app|pages)/", "/", norm)
            route = re.sub(r"/route\.\w+$", "", route) or "/"
            for mth in methods:
                self.routes.append({"file": r, "route": route, "method": mth, "auth_evidence": authed})
                if authed or PUBLIC_ROUTE.search(route) or self.is_head_suppressed(lines, "route-no-auth-evidence"):
                    if not authed and WEBHOOK_ROUTE.search(route) and mth in ("POST", "ANY"):
                        self.add(Finding("webhook-no-signature-evidence", "MEDIUM", r, 1,
                                         f"{mth} {route}: webhook with no signature verification visible",
                                         "Anyone can post forged events unless the provider's signature is verified over the raw body.",
                                         "Verify the signature header (and timestamp) before acting on the event.", ""))
                    continue
                if mth in ("POST", "PUT", "PATCH", "DELETE", "ANY"):
                    f = Finding("route-no-auth-evidence", "HIGH", r, 1,
                                f"{mth} {route}: no authentication evidence found in handler",
                                "Mutating endpoints without a verified identity are the most common critical flaw.",
                                "Verify identity and ownership inside the handler (or document why it is public, e.g. a signed webhook).", "")
                    self.add(f)
                    self.next_route_findings.append(f)
        # Server actions: file-level directive vs inline function directive
        if is_js:
            has_directive = "use server" in text
            file_level = has_directive and starts_with_use_server(text)
            names = []
            if not has_directive:
                pass
            elif file_level:
                names = [a or b for a, b in re.findall(
                    r"export\s+async\s+function\s+(\w+)|export\s+const\s+(\w+)\s*=\s*async", text)]
            else:
                names = [a or b for a, b in re.findall(
                    r"""(?:async\s+function\s+(\w+)|const\s+(\w+)\s*=\s*async)\s*(?:\([^)]{0,200}\)|[\w$]+\s*=>)[^{]{0,120}\{\s*['"]use server['"]""", text)]
            if names:
                self.signals["has_routes"] = True
                authed = bool(AUTH_HINT.search(text))
                for fn in names:
                    self.routes.append({"file": r, "route": f"server action {fn}", "method": "POST", "auth_evidence": authed})
                if not authed and not self.is_head_suppressed(lines, "server-action-no-auth"):
                    self.add(Finding("server-action-no-auth", "HIGH", r, 1,
                                     f"Server actions without authentication evidence: {', '.join(names[:5])}",
                                     "Server actions are public POST endpoints; the page that renders the button does not protect them.",
                                     "Check identity and ownership at the top of each exported action.", ""))
        # Express / Fastify style routes. Protection must appear BEFORE a route to cover it.
        if is_js:
            route_rx = re.compile(r"\b(?:app|router|api|server)\.(get|post|put|patch|delete|all)\(\s*['\"`]([^'\"`]+)['\"`]\s*,?")
            global_auth = [i for i, l in enumerate(lines) if re.search(
                r"(?:app|router|server)\.use\([^)\n]*(?:auth|protect|requireUser|verify|jwt|session|passport|guard|clerk)", l, re.I)]
            starts = [i for i, l in enumerate(lines) if route_rx.search(l)]
            use_lines = [i for i, l in enumerate(lines) if re.search(r"\b(?:app|router|server)\.use\(", l)]
            for n, i in enumerate(starts):
                m = route_rx.search(lines[i])
                mth, path = m.group(1).upper(), m.group(2)
                stops = [starts[n + 1] if n + 1 < len(starts) else len(lines), i + 12] + [u for u in use_lines if u > i]
                end = min(stops)  # later middleware must not vouch for an earlier route
                window = "\n".join(lines[i:end])
                authed = bool(AUTH_HINT.search(window) or SIG_HINT.search(window)) or any(g < i for g in global_auth)
                self.signals["has_routes"] = True
                self.routes.append({"file": r, "route": path, "method": mth, "auth_evidence": authed, "line": i + 1})
                if authed or self.is_suppressed(lines, i, "route-no-auth-evidence"):
                    continue
                if PUBLIC_ROUTE.search(path):
                    if WEBHOOK_ROUTE.search(path) and mth == "POST":
                        self.add(Finding("webhook-no-signature-evidence", "MEDIUM", r, i + 1,
                                         f"{mth} {path}: webhook with no signature verification visible",
                                         "Forged events are accepted unless the provider's signature is verified over the raw body.",
                                         "Verify the signature header (and timestamp) before acting on the event.", lines[i].strip()[:160]))
                    continue
                if mth in ("POST", "PUT", "PATCH", "DELETE"):
                    self.add(Finding("route-no-auth-evidence", "HIGH", r, i + 1,
                                     f"{mth} {path}: no authentication middleware visible before or on this route",
                                     "Unauthenticated mutating route. Middleware registered *after* a route does not protect it; check whether newer routes got protection that older ones did not.",
                                     "Add the auth guard (or a global default-deny registered first) and an ownership check.", lines[i].strip()[:160]))
        # FastAPI / Flask
        if ext == ".py":
            router_dep = bool(re.search(r"APIRouter\([^)]*dependencies\s*=|FastAPI\([^)]*dependencies\s*=|before_request", text))
            deco = re.compile(r"@(?:app|router|bp|blueprint|api)\.(get|post|put|patch|delete|route)\(\s*['\"]([^'\"]+)['\"]")
            starts = [i for i, l in enumerate(lines) if deco.search(l)]
            for n, i in enumerate(starts):
                m = deco.search(lines[i])
                mth, path = m.group(1).upper(), m.group(2)
                if mth == "ROUTE":
                    mm = re.search(r"methods\s*=\s*\[([^\]]*)\]", lines[i])
                    mth = (mm.group(1).replace("'", "").replace('"', "").replace(" ", "") if mm else "GET")
                end = min(starts[n + 1] if n + 1 < len(starts) else len(lines), i + 10)
                window = "\n".join(lines[i:end])
                authed = bool(AUTH_HINT.search(window) or SIG_HINT.search(window)) or router_dep
                self.signals["has_routes"] = True
                self.routes.append({"file": r, "route": path, "method": mth, "auth_evidence": authed, "line": i + 1})
                if authed or self.is_suppressed(lines, i, "route-no-auth-evidence"):
                    continue
                if PUBLIC_ROUTE.search(path):
                    if WEBHOOK_ROUTE.search(path) and "POST" in mth:
                        self.add(Finding("webhook-no-signature-evidence", "MEDIUM", r, i + 1,
                                         f"{mth} {path}: webhook with no signature verification visible",
                                         "Forged events are accepted unless the provider's signature is verified.",
                                         "Verify the signature over the raw body before acting.", lines[i].strip()[:160]))
                    continue
                if re.search(r"POST|PUT|PATCH|DELETE", mth):
                    self.add(Finding("route-no-auth-evidence", "HIGH", r, i + 1,
                                     f"{mth} {path}: no authentication dependency visible",
                                     "Unauthenticated mutating route.",
                                     "Add Depends(current_user)/login_required (or a router-level dependency) and an ownership check.", lines[i].strip()[:160]))
        # absence-of-evidence signals come from source code only
        if re.search(r"(?i)helmet|Content-Security-Policy|X-Content-Type-Options|secure_headers|SecurityMiddleware", text):
            self.signals["headers"] = True
        if re.search(r"(?i)rate[-_ ]?limit|ratelimit|slowapi|express-rate-limit|@upstash/ratelimit|throttl|\blimiter\b", text):
            self.signals["ratelimit"] = True
        if re.search(r"(?i)\bzod\b|\bjoi\b|\byup\b|valibot|pydantic|express-validator|class-validator|marshmallow|\bajv\b|typebox", text):
            self.signals["validation"] = True

    # ---- manifests (every package.json / requirements / pyproject, not only the root)
    def scan_manifests(self):
        lock_dirs = {os.path.dirname(r) for _, r in self.files if os.path.basename(r) in JS_LOCKS}

        def has_lock(d):
            while True:
                if d in lock_dirs:
                    return True
                if not d:
                    return False
                d = os.path.dirname(d)

        for full, r in self.files:
            base = os.path.basename(r)
            if base == "package.json":
                try:
                    data = json.loads(read_text(full) or "{}")
                except Exception:
                    continue
                if not isinstance(data, dict):
                    continue
                n_deps = 0
                for sect in ("dependencies", "devDependencies", "optionalDependencies"):
                    for name, ver in (data.get(sect) or {}).items():
                        n_deps += 1
                        v = str(ver)
                        if v.startswith(("workspace:", "file:", "link:", "portal:")):
                            continue
                        self.deps["npm"].setdefault(name, (v, r))
                        if (v in ("latest", "*", "") or v.startswith(("git+", "git:", "github:", "http:", "https:"))
                                or ("/" in v and not v.startswith(("@", "npm:")))):
                            self.add(Finding("dep-unpinned-or-nonregistry", "MEDIUM", r, 1,
                                             f"Dependency '{name}' uses '{v}'",
                                             "Unpinned or non-registry sources can change under you.",
                                             "Pin an exact version from the registry; commit the lockfile.", ""))
                for name, cmd in (data.get("scripts") or {}).items():
                    if name in ("preinstall", "install", "postinstall", "prepare") and re.search(
                            r"(?i)curl|wget|\|\s*(?:ba)?sh|node\s+-e|eval|base64|powershell", str(cmd)):
                        self.add(Finding("install-script-risky", "HIGH", r, 1,
                                         f"Risky '{name}' script: {str(cmd)[:80]}",
                                         "Install-time scripts execute on every machine that installs this.",
                                         "Remove network/eval behavior from lifecycle scripts.", ""))
                if n_deps and not has_lock(os.path.dirname(r)):
                    self.add(Finding("no-lockfile", "MEDIUM", r, 1, "No JavaScript lockfile found (here or in a parent folder)",
                                     "Without a lockfile every install can resolve different (possibly newly published) versions.",
                                     "Commit the lockfile; install with npm ci / pnpm --frozen-lockfile in CI.", ""))
            elif re.match(r"requirements.*\.txt$", base) or os.path.basename(os.path.dirname(r)) == "requirements" and base.endswith(".txt"):
                for line in (read_text(full) or "").split("\n"):
                    line = line.strip()
                    if not line or line.startswith(("#", "-")):
                        continue
                    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.\-]*)", line)
                    if m:
                        self.deps["pypi"].setdefault(m.group(1), (line, r))
            elif base == "pyproject.toml":
                for spec in parse_pyproject(read_text(full) or ""):
                    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.\-]*)", spec)
                    if m:
                        self.deps["pypi"].setdefault(m.group(1), (spec, r))

    # ---- SQL: Row Level Security coverage, definer functions, views, buckets, privileged columns
    def has_supabase(self):
        if any(r.startswith("supabase/") or "/supabase/" in r for _, r in self.files):
            return True
        if any(n.startswith("@supabase/") or n in ("supabase", "supabase-py") for n in list(self.deps["npm"]) + list(self.deps["pypi"])):
            return True
        return any(re.search(r"(?i)\bauth\.uid\(\)|\bto\s+(?:anon|authenticated)\b", t) for r, t in self.text_cache.items() if r.endswith(".sql"))

    def scan_sql(self):
        sql_files = sorted(r for r in self.text_cache if r.lower().endswith(".sql"))
        if not sql_files:
            return
        supa = self.has_supabase()
        created, rls_on = {}, set()
        update_policy_tables, col_grants, triggers = {}, set(), set()
        table_cols = {}
        fn_revoked = []
        EV = re.compile(
            r"(?is)\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(?P<ct>[\w\".]+)"
            r"|\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?P<at>[\w\".]+)\s+(?:force\s+)?(?P<act>enable|disable)\s+row\s+level\s+security"
            r"|\bdrop\s+table\s+(?:if\s+exists\s+)?(?P<dt>[\w\".]+)")
        for r in sql_files:
            orig = self.text_cache[r]
            olines = orig.split("\n")
            sql = strip_sql_comments(orig)
            for m in EV.finditer(sql):
                line = sql[:m.start()].count("\n") + 1
                if m.group("ct"):
                    sch, name = norm_table(m.group("ct"))
                    if sch == "public":
                        key = (sch, name)
                        created[key] = (r, line)
                        i = sql.find("(", m.end())
                        if i != -1 and i - m.end() < 20:
                            body = sql[i + 1:match_paren(sql, i) - 1]
                            cols, depth, cur = [], 0, ""
                            for ch in body + ",":
                                if ch == "(":
                                    depth += 1
                                elif ch == ")":
                                    depth -= 1
                                if ch == "," and depth == 0:
                                    tok = cur.strip().split()
                                    if tok and tok[0].lower() not in ("constraint", "primary", "foreign", "unique", "check", "like", "exclude"):
                                        cols.append(tok[0].strip('"').lower())
                                    cur = ""
                                else:
                                    cur += ch
                            table_cols[key] = cols
                elif m.group("at"):
                    key = norm_table(m.group("at"))
                    if m.group("act").lower() == "enable":
                        rls_on.add(key)
                    else:
                        rls_on.discard(key)
                elif m.group("dt"):
                    key = norm_table(m.group("dt"))
                    created.pop(key, None)
                    rls_on.discard(key)
            for m in re.finditer(r"(?is)\bcreate\s+policy\s+(?:\"[^\"]+\"|\w+)\s+on\s+([\w\".]+)(.*?);", sql):
                tail = m.group(2)
                cmd = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", tail, re.I)
                cmd = cmd.group(1).lower() if cmd else "all"
                roles = re.search(r"\bto\s+([\w\s,]+?)(?:\s+using|\s+with\s+check|$)", tail, re.I)
                only_service = roles and roles.group(1).strip().lower() == "service_role"
                if cmd in ("update", "all") and not only_service:
                    update_policy_tables[norm_table(m.group(1))] = (r, sql[:m.start()].count("\n") + 1)
            for m in re.finditer(r"(?is)\bgrant\s+update\s*\([^)]*\)\s+on\s+(?:table\s+)?([\w\".]+)", sql):
                col_grants.add(norm_table(m.group(1)))
            for m in re.finditer(r"(?is)\bcreate\s+(?:or\s+replace\s+)?trigger\s+[\w\"]+\s+before\s+update\s+on\s+([\w\".]+)", sql):
                triggers.add(norm_table(m.group(1)))
            fn_revoked += re.findall(r"(?is)\brevoke\s+(?:all|execute)[^;]*?function\s+([\w\".]+)[^;]*?from[^;]*?(?:public|anon)", sql)
            # SECURITY DEFINER functions (clauses may follow the $$ body)
            for name, line, clauses in parse_functions(sql):
                if not re.search(r"(?i)\bsecurity\s+definer\b", clauses):
                    continue
                if self.is_suppressed(olines, line - 1, "security-definer"):
                    continue
                has_sp = re.search(r"(?i)\bset\s+search_path\b", clauses) is not None
                short = name.replace('"', "").lower().split(".")[-1]
                revoked = any(short == x.replace('"', "").lower().split(".")[-1] for x in fn_revoked)
                if has_sp and revoked:
                    continue
                self.add(Finding("security-definer", "MEDIUM" if has_sp else "HIGH", r, line,
                                 f"SECURITY DEFINER function {name}" + ("" if has_sp else " without a fixed search_path")
                                 + ("" if revoked else " and no REVOKE EXECUTE from public/anon found"),
                                 "Runs with the owner's rights; Postgres grants EXECUTE to PUBLIC by default, so anon users may be able to call it.",
                                 "Prefer SECURITY INVOKER; otherwise set search_path, check auth.uid() inside, and REVOKE EXECUTE from public/anon.", ""))
            if supa:
                for m in re.finditer(r"(?is)\bcreate\s+(?:or\s+replace\s+)?(?:temp\w*\s+)?view\s+([\w\".]+)(.{0,200}?)\bas\b", sql):
                    line = sql[:m.start()].count("\n") + 1
                    if not re.search(r"security_invoker\s*=\s*(?:true|on|1)", m.group(2), re.I) and not self.is_suppressed(olines, line - 1, "view-bypasses-rls"):
                        self.add(Finding("view-bypasses-rls", "MEDIUM", r, line, f"View {m.group(1)} created without security_invoker",
                                         "Views run with the owner's rights and can expose rows RLS would hide (Postgres 15+: use security_invoker).",
                                         "create view ... with (security_invoker = true) as ...", ""))
                for m in re.finditer(r"(?is)\binsert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*\((.*?)\)\s*(?:on\s+conflict|;|,)", sql):
                    cols = [c.strip().lower() for c in m.group(1).split(",")]
                    vals = [v.strip() for v in re.findall(r"'[^']*'|[^,]+", m.group(2))]
                    if "public" in cols and cols.index("public") < len(vals) and vals[cols.index("public")].lower() == "true":
                        line = sql[:m.start()].count("\n") + 1
                        if not self.is_suppressed(olines, line - 1, "public-bucket"):
                            self.add(Finding("public-bucket", "MEDIUM", r, line, "Public storage bucket created",
                                             "Everything in a public bucket is readable by anyone with the URL.",
                                             "Confirm the contents are meant to be public; otherwise make it private and add storage policies.", ""))
        # RLS coverage verdict
        missing = [(key[1], loc) for key, loc in created.items() if key not in rls_on]
        if supa:
            for name, (r, line) in missing:
                if self.is_suppressed(self.text_cache[r].split("\n"), line - 1, "rls-missing"):
                    continue
                self.add(Finding("rls-missing", "BLOCKER", r, line, f"Table '{name}' has no Row Level Security enabled",
                                 "With a public Supabase key, a table without RLS is readable/writable by anyone. This pattern caused the largest documented vibe-coding data exposures.",
                                 f"alter table public.{name} enable row level security; then add per-command policies on auth.uid().", ""))
            priv = re.compile(r"^(?:role|roles|is_admin|admin|is_superuser|is_staff|plan|tier|credits|balance|is_premium|premium|subscription\w*|stripe_\w*|is_verified|verified|email_verified|permissions)$")
            for key, (pr, pline) in update_policy_tables.items():
                cols = [c for c in table_cols.get(key, []) if priv.match(c)]
                if cols and key not in col_grants and key not in triggers and key in created:
                    name = key[1]
                    r, line = created[key]
                    if self.is_suppressed(self.text_cache[r].split("\n"), line - 1, "rls-update-privileged-columns"):
                        continue
                    sev = "HIGH" if any(c in ("role", "roles", "is_admin", "admin", "is_superuser", "is_staff", "permissions") for c in cols) else "MEDIUM"
                    self.add(Finding("rls-update-privileged-columns", sev, r, line,
                                     f"Table '{name}': an UPDATE policy exists and users could self-edit {', '.join(cols)}",
                                     "RLS policies decide which ROWS a user may change, not which COLUMNS. A user can update their own role/plan/credits straight from the browser client.",
                                     "Move privileged fields to a server-only table, or revoke UPDATE and grant it per column (grant update (display_name) on ...), or add a BEFORE UPDATE trigger that rejects changes to protected columns.", ""))
        elif missing:
            self.add(Finding("rls-missing", "INFO", missing[0][1][0], missing[0][1][1],
                             f"{len(missing)} table(s) have no Row Level Security (no Supabase/PostgREST evidence found)",
                             "Fine when the database is only reachable from a trusted backend; a BLOCKER if it is exposed through Supabase/PostgREST or similar.",
                             "If any client can reach the DB directly, enable RLS and add policies; otherwise ignore.", ", ".join(n for n, _ in missing[:8])))

    # ---- env / gitignore / sensitive files
    def scan_repo_hygiene(self):
        is_git = os.path.isdir(os.path.join(self.root, ".git"))
        gi = GitIgnore(self.text_cache)

        def ignored(path):
            if is_git:
                try:
                    out = subprocess.run(["git", "-C", self.root, "check-ignore", "-q", path], capture_output=True, timeout=10)
                    if out.returncode in (0, 1):
                        return out.returncode == 0
                except Exception:
                    pass
            return gi.ignored(path)

        def tracked(path):
            try:
                out = subprocess.run(["git", "-C", self.root, "ls-files", "--error-unmatch", path],
                                     capture_output=True, text=True, timeout=10)
                return out.returncode == 0
            except Exception:
                return None

        sensitive_patterns = [
            (r"(^|/)\.env(\.(?!example|sample|template)[\w.-]+)?$", ".env file"),
            (r"(^|/)\.dev\.vars$", "Cloudflare .dev.vars secrets file"),
            (r"\.(?:pem|key|p12|pfx|jks|keystore)$", "key/cert file"),
            (r"(^|/)(?:id_rsa|id_ed25519)$", "SSH private key"),
            (r"(?i)(?:service[-_]?account|firebase-adminsdk)[\w.-]*\.json$", "service-account credentials"),
            (r"(?i)\.tfstate(?:\.backup)?$|\.tfvars$", "Terraform state/variables (contain secrets)"),
            (r"(?i)(?:^|/)(?:dump|backup|export|db)[\w.-]*\.(?:sql|sqlite|db|bak|dump)$|\.(?:sqlite3?|bak)$", "database dump/backup"),
            (r"(?i)(?:^|/)credentials(?:\.json)?$|\.npmrc$|\.pypirc$|\.netrc$", "credentials file"),
        ]
        for full, r in self.files:
            for rx, label in sensitive_patterns:
                if re.search(rx, r):
                    if os.path.basename(r) == ".npmrc":
                        t = self.text_cache.get(r, "")
                        if "_authToken" not in t and "_auth" not in t:
                            continue
                    t = tracked(r) if is_git else None
                    if t:
                        self.add(Finding("sensitive-file-tracked", "BLOCKER", r, 1, f"{label} is tracked by git",
                                         "Anything committed is in history even after deletion.",
                                         "git rm --cached, add to .gitignore, rotate every secret it held.", ""))
                    elif not ignored(r):
                        sev = "HIGH" if any(k in label for k in ("env", "key", "credentials", "dump", "secrets", "Terraform", "service-account")) else "MEDIUM"
                        self.add(Finding("sensitive-file-not-ignored", sev, r, 1, f"{label} present and not gitignored",
                                         "It is one `git add .` away from being committed or deployed.",
                                         "Add it to .gitignore before the first commit; keep real values in the host's secret store.", ""))
                    break
        if is_git and not any(os.path.basename(r) == ".gitignore" for _, r in self.files):
            self.add(Finding("no-gitignore", "MEDIUM", ".gitignore", 0, "Repository has no .gitignore",
                             "Env files, dumps, and build artifacts are easily committed.", "Add one covering .env*, keys, dumps, node_modules.", ""))

    # ---- MCP / agent configs (JSON, JSONC, TOML)
    def scan_agent_files(self):
        for r, text in list(self.text_cache.items()):
            if not any(r == c or r.endswith("/" + c) for c in AGENT_CONFIGS):
                continue
            self.signals["agent_config"] = True
            lines = text.split("\n")
            secret_rx = re.compile(r"""(?i)["']?([\w-]*(?:key|token|secret|password|passwd|credential)[\w-]*)["']?\s*[:=]\s*["'](?!\$|\{\{|<|your|env:)([^"'\s]{8,})["']""")
            bearer_rx = re.compile(r"""(?i)["']?authorization["']?\s*[:=]\s*["']Bearer\s+(?!\$|\{\{|<|\$\{)([^"'\s]{8,})""")
            for i, line in enumerate(lines):
                for m in secret_rx.finditer(line):
                    if PLACEHOLDER.search(m.group(2)) or self.is_suppressed(lines, i, "agent-config-inline-secret"):
                        continue
                    self.add(Finding("agent-config-inline-secret", "HIGH", r, i + 1,
                                     "Credential written inline in an agent/MCP config file",
                                     "These files are routinely committed or synced; a large share of public MCP configs leak live keys.",
                                     "Reference an environment variable or use the server's OAuth flow; rotate the exposed token.",
                                     f'{m.group(1)}: "{m.group(2)[:4]}…[redacted]"'))
                for m in bearer_rx.finditer(line):
                    if not PLACEHOLDER.search(m.group(1)) and not self.is_suppressed(lines, i, "agent-config-inline-secret"):
                        self.add(Finding("agent-config-inline-secret", "HIGH", r, i + 1,
                                         "Bearer token written inline in an agent/MCP config file",
                                         "Headers in committed config leak the token to everyone with repo access.",
                                         "Reference an environment variable or use OAuth; rotate the token.",
                                         f'Authorization: Bearer {m.group(1)[:4]}…[redacted]'))
                launcher = (re.search(r"\b(?:npx|bunx|pnpm dlx)\b[^\n]*(?:-y|--yes)\b", line)
                            or re.search(r"""["']?command["']?\s*[:=]\s*["'](?:npx|uvx|bunx)["']""", line))
                if launcher and not self.is_suppressed(lines, i, "mcp-unpinned"):
                    window = "\n".join(lines[i:i + 6])
                    if not re.search(r"@\d+\.\d+\.\d+|==\d+\.\d+", window):
                        self.add(Finding("mcp-unpinned", "MEDIUM", r, i + 1, "MCP server launched without a pinned version",
                                         "Each start fetches whatever was published most recently, including a compromised release.",
                                         "Pin an exact version (package@1.2.3) and review updates.", line.strip()[:160]))
                if re.search(r"enableAllProjectMcpServers[\"']?\s*[:=]\s*true|dangerously-skip-permissions|bypassPermissions|[\"']?autoApprove[\"']?\s*[:=]\s*(?:true|\[\s*[\"']\*[\"'])|[\"']?alwaysAllow[\"']?\s*[:=]\s*\[\s*[\"']\*[\"']|Bash\(\*\)|[\"']allow[\"']\s*:\s*\[\s*[\"']\*[\"']", line):
                    if not self.is_suppressed(lines, i, "agent-blanket-approval"):
                        self.add(Finding("agent-blanket-approval", "HIGH", r, i + 1, "Blanket auto-approval of agent tools/servers",
                                         "Prompt injection or a malicious repo can then run commands without a prompt.",
                                         "Approve narrowly; keep broad modes for disposable sandboxes only.", line.strip()[:160]))
                if re.search(r"[\"']hooks[\"']\s*:|^\s*\[hooks", line) and not self.is_suppressed(lines, i, "agent-repo-hooks"):
                    self.add(Finding("agent-repo-hooks", "MEDIUM", r, i + 1, "Repo-scoped agent hooks defined",
                                     "Hooks execute shell commands on your machine when the repo is opened/used.",
                                     "Read every hook before trusting this repository.", ""))

    # ---- Supabase edge functions
    def scan_edge_functions(self):
        verify = {}
        for r, t in self.text_cache.items():
            if r.endswith("supabase/config.toml"):
                section = None
                for line in t.split("\n"):
                    s = re.match(r"\s*\[functions\.([\w\-]+)\]", line)
                    if s:
                        section = s.group(1)
                    elif re.match(r"\s*\[", line):
                        section = None
                    v = re.match(r"\s*verify_jwt\s*=\s*(true|false)", line)
                    if v and section:
                        verify[section] = v.group(1) == "true"
        for r, t in self.text_cache.items():
            m = re.match(r"(?:.*/)?supabase/functions/([^/]+)/index\.(?:ts|js|tsx)$", r)
            if not m or m.group(1).startswith("_"):
                continue
            name = m.group(1)
            authed = bool(AUTH_HINT.search(t))
            sig = bool(SIG_HINT.search(t))
            jwt_on = verify.get(name, True)
            self.signals["has_routes"] = True
            self.routes.append({"file": r, "route": f"edge function {name}", "method": "POST", "auth_evidence": authed or sig})
            lines = t.split("\n")
            if self.is_head_suppressed(lines, "edge-function-no-auth"):
                continue
            if not jwt_on and not (authed or sig):
                self.add(Finding("edge-function-no-auth", "HIGH", r, 1,
                                 f"Edge function '{name}': verify_jwt = false and no auth or signature check found",
                                 "Anyone on the internet can invoke it.",
                                 "Re-enable verify_jwt, or verify the caller (webhook signature / auth.getUser) inside the function.", ""))
            elif jwt_on and not (authed or sig):
                self.add(Finding("edge-function-no-auth", "MEDIUM", r, 1,
                                 f"Edge function '{name}' relies on the platform JWT check only",
                                 "The public anon key is itself a valid JWT, so any visitor passes that check.",
                                 "Call auth.getUser() with the caller's token and enforce ownership inside the function.", ""))

    # ---- GitHub Actions
    def scan_workflows(self):
        for r, t in self.text_cache.items():
            if not re.match(r"(?:.*/)?\.github/workflows/[^/]+\.ya?ml$", r):
                continue
            lines = t.split("\n")
            m = re.search(r"^\s*pull_request_target\b|\bpull_request_target\s*[:\],]", t, re.M)
            if m and not self.is_head_suppressed(lines, "workflow-pull-request-target", n=3):
                risky = re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)|refs/pull/", t)
                self.add(Finding("workflow-pull-request-target", "HIGH" if risky else "MEDIUM", r, t[:m.start()].count("\n") + 1,
                                 "Workflow uses pull_request_target" + (" and checks out untrusted PR code" if risky else ""),
                                 "It runs with repository secrets and write permissions; running fork code in that context hands the secrets to the fork.",
                                 "Use pull_request, or never check out/execute PR head code in a pull_request_target job.", ""))
            unpinned = []
            for i, line in enumerate(lines):
                u = re.search(r"\buses:\s*['\"]?([\w.\-]+/[\w.\-/]+)@([\w.\-/]+)", line)
                if u and not re.fullmatch(r"[0-9a-f]{40}", u.group(2)) and u.group(1).split("/")[0] not in ("actions", "github"):
                    unpinned.append((i + 1, u.group(1) + "@" + u.group(2)))
                inj = re.search(r"\$\{\{\s*github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|head_commit|commits|discussion)[\w.\[\]]*\.(?:title|body|name|ref|message|email|label)[\w.]*)\s*\}\}", line)
                if inj and not self.is_suppressed(lines, i, "workflow-script-injection"):
                    self.add(Finding("workflow-script-injection", "HIGH", r, i + 1,
                                     "Untrusted GitHub event field interpolated into a workflow",
                                     "Titles, bodies, branch names and commit messages are attacker-controlled; inside a run: step they become shell code.",
                                     "Pass the value through an env: variable and quote it in the script.", line.strip()[:160]))
            if unpinned and not self.is_head_suppressed(lines, "workflow-unpinned-action", n=3):
                self.add(Finding("workflow-unpinned-action", "MEDIUM", r, unpinned[0][0],
                                 f"{len(unpinned)} third-party action(s) not pinned to a commit SHA: " + ", ".join(n for _, n in unpinned[:3]),
                                 "A moved or compromised tag runs attacker code in your CI with your secrets.",
                                 "Pin to the full 40-character commit SHA (keep the tag in a comment).", ""))
            if not re.search(r"^\s*permissions\s*:", t, re.M):
                self.add(Finding("workflow-no-permissions", "LOW", r, 1, "Workflow does not declare permissions:",
                                 "The default token may carry broad write access.",
                                 "Add a top-level permissions: block with the minimum scopes (often contents: read).", ""))

    # ---- Chrome / WebExtension manifests
    def scan_extension_manifests(self):
        for r, t in self.text_cache.items():
            if os.path.basename(r) != "manifest.json":
                continue
            try:
                data = json.loads(t)
            except Exception:
                continue
            if not isinstance(data, dict) or "manifest_version" not in data:
                continue
            self.signals["chrome_extension"] = True
            perms = [p for p in (data.get("permissions") or []) if isinstance(p, str)]
            hosts = [p for p in (data.get("host_permissions") or []) if isinstance(p, str)]
            cs = [m for c in (data.get("content_scripts") or []) if isinstance(c, dict) for m in (c.get("matches") or [])]
            broad = [h for h in hosts + perms + cs if BROAD_MATCH.match(h)]
            if data.get("manifest_version") == 2:
                self.add(Finding("ext-mv2", "LOW", r, 1, "Manifest V2 extension",
                                 "MV2 is deprecated and allows patterns MV3 removed (remote code, blocking webRequest).",
                                 "Migrate to Manifest V3.", ""))
            if broad:
                self.add(Finding("ext-broad-host-permissions", "MEDIUM", r, 1,
                                 f"Extension requests access to all sites ({broad[0]})",
                                 "A bug or injected content in the extension then affects every site the user visits, and the store review bar rises.",
                                 "Request only the hosts you need; prefer activeTab or optional_host_permissions.", ""))
            ec_obj = data.get("externally_connectable") or {}
            ec = ec_obj.get("matches") or []
            ec_ids = ec_obj.get("ids") or []
            if any(BROAD_MATCH.match(m) or m in ("*://*/*", "https://*/*", "http://*/*") for m in ec) or "*" in ec_ids:
                self.add(Finding("ext-externally-connectable-broad", "HIGH", r, 1,
                                 "externally_connectable allows any website or extension to message this extension",
                                 "Any site or installed extension can then call your extension's message handlers.",
                                 "List only your own origins/extension IDs; validate sender.id and sender.origin in the handler.", ""))
            csp = data.get("content_security_policy")
            csp_s = json.dumps(csp) if csp else ""
            if re.search(r"(?<!wasm-)unsafe-eval|script-src[^\"]*https?://", csp_s):
                self.add(Finding("ext-weak-csp", "HIGH", r, 1, "Extension CSP allows eval or remote scripts",
                                 "Remote or eval'd code in an extension runs with the extension's privileges.",
                                 "Bundle all code locally; remove unsafe-eval and remote script sources.", ""))
            war = []
            for entry in (data.get("web_accessible_resources") or []):
                if isinstance(entry, dict):
                    war += entry.get("matches") or []
            if any(BROAD_MATCH.match(m) for m in war):
                self.add(Finding("ext-war-broad", "MEDIUM", r, 1, "web_accessible_resources exposed to all sites",
                                 "Any site can load or fingerprint these resources, and probe for the extension.",
                                 "Restrict matches to the sites that need them.", ""))
            danger = [p for p in perms if p in ("debugger", "nativeMessaging", "proxy", "management", "webRequestBlocking")]
            if danger:
                self.add(Finding("ext-sensitive-permission", "MEDIUM", r, 1, f"Powerful extension permission(s): {', '.join(danger)}",
                                 "These can read or alter other sites, run native programs, or reroute traffic.",
                                 "Drop what you don't strictly need.", ""))

    # ---- absence-of-evidence signals
    def scan_absence_signals(self):
        s = self.signals
        if s["has_routes"] and not s["ratelimit"]:
            self.add(Finding("no-rate-limit-evidence", "LOW", ".", 0, "No rate-limiting code found",
                             "Login, reset, signup, and costly endpoints can be brute-forced or abused.",
                             "Add per-IP and per-account limits (and spend caps for LLM/email/SMS endpoints).", ""))
        if self.has_llm and not s["ratelimit"]:
            self.add(Finding("llm-no-rate-limit", "MEDIUM", ".", 0, "LLM calls present but no rate limiting found",
                             "Denial-of-wallet: anyone can run up your provider bill.",
                             "Require login, rate limit per user/IP, cap max_tokens and input size, set provider spend limits.", ""))
        if s["has_routes"] and not s["validation"]:
            self.add(Finding("no-validation-lib", "LOW", ".", 0, "No input-validation code found",
                             "Unvalidated inputs reach queries, files, and the model.",
                             "Validate every entry point with a strict schema (zod/valibot/pydantic).", ""))
        if s["has_routes"] and not s["headers"]:
            self.add(Finding("no-security-headers", "LOW", ".", 0, "No security-header configuration found",
                             "Missing CSP/nosniff/frame protections remove defense in depth against XSS and clickjacking.",
                             "Add helmet (Express), next.config headers, or host-level headers.", ""))


# ---------------------------------------------------------------- git history
HIST_IDS = ("secret-aws-key", "secret-private-key", "secret-openai", "secret-anthropic", "secret-stripe-live",
            "secret-github", "secret-slack", "secret-supabase-secret-key", "secret-db-url")
HIST_RULES = [r for r in SECRET_RULES if r[0] in HIST_IDS]


def scan_history(root, scanner, max_bytes=8_000_000):
    if not os.path.isdir(os.path.join(root, ".git")):
        return "no .git directory; history scan skipped"
    try:
        out = subprocess.run(["git", "-C", root, "log", "--all", "-p", "-n", "300", "--no-color", "--unified=0"],
                             capture_output=True, text=True, timeout=60, errors="replace")
    except Exception as e:
        return f"git log failed: {e}"
    commit, seen = "", set()
    for line in out.stdout[:max_bytes].split("\n"):
        if line.startswith("commit "):
            commit = line.split()[1][:10]
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        for (rid, sev, rx, title, why, fix, opt) in HIST_RULES:
            m = rx.search(line)
            if not m or PLACEHOLDER.search(m.group(0)):
                continue
            v = opt.get("validate")
            if v and not v(m):
                continue
            key = (rid, m.group(0))
            if key in seen:
                continue
            seen.add(key)
            scanner.add(Finding("history-" + rid[7:], "HIGH", f"git:{commit}", 0, f"{title} (found in git history)",
                                "Removing it from the working tree does not remove it from history or from clones.",
                                "Rotate/revoke the credential first; scrub history only if the repo is shared.",
                                line[1:].strip().replace(m.group(0), mask(m.group(0)))[:160]))
        for m in JWT_RX.finditer(line):
            if "service_role" in jwt_payload(m):
                key = ("history-service-role", m.group(0))
                if key not in seen:
                    seen.add(key)
                    scanner.add(Finding("history-supabase-service-role", "HIGH", f"git:{commit}", 0,
                                        "Supabase service_role key (found in git history)",
                                        "Removing it from the working tree does not remove it from history or from clones.",
                                        "Rotate the key in Supabase first.", line[1:].strip().replace(m.group(0), mask(m.group(0)))[:160]))
    return None


# ---------------------------------------------------------------- registry check
def http_json(url, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent": "ship-safe-scan/2.0", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def check_registry(scanner, max_pkgs=150):
    notes = []
    now = datetime.now(timezone.utc)
    for name, (ver, manifest) in list(scanner.deps["npm"].items())[:max_pkgs]:
        if ver.startswith("npm:") or name.startswith("@types/"):
            continue
        try:
            data = http_json("https://registry.npmjs.org/" + name.replace("/", "%2F"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                scanner.add(Finding("dep-not-found", "BLOCKER", manifest, 1, f"npm package '{name}' does not exist",
                                    "A hallucinated name can be registered by an attacker; installing it runs their code.",
                                    "Remove it or replace it with the real package; verify the spelling and publisher.", ""))
            else:
                notes.append(f"npm {name}: HTTP {e.code}")
            continue
        except Exception as e:
            notes.append(f"registry unreachable ({type(e).__name__}); skipped remaining npm checks")
            break
        created = (data.get("time") or {}).get("created")
        if created:
            try:
                age = (now - datetime.fromisoformat(created.replace("Z", "+00:00"))).days
                if age < 30:
                    scanner.add(Finding("dep-very-new", "HIGH", manifest, 1, f"npm package '{name}' was first published {age} days ago",
                                        "Brand-new packages are the slopsquatting signature.",
                                        "Confirm this is the intended package (publisher, repo, downloads) before keeping it.", ""))
            except Exception:
                pass
        if not data.get("repository") and not data.get("homepage"):
            scanner.add(Finding("dep-no-repo", "LOW", manifest, 1, f"npm package '{name}' lists no repository or homepage",
                                "Hard to verify provenance.", "Check the publisher and source before trusting it.", ""))
        try:
            dl = http_json("https://api.npmjs.org/downloads/point/last-week/" + name.replace("/", "%2F")).get("downloads")
            if isinstance(dl, int) and dl < 200:
                scanner.add(Finding("dep-low-usage", "MEDIUM", manifest, 1,
                                    f"npm package '{name}' has very low usage ({dl} downloads last week)",
                                    "Hallucinated names that an attacker (or researcher) later registers look exactly like this.",
                                    "Confirm it is the package you meant: publisher, repository, and what the code actually imports.", ""))
        except Exception:
            pass  # download stats are an optional signal
    for name, (spec, manifest) in list(scanner.deps["pypi"].items())[:max_pkgs]:
        try:
            data = http_json(f"https://pypi.org/pypi/{name}/json")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                scanner.add(Finding("dep-not-found", "BLOCKER", manifest, 1, f"PyPI package '{name}' does not exist",
                                    "A hallucinated name can be registered by an attacker.", "Remove or replace with the real package.", ""))
            else:
                notes.append(f"pypi {name}: HTTP {e.code}")
            continue
        except Exception as e:
            notes.append(f"registry unreachable ({type(e).__name__}); skipped remaining PyPI checks")
            break
        times = [f.get("upload_time_iso_8601") for files in (data.get("releases") or {}).values() for f in files if f.get("upload_time_iso_8601")]
        if times:
            try:
                first = min(datetime.fromisoformat(t.replace("Z", "+00:00")) for t in times)
                age = (now - first).days
                if age < 30:
                    scanner.add(Finding("dep-very-new", "HIGH", manifest, 1, f"PyPI package '{name}' was first published {age} days ago",
                                        "Brand-new packages are the slopsquatting signature.",
                                        "Confirm this is the intended package before keeping it.", ""))
            except Exception:
                pass
    return notes


# ---------------------------------------------------------------- output
def dedupe(findings):
    seen, out = set(), []
    for f in findings:
        k = (f.rule, f.file, f.line, f.title)
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def render_text(scanner, findings, notes, args):
    counts = defaultdict(int)
    for f in findings:
        counts[f.sev] += 1
    out = [f"ship-safe scan: {scanner.root}",
           f"files scanned: {len(scanner.text_cache)}   suppressed: {scanner.suppressed}",
           "findings: " + "  ".join(f"{k}={counts.get(k, 0)}" for k in SEV)]
    verdict = ("BLOCKED" if counts["BLOCKER"] else "FIX BEFORE LAUNCH" if counts["HIGH"]
               else "REVIEW" if counts["MEDIUM"] else "NO AUTOMATED FINDINGS")
    out.append(f"verdict: {verdict}  (heuristic scan; absence of findings is not proof of safety)")
    out.append("")
    shown, limit = 0, args.max_findings
    for sev in SEV:
        if shown >= limit:
            break
        group = [f for f in findings if f.sev == sev]
        if not group:
            continue
        out.append(f"== {sev} ({len(group)}) ==")
        for f in group:
            if shown >= limit:
                break
            loc = f"{f.file}:{f.line}" if f.line else f.file
            out.append(f"[{f.rule}] {loc}  {f.title}")
            if f.evidence:
                out.append(f"    > {f.evidence}")
            if f.why:
                out.append(f"    why: {f.why}")
            if f.fix:
                out.append(f"    fix: {f.fix}")
            shown += 1
        out.append("")
    if len(findings) > shown:
        out.append(f"... {len(findings) - shown} more; rerun with --max-findings or --json")
        out.append("")
    if scanner.routes:
        total = len(scanner.routes)
        covered = sum(1 for r in scanner.routes if r["auth_evidence"])
        out.append(f"== Entry-point inventory: {covered}/{total} show auth evidence (heuristic; verify by reading) ==")
        for r in sorted(scanner.routes, key=lambda x: (x["auth_evidence"], x["file"]))[:60]:
            flag = "auth?" if r["auth_evidence"] else "NO-AUTH-EVIDENCE"
            out.append(f"  {r['method']:<7} {r['route']:<40} {flag:<17} {r['file']}")
        if total > 60:
            out.append(f"  ... {total - 60} more (see --json)")
        out.append("")
    out += [f"note: {n}" for n in notes]
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Heuristic security scan for AI-generated apps")
    ap.add_argument("root")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-on", default="high", choices=["blocker", "high", "medium", "low", "never"])
    ap.add_argument("--check-registry", action="store_true", help="verify npm/PyPI dependencies exist and are not brand new (network)")
    ap.add_argument("--history", action="store_true", help="scan recent git history for high-confidence secrets")
    ap.add_argument("--exclude", nargs="*", default=[], help="glob(s) of paths to skip (a trailing / skips a whole folder)")
    ap.add_argument("--max-findings", type=int, default=200)
    args = ap.parse_args()

    if not os.path.isdir(args.root):
        print(f"not a directory: {args.root}", file=sys.stderr)
        sys.exit(2)

    sc = Scanner(args.root, args.exclude).run()
    notes = []
    if args.check_registry:
        notes += check_registry(sc)
    if args.history:
        n = scan_history(sc.root, sc)
        if n:
            notes.append(n)
    findings = dedupe(sc.findings)
    findings.sort(key=lambda f: (SEV[f.sev], f.file, f.line))

    if args.json:
        print(json.dumps({
            "root": sc.root,
            "summary": {k: sum(1 for f in findings if f.sev == k) for k in SEV},
            "findings": [f.as_dict() for f in findings],
            "entry_points": sc.routes,
            "notes": notes,
            "suppressed": sc.suppressed,
        }, indent=2))
    else:
        print(render_text(sc, findings, notes, args))

    if args.fail_on != "never":
        limit = SEV[args.fail_on.upper()]
        if any(SEV[f.sev] <= limit for f in findings):
            sys.exit(1)


if __name__ == "__main__":
    main()
