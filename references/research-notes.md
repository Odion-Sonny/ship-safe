# Research notes behind this skill

Compiled December 2026 from public studies, advisories, and incident reports. Read this when you need to justify a rule to a user, or to refresh the skill with newer data. Figures are from the cited sources and have different methods; treat them as direction, not precision.

## What people vibe-code most

- **Web apps dominate overwhelmingly.** In a corpus of 9,041 open-source repositories that were at least 90% AI-authored (Claude Code and Lovable fingerprints), about 96% were web apps; games were next at about 1%. Dominant stack: JavaScript/TypeScript, React, Vite, Tailwind CSS, shadcn/ui. Median repo about 8,000 lines built over about 8 days; about 11% had a live public deployment. (Deng et al., arXiv 2606.23130, v4)
- **Typical use cases** (anecdotal, from a 1,000+ response survey of non-engineers): personal trackers (health, fitness, habits, parenting), family and kid tools, small business and workplace productivity tools and internal dashboards, Chrome extensions, AI-powered "wrappers" (recipes, stories, meal planners), scheduling and meeting-prep automations, casual games. Favorite tools named: Cursor, Claude Code, Replit, Lovable, then v0, Bolt, ChatGPT. (Lenny's Newsletter survey, 2025)
- **Typical backend**: hosted BaaS, with Supabase prominent in Lovable/Bolt-style apps, called directly from the browser.
- **Caveats**: the quantitative corpus covers only two tools and only public GitHub repos, so it under-represents mobile apps, private internal tools, and spreadsheet/automation "vibe coding". The survey is self-selected.

## What goes wrong, ranked

From the 200-app audit (1,186 validated vulnerabilities, 91% of apps had at least one, 65.8% Critical/High):

| OWASP category | share of findings | apps affected |
|---|---|---|
| Broken access control | 28.6% | 64% |
| Injection | 16.8% | 54% |
| Authentication failures | 14.8% | 51.5% |
| Cryptographic failures | 9.4% | 36.5% |
| Security misconfiguration | 9.1% | 36.5% |
| Supply-chain failures (incl. committed secrets) | 6.2% | 28% |
| Logging failures | 5.4% | 28.5% |
| Insecure design | 5.2% | 25% |
| Exception mishandling | 3.5% | 16% |
| Data integrity failures | 1.0% | 6% |

Backend code held about 53% of findings, frontend about 36%, configuration about 11%.

### Eight failure modes (why the above happens) and how this skill answers each

| Failure mode | Share of findings | Skill response |
|---|---|---|
| Hidden security rules (requirement never stated) | 55.5% | Explicit per-area checklists; default-deny; entry-point inventory |
| Demo-oriented design (placeholder crypto/auth) | 14.7% | Non-negotiable 4: no placeholders, fail closed |
| Incomplete change propagation | 9.3% | Non-negotiable 3; route/table inventory; coverage count |
| Function-fix side effects (weakening a control to clear an error) | 8.4% | Non-negotiable 2 |
| User-dependent security (gitignore, env, rotation left to the user) | 6.1% | Non-negotiable 8; gate section E |
| Forgotten obligations (TODOs that ship) | 4.2% | Gate section B; scanner TODO-near-auth rule |
| Hallucination (fake APIs, ineffective security calls) | 1.1% | Non-negotiable 7; verify crypto/package names |
| Insecure instructions followed literally | 0.8% | Non-negotiable 6; scanner checks rules files |

Two behavioral results shaped the skill: (1) in about 21% of runs that reintroduced a vulnerability, the agent *recognized* the risk and shipped anyway, replacing a fix with a warning or comment, hence non-negotiable 5 (blockers, not notes); (2) a security-hardening skill and a "production-ready" prompt were the most effective mitigations (about 14 percentage points each), a very detailed technical prompt made things *worse* (the agent followed it more literally), and a stronger model alone did not reliably help. No condition eliminated the problem, and results varied run to run.

## Other evidence

- **Georgia Tech Vibe Security Radar**: CVEs traced to AI coding tools rose from 6 (Jan 2026) to 15 (Feb) to 35 (Mar); 74 confirmed through March 2026; researchers believe the true count is several times higher. Common classes: command injection, authentication bypass, SSRF.
- **Veracode** (100+ models, security-sensitive tasks): about 45% of generated samples contained OWASP Top 10 flaws, flat across test cycles; Java worst.
- **Escape.tech** (about 5,600 vibe-coded apps from major platforms): 2,000+ high-impact vulnerabilities, 400+ exposed secrets, 175 instances of exposed PII including medical and financial data. Independent scans show recurring Supabase RLS gaps, sequential-ID IDOR, LLM keys in public JS bundles, and APIs with no authentication.
- **CVE-2025-48757** (CVSS 9.3): insufficient RLS in databases behind Lovable-generated sites let unauthenticated users read arbitrary data; one early scan found 170 of 1,645 sampled apps exposed.
- **Moltbook (Jan-Feb 2026)**: a fully vibe-coded social network for AI agents exposed about 1.5 million API tokens, 35,000 emails, and private messages because RLS was off behind a public Supabase key; found by researchers within minutes.
- **GitGuardian State of Secrets Sprawl 2026**: 28.65M new secrets on public GitHub in 2025 (+34%); AI-service credential leaks +81%; public commits co-authored by Claude Code leaked at about 3.2% versus 1.5% baseline (a human-workflow effect, not only a tool effect); 24,008 unique secrets in public MCP config files (2,117 valid); 64% of valid secrets from 2022 still active in 2026.
- **Slopsquatting**: about one in five AI-suggested packages in one academic test did not exist; a hallucinated npm package (`react-codeshift`) spread to 237 repositories through generated agent skills; newer variants combine hallucination with prompt injection.
- **Agent tooling**: security research in 2026 reported coding agents being steerable by injected instructions at rates above 85% under adaptive attacks; poisoned project config executing before a trust prompt (e.g. CVE-2025-65099 in Claude Code); a marketplace scan finding dozens of malicious skills among thousands; and the Miasma supply-chain worm that abused agent auto-execution.

## Source quality notes

- Strongest: peer-reviewable or primary-data sources (the arXiv audit, Georgia Tech, GitGuardian, Wiz's Moltbook write-up, NVD entry for CVE-2025-48757).
- Useful but vendor-run: Veracode, Escape.tech, Snyk, OX Security, Forcepoint, CSA research notes. Methods and incentives differ.
- Weak: community checklists and blog scans with small samples, and statistics that circulate with inconsistent numbers (for example claims like "70% of Lovable apps"). Don't repeat those figures to users without a primary source. One independent 200-repo scan found about 48% of its Supabase apps had a serious database exposure; that is a small, unreviewed sample.
- The main audit's numbers changed between preprint versions (v2 vs v4: 90% vs 91% of apps; 76.7% vs 65.8% Critical/High); cite the latest version.
- Findings are dominated by two tools (Claude Code, Lovable) and by public, deployed web apps. Results may differ for other tools, mobile, or private apps.

## Keeping this current

Re-check: Georgia Tech Vibe Security Radar, OWASP Top 10 and OWASP Top 10 for LLM Applications, GitGuardian's annual report, Supabase/Firebase security docs, and advisories for the specific tools in use. Update `scripts/scan.py` rules when a new recurring pattern appears.
