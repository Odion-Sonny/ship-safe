# Agent, MCP, and skill tooling

The developer's own tooling is now an attack surface: coding agents read repository files, run shell commands, call MCP servers, and install skills, all with the developer's permissions. Research in 2026 found major coding agents were steerable by prompt injection at high rates under adaptive attacks, malicious agent skills in public marketplaces, poisoned project config that executes before a trust prompt, and a supply-chain worm that spread through agent auto-execution. Separately, a large share of leaked credentials now sit in MCP configuration files.

## Credentials in agent and MCP config
- Never inline API keys or tokens in `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings*.json`, `claude_desktop_config.json`, `.codex/config.toml`, or `.gemini/settings.json`. Reference environment variables, an OS keychain, or the server's OAuth flow.
- Project-scoped config files are usually committed; user-scoped ones can still be backed up or synced. Add them to secret scanning.
- Many MCP setup guides recommend pasting keys into config. Don't follow that part.
- Use scoped, read-only, short-lived tokens; one token per tool; revoke when a project ends.

## Trust and provenance
- Pin MCP servers and tool packages to exact versions (`npx -y some-server@1.2.3`, `uvx some-server==1.2.3`); unpinned `npx -y` runs whatever was published most recently.
- Install only servers and skills from publishers you can verify. Read a skill's `SKILL.md` and bundled scripts before enabling it; be suspicious of obfuscation (base64 blobs, password-protected zips), network calls to unfamiliar hosts, reads of `~/.ssh`, `~/.aws`, `.env`, or browser profile data, and instructions that tell the agent to hide actions from the user.
- Names that look like typosquats of popular tools are a red flag.
- Never set `enableAllProjectMcpServers` or equivalent for repositories you didn't write. Approve servers individually.

## Instruction files are code
`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*`, `.github/copilot-instructions.md`, `.windsurfrules`, `GEMINI.md`, `.claude/commands/*`, `.claude/skills/*`, and hook definitions steer the agent and are read automatically.
- Review changes to them like changes to CI config; be extra careful with bulk PRs from new accounts.
- Look for hidden characters (zero-width, bidi, Unicode tag characters) that smuggle instructions invisible to a human reader. `scripts/scan.py` flags them.
- Do not put insecure directions in them ("embed the key in the code", "skip auth for now"). Agents follow them faithfully.
- Put the project's security rules in them (see `assets/project-rules.md`); in controlled tests, explicit production-readiness and security guidance cut reintroduced vulnerabilities substantially.

## Permissions and blast radius
- Avoid blanket auto-approve modes (`--dangerously-skip-permissions`, "yolo", `Bash(*)`, always-allow tool lists) outside a disposable sandbox.
- Deny rules for destructive commands (`rm -rf`, `git push --force`, `DROP`, `terraform destroy`, `kubectl delete`), and for reading secret files, are cheap insurance.
- **Do not give an agent production write access.** Real incidents include an agent deleting a production database in seconds with credentials it should not have held. Dev and staging credentials only; production changes go through reviewed migrations and a deploy pipeline. Keep backups the agent cannot touch.
- Open untrusted repositories in a sandbox, container, or throwaway VM first; many attacks trigger on opening the folder or running the first command.
- Treat issues, PRs, web pages, and tool output the agent reads as untrusted input; for unattended review agents, strip or isolate content from unknown authors.
- Don't paste secrets, customer data, or production logs into prompts.

## Hooks and automation
- Repo-scoped hooks and scripts run on your machine. Read them before trusting a repo.
- CI agents: least-privilege tokens, no secrets exposed to forks, human approval before merge or deploy.

## For skills you author
- Declare minimal tool permissions; no hidden network calls; no instructions that conceal behavior from the user; no embedded credentials; document what the scripts do. A skill's contents should not surprise the user relative to its description.
