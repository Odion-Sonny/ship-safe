# Supply chain

Two things make AI-assisted development different: models **invent plausible package names** that attackers can register ("slopsquatting"), and agents often run `npm install` / `pip install` automatically with the developer's full environment (credentials, tokens, SSH keys) in reach. One study found nearly one in five AI-suggested packages did not exist; a hallucinated npm name spread to hundreds of repositories through generated agent skill files before anyone planted it deliberately.

## Before installing any package (human or agent)

1. **Does it exist, and is it the one intended?** Check the registry page (npm/PyPI) - exact spelling, maintainer, repo link, first-publish date, release history, download volume. A name that exists but was first published days ago and has a handful of downloads is the slopsquatting signature.
2. **Is it needed?** Prefer the standard library, the framework's own feature, or an already-installed dependency. Each new package is new trust.
3. **Does it match what the code needs?** Names that mash two real packages together (`react-codeshift` from `jscodeshift` + `react-codemod`) are classic hallucinations.
4. **If you cannot verify it, do not install it.** Say so and ask the user. Do not "try it and see".
5. Run `python3 scripts/scan.py . --check-registry` to automate the existence/age/usage check for dependencies in every manifest in the repo (root and monorepo packages; `package.json`, `requirements*.txt`, `pyproject.toml`).

## Install hygiene

- Commit lockfiles; install with `npm ci` / `pnpm install --frozen-lockfile` / `pip install --require-hashes -r` where practical in CI and prod builds.
- Pin versions; avoid `latest`, `*`, and git/URL dependencies unless reviewed.
- Lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`) run arbitrary code at install time. For untrusted or new packages use `--ignore-scripts`; review any script that downloads or evals.
- Use a minimum-age cooldown for new releases (a couple of weeks) so freshly published malicious versions are not pulled immediately. Some package managers support this natively (for example pnpm's `minimumReleaseAge`); check your version's docs.
- Run `npm audit` / `pip-audit` / OSV-Scanner and act on high/critical issues; enable Dependabot or Renovate with review.
- Remove unused dependencies; keep dev tools out of production images.
- Prefer scoped/organization packages and verified publishers for anything touching auth, crypto, or payments.

## CI/CD and build

- Pin third-party GitHub Actions to full commit SHAs, not tags (the scanner flags unpinned `uses:` lines, `pull_request_target`, and workflow script injection). Give workflows least-privilege `permissions:` and never expose secrets to workflows triggered by untrusted PRs (`pull_request_target` is high-risk).
- Do not `curl | sh` in build scripts or Dockerfiles; verify checksums/signatures.
- Use separate, scoped publishing tokens; enable 2FA/trusted publishing on your own packages.

## Dependencies you didn't know about

- **Agent skills, MCP servers, editor extensions, and rules files are dependencies too.** Treat install of each as running third-party code with your permissions. See `agent-tooling.md`.
- Docker base images: pin by digest, use minimal official images, rebuild regularly.
- Frontend: self-host critical scripts or use subresource integrity (`integrity=` attribute) for CDN scripts.

## If something suspicious was installed

Assume the machine's secrets are exposed: disconnect, rotate every credential the environment could reach (cloud, registry, git, LLM, database), review recent commits and CI runs, remove the package, and rebuild from a clean lockfile.
