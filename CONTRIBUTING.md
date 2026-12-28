# Contributing to ReconForge

Thank you for your interest in improving ReconForge. The project exists to make
**authorized** reconnaissance repeatable, bounded, and auditable. Contributions
that add exploitation, credential attacks, password spraying, denial of service,
persistence, or evasion capabilities are out of scope and will not be accepted.

Read [AGENTS.md](AGENTS.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/ROADMAP.md](docs/ROADMAP.md), and [docs/API.md](docs/API.md) before making
a substantial change. They define the module contract, dependency direction,
safety rules, and the frozen 1.x public interface.

## Development setup

ReconForge targets Linux with Python 3.12 or newer. Develop on Linux or WSL,
even if you use another operating system for editing.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
reconforge doctor --no-tools
```

The optional browser extra is only needed for screenshot work:

```bash
python -m pip install -e ".[browser]"
playwright install chromium
```

## Quality gates

Run these before opening a pull request. All four must pass:

```bash
ruff check .
ruff format --check .
mypy src
pytest -q -m "not network and not external_tool"
```

`pytest -q` runs the default offline suite too. Tests marked `network` or
`external_tool` are opt-in and must skip cleanly in a fresh environment. Unit
tests must not touch the network; freeze or mock HTTP, DNS, subprocesses, and
browser calls. Reproduce a bug in a failing test before fixing it.

## What makes a good change

- **Keep the module contract.** Every module subclasses `BaseModule`, declares
  its metadata and config, and returns the standardized result envelope.
- **Scope is a dependency.** Network access goes through the shared scoped
  client/guard. Never add a raw network call or bypass per-hop validation.
- **Persistence belongs to the engine.** Modules return data and do not open
  SQLite connections directly.
- **External tools stay optional.** Detect them, use argument arrays (never
  `shell=True`), enforce timeouts, bound output, and parse untrusted output
  defensively.
- **No secrets or placeholder modules.** Never commit tokens, credentials,
  private hostnames, or customer data. Tests use obvious fake values. Do not add
  empty stubs or claim untested behaviour.
- **Bounds everywhere.** Treat responses, certificates, HTML, tool output, and
  configuration as untrusted input. Bound sizes, validate types, and raise
  specific `ReconForgeError` subclasses with actionable messages.
- **Async on the hot path.** Use async I/O; push blocking work through
  `asyncio.to_thread`. Do not call `time.sleep` in async code.
- **Respect the API freeze.** Additive changes are welcome in 1.x. Renaming,
  removing, or changing the meaning of a documented interface requires a major
  version and deprecation path first.

## Tests and documentation

Every behaviour change needs tests and documentation in the same pull request:

- Unit tests for normalization, bounds, and error handling; integration tests
  for multi-component workflows.
- Update the relevant `docs/` page, `docs/MODULES.md` for module catalogue
  changes, `docs/THIRD_PARTY.md` for dependency changes, and
  [CHANGELOG.md](CHANGELOG.md) for user-visible changes.
- Keep `README.md` status accurate. If something is deferred or unverified, say
  so explicitly.
- For release-affecting changes, review [docs/RELEASE.md](docs/RELEASE.md).

## Commits and pull requests

- Branch from `main` using `feat/<scope>`, `fix/<scope>`, `docs/<scope>`, or
  `chore/<scope>`.
- Use Conventional Commits, for example `feat(module): add passive example` or
  `fix(scope): reject malformed redirect target`.
- Keep one logical change per commit; tests and docs travel with the code.
- Describe what changed, how you tested it, and any scope, authorization, or
  audit implications in the pull request template.
- Do not include unrelated formatting churn, generated build outputs, or local
  workspace data.

## Security reports

Do not open a public issue for a security vulnerability in ReconForge. Follow
[docs/SECURITY.md](docs/SECURITY.md) and [.github/SECURITY.md](.github/SECURITY.md).
Private vulnerability reporting must be configured by the repository owner on
the hosting platform; the current status is recorded in those documents.

## Licence

ReconForge is licensed under Apache-2.0. By contributing, you agree that your
contributions are licensed under the same terms. No separate contributor
licence agreement is required.
