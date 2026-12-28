## Summary

Describe the change and the problem it solves. Link related issues or roadmap
items where applicable.

## Testing

State the operating system and Python version used, and list the commands you
ran with their results.

- [ ] `ruff check .`
- [ ] `ruff format --check .`
- [ ] `mypy src`
- [ ] `pytest -q -m "not network and not external_tool"`
- [ ] New or changed behaviour is covered by tests

## Checklist

- [ ] Tests and documentation travel with this change
- [ ] No secrets, credentials, private hostnames, or customer data are included
- [ ] No exploitation, credential-attack, or destructive capability was added
- [ ] Scope, authorization, audit, and resource-bound implications were considered
- [ ] Public API changes follow the frozen contract in `docs/API.md` and include
      migration notes when required
- [ ] `docs/MODULES.md`, `docs/THIRD_PARTY.md`, `CHANGELOG.md`, or
      `docs/RELEASE.md` were updated when relevant
- [ ] Untested or deferred behaviour is explicitly marked as pending rather
      than claimed as complete
