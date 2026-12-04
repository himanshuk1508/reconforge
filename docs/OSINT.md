# OSINT

OSINT modules answer questions about a target from **public third-party
sources**. They never send traffic to the target, never authenticate against it,
and never execute downloaded code. Like passive modules, they are safe to run
before active testing, but they are still bounded, attributed, and cached.

Phase 7 is in progress. `osint.github` is implemented; the remaining OSINT and
vulnerability-intelligence modules listed in [ROADMAP.md](ROADMAP.md) are not.

## Modules

| Slug | Name | Source | Requires network | Needs a provider | Needs authorization |
| --- | --- | --- | --- | --- | --- |
| `osint.github` | GitHub public intelligence | GitHub REST search API | Yes | `github` | No |
| `osint.cloud` | Cloud public intelligence | GitHub REST search API | Yes | `cloud` | No |
| `osint.company` | Public company intelligence | Wikipedia API | Yes | `wikipedia` | No |
| `osint.historical` | Historical asset discovery | CT and Wayback correlation | No | None | No |

`osint.github` is selected by the `passive`, `standard`, and `deep` profiles
through the `osint` category, and explicitly by `safe`. It is excluded by offline
mode because it requires network access, even though it never contacts the
target.

## `osint.github`

Sends one repository-search query to the GitHub REST API:

```text
"<target>" in:name,description is:public
```

Only metadata from repositories that are explicitly public is read. The
`is:public` qualifier keeps private repositories out of the cached raw response
even when a token is configured; the parser also drops any entry whose `private`
flag is not explicitly `false`. The module:

- records each repository as a `url` asset, marked in scope only when the
  workspace scope actually includes `github.com`;
- records the owning account as an `organization` asset when GitHub reports the
  owner type as `Organization` (user accounts are kept in finding evidence, not
  mislabelled as organizations);
- emits one informational finding per repository with the description, language,
  topics, stars, forks, archive/fork state, and update time;
- scores the association `medium` when the target text appears in the repository
  name and `low` when it appears only in the description.

A repository mentioning the target is **not** proof of ownership, affiliation, or
vulnerability. Findings are leads for review.

Config keys:

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `max_results` | `25` | `1`–`100` | Maximum repositories requested and reported. |
| `include_forks` | `false` | boolean | Report forks instead of filtering them. |
| `include_archived` | `true` | boolean | Report archived repositories. |

The module also drops results that do not contain the target text after GitHub's
fuzzy matching, and it never returns private repositories.

## `osint.cloud`

Sends one repository-search query to the GitHub REST API specifically looking
for cloud-related metadata and container registry references mentioning the
target:

```text
"<target>" in:name,description
```

The module:

- records each repository as a `url` asset;
- emits one informational finding per repository with description, language,
  stars, forks, and fork/archived state;
- scores the association `medium` when the target text appears in the repository
  name and `low` when it appears only in the description.

Config keys:

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `max_results` | `25` | `1`–`100` | Maximum repositories requested and reported. |
| `include_forks` | `false` | boolean | Report forks instead of filtering them. |
| `include_archived` | `true` | boolean | Report archived repositories. |

### Authentication and quotas

Configured similarly to `osint.github`, but using the `cloud` provider entry:

```yaml
providers:
  cloud:
    token_env: CLOUD_TOKEN
```

A `401`/`403` response is reported as a provider error; a `429` response
produces a `partial` result. Provider responses are cached for six hours.

### Authentication and quotas

Anonymous GitHub search is heavily rate-limited. To use a token, declare only
the **name** of the environment variable:

```yaml
providers:
  github:
    token_env: GITHUB_TOKEN
```

```bash
export GITHUB_TOKEN=...   # never commit this value
reconforge scan example.com --module osint.github
```

`SecretStore` resolves the value at runtime. The token is never written to
configuration output, logs, the database, reports, or the provider cache. Cached
results are separated between authenticated and anonymous searches so a token
run does not hide the anonymous quota state, but the cache key never contains the
secret. A classic token with no scopes, or a fine-grained token with
public-repository read access, is sufficient; do not grant write scopes.

A `401`/`403` response is reported as a provider error; a `429` response produces
a `partial` result with an actionable note. Provider responses are cached for six
hours per request.

### Privacy

- The target domain is sent to `api.github.com`. Nothing about the target's
  infrastructure is sent.
- No repository is cloned, no archive is downloaded, and no file content is
  fetched. Only the JSON search response is read.
- GitHub sees the query and, when configured, the token. Review GitHub's terms
  and API quotas before using a token in a shared environment.

## Commands

```bash
# One module.
reconforge scan example.com --module osint.github

# The safe profile includes it alongside the passive modules.
reconforge scan example.com --profile safe

# Machine-readable output.
reconforge --json scan example.com --module osint.github
```

`osint.github` performs no target requests, so it does not require `--authorized`.
The workspace scope still decides whether a discovered GitHub URL is stored as
in scope, and scope never widens automatically.

## Related vulnerability intelligence

`vuln.cve` uses the same provider transport but queries the NIST NVD API rather
than GitHub. It is documented separately in [VULN.md](VULN.md).

## Not implemented yet

The following Phase 7 capabilities are planned and are **not** available:
document metadata extraction, domain/email/company intelligence, historical asset
correlation, opt-in cloud exposure indicators, Nuclei integration, broader
exposure correlation, and configuration analysis findings. See
[ROADMAP.md](ROADMAP.md).
