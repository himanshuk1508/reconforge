# OSINT

OSINT modules answer questions about a target from **public third-party
sources**. They never send traffic to the target, never authenticate against it,
and never execute downloaded code. Like passive modules, they are safe to run
before active testing, but they are still bounded, attributed, and cached.

Phase 7 is complete for the OSINT modules documented here. `osint.github`,
`osint.cloud`, `osint.company`, `osint.documents`, `osint.historical`, and
`osint.buckets` are implemented. The vulnerability-intelligence modules are
documented separately in [VULN.md](VULN.md).

## Modules

| Slug | Name | Source | Requires network | Needs a provider | Needs authorization |
| --- | --- | --- | --- | --- | --- |
| `osint.github` | GitHub public intelligence | GitHub REST search API | Yes | `github` | No |
| `osint.cloud` | Cloud public intelligence | GitHub REST search API | Yes | `cloud` | No |
| `osint.company` | Public company intelligence | Wikipedia API | Yes | `wikipedia` | No |
| `osint.documents` | Document metadata extraction | Earlier document assets | No | None | No |
| `osint.historical` | Historical asset discovery | CT and Wayback correlation | No | None | No |
| `osint.buckets` | Public cloud bucket indicators | Name patterns, optional read-only probe | No (probe is opt-in) | None | Yes |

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

### Cloud authentication and quotas

Configured similarly to `osint.github`, but using the `cloud` provider entry:

```yaml
providers:
  cloud:
    token_env: CLOUD_TOKEN
```

A `401`/`403` response is reported as a provider error; a `429` response
produces a `partial` result. Provider responses are cached for six hours.

## `osint.company`

Sends a bounded search query to the public Wikipedia API and records matching
article titles, snippets, and URLs as `osint.company_profile` findings. It never
contacts the target. Findings are scored `low` confidence because an article that
mentions a company name is background context, not proof of ownership or
affiliation. Configure `max_results` (default `5`, bounds `1`–`20`).

## `osint.documents`

Parses metadata from document assets that earlier phases already collected. It
reads only bounded raw bytes attached to a `document` or document-like `url`
asset, uses regular expressions to extract the standard PDF info dictionary
(`Title`, `Author`, `Creator`, `Producer`, `CreationDate`, `ModDate`), and never
downloads, executes, or renders a document. Configure `max_documents` (default
`20`, bounds `1`–`100`), `extract_author`, and `extract_producer`.

## `osint.historical`

Correlates host assets that earlier passive modules (`passive.ct` and
`passive.wayback`) recorded. A host that appears in more than one historical
source is emitted as a confidence-`medium` `osint.historical_asset` finding and a
new host asset. The module is network-free and uses only assets already in the
scan, so it cannot discover anything the passive phase did not collect. Configure
`max_correlations` (default `50`, bounds `1`–`500`).

## `osint.buckets`

Derives plausible cloud bucket and container names from the target domain
(`example`, `example-com`, `example-assets`, and similar variants, plus
operator-supplied `extra_names`). By default it only emits `cloud_resource`
assets and informational candidate findings; no network request is made.

Set `verify_public: true` to send one read-only metadata request per candidate
through the provider transport's allowlisted, rate-limited, size-capped GET
probe. Verification uses only `GET`, never writes, never lists object names, and
never downloads object content. A `200` response is reported as a public listing,
`403`/`401` as a name that exists but is private, and `404` as not found. A public
result is a **potential** exposure: the bucket name is a guess derived from the
domain, so confirm ownership before acting.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `providers` | `["aws", "gcs", "azure"]` | subset of those names | Cloud naming patterns to generate. |
| `extra_names` | `[]` | list of strings | Additional bucket or container names to include. |
| `max_candidates` | `40` | `1`–`500` | Maximum candidate names kept. |
| `max_probes` | `60` | `1`–`500` | Maximum verification requests per run. |
| `verify_public` | `false` | boolean | Opt in to read-only metadata probes. |
| `request_timeout_s` | `5.0` | `0.5`–`30` | Timeout for each verification request. |

`osint.buckets` declares `requires_authorization = true` because verification is
an active third-party request. Candidate-only runs still require `--authorized`
when the module is selected directly; the `safe` profile does not include it.

### GitHub authentication and quotas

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

`osint.github`, `osint.cloud`, `osint.company`, `osint.documents`, and
`osint.historical` perform no target requests and do not require `--authorized`.
`osint.buckets` requires `--authorized` because it can send opt-in read-only
requests to third-party cloud endpoints. The workspace scope still decides
whether a discovered third-party URL is stored as in scope, and scope never
widens automatically.

## Related vulnerability intelligence

`vuln.cve`, `vuln.nuclei`, and `vuln.config` use the same provider transport or
consume the same earlier-phase assets. They are documented separately in
[VULN.md](VULN.md).

## Not implemented yet

Broader exposure correlation across all vulnerability-intelligence sources and
reporting remain planned for later phases. See [ROADMAP.md](ROADMAP.md).
