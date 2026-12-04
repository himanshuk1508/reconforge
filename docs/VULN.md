# Vulnerability Intelligence

Vulnerability-intelligence modules query public vulnerability databases or run
opt-in checks against authorized targets. They record potential exposures, CVSS
scores, weakness classifications, and reference links without performing exploit
payload delivery, credential attacks, or destructive actions.

Phase 7 is complete for the vulnerability-intelligence modules documented here.
`vuln.cve`, `vuln.nuclei`, and `vuln.config` are implemented.

## Modules

| Slug | Name | Source | Requires network | Needs a provider | Needs authorization |
| --- | --- | --- | --- | --- | --- |
| `vuln.cve` | NVD CVE intelligence | NIST NVD REST API 2.0 | Yes | `nvd` | No |
| `vuln.nuclei` | Nuclei template scanning | Operator-supplied templates | Yes | None | Yes |
| `vuln.config` | Configuration analysis | Earlier header, TLS, and fuzz assets | No | None | No |

`vuln.cve` and `vuln.config` are included by the `deep` profile through the
`vuln` category; `vuln.nuclei` is also included but skips unless templates are
configured. Each can be invoked directly with `--module <slug>`. `vuln.cve` makes
no requests to the target and does not require `--authorized`; `vuln.nuclei`
requires `--authorized` because it runs an external tool against the target;
`vuln.config` is network-free.

## `vuln.cve`

The `vuln.cve` module performs two safe lookup modes through the `nvd` provider:

1. **Explicit CVE lookups:** retrieves specific CVE identifiers configured in `cve_ids`.
2. **Technology correlation:** reads the versioned `technology` assets emitted earlier in the scan (by `active.tech`), converts them to application CPE 2.3 prefixes using a curated technology-to-CPE mapping table, and queries NVD for version-matched CVE records.

### Safety and validation controls

- **Vulnerable CPE filtering:** NVD search results include non-vulnerable CPE references (for example, fixed versions or parent configurations). `vuln.cve` inspects NVD's `configurations` array and requires at least one `vulnerable: true` CPE match matching the requested vendor and product before reporting a CVE.
- **Version matching:** concrete versions (e.g. `2.4.49`) are checked against exact matches and NVD version bounds (`versionStartIncluding`, `versionEndExcluding`, etc.).
- **Conservative confidence:** findings derived from exact version or range matches are scored `medium` confidence; explicit ID lookups or product-only matches are scored `low` confidence. A correlation is presented as a lead for operator review, never as proof of exploitability.
- **CISA KEV integration:** when NVD flags a CVE as listed in CISA's Known Exploited Vulnerabilities catalog (`cisaExploitAdd`), the module adds `cisa-kev` tags and includes the required action and due date in the finding evidence without artificially inflating severity.
- **No target traffic:** all queries are sent to `services.nvd.nist.gov`.

### Config keys

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `cve_ids` | `[]` | list of CVE strings (max 50) | Explicit CVE identifiers to look up directly (e.g. `CVE-2021-44228`). |
| `cpes` | `[]` | list of CPE 2.3 strings (max 20) | Explicit CPE 2.3 prefixes to query (e.g. `cpe:2.3:a:apache:http_server:2.4.49`). |
| `match_technologies` | `true` | boolean | Correlate `technology` assets discovered by `active.tech`. |
| `max_technologies` | `10` | `1`–`50` | Maximum distinct technologies processed from earlier phases. |
| `max_versions_per_technology` | `2` | `1`–`5` | Maximum versions per technology queried against NVD. |
| `max_cpes` | `20` | `1`–`100` | Maximum total CPE queries sent to NVD per run. |
| `max_cves_per_technology` | `10` | `1`–`50` | Maximum CVE results requested per CPE query. |
| `max_cves` | `50` | `1`–`200` | Maximum total CVE findings and assets reported. |
| `include_rejected` | `false` | boolean | Include CVE records flagged by NVD as `Rejected`. |

### Curated CPE Mapping Table

To avoid guessing vendor/product names, `vuln.cve` maps the signature display names from `active.tech` to verified CPE 2.3 application prefixes:

| Technology Name | CPE Vendor | CPE Product |
| --- | --- | --- |
| `Nginx` | `f5` | `nginx` |
| `Apache HTTP Server` | `apache` | `http_server` |
| `Microsoft IIS` | `microsoft` | `internet_information_services` |
| `PHP` | `php` | `php` |
| `WordPress` | `wordpress` | `wordpress` |
| `Drupal` | `drupal` | `drupal` |
| `jQuery` | `jquery` | `jquery` |
| `Angular` | `google` | `angular` |
| `React` | `facebook` | `react` |
| `Vue.js` | `vuejs` | `vue.js` |
| `Bootstrap` | `getbootstrap` | `bootstrap` |
| `OpenResty` | `openresty` | `openresty` |
| `Caddy` | `caddyserver` | `caddy` |
| `Gunicorn` | `gunicorn` | `gunicorn` |
| `Uvicorn` | `encode` | `uvicorn` |
| `Express` | `expressjs` | `express` |
| `Next.js` | `vercel` | `next.js` |
| `Nuxt` | `nuxt` | `nuxt` |
| `Envoy` | `envoyproxy` | `envoy` |
| `Varnish` | `varnish-cache` | `varnish` |

Technologies without a curated mapping or without a detected version are reported in module notes and skipped safely.

### Authentication and pacing

NVD API 2.0 enforces strict rate limits on anonymous requests. The `nvd` provider implements automatic pacing:

- **Anonymous tier:** max 1 request every 6.0 seconds (~5 requests per 30 seconds).
- **Authenticated tier:** max 1 request every 0.6 seconds (~50 requests per 30 seconds).

To configure an API key, declare the environment variable name:

```yaml
providers:
  nvd:
    token_env: NVD_API_KEY
```

```bash
export NVD_API_KEY=...   # optional free API key from nvd.nist.gov
reconforge scan example.com -m active.ports -m active.services -m active.http -m active.tech -m vuln.cve --authorized
```

Provider responses are cached in SQLite for **24 hours**. Cache hits return instantly and never pay the delay window. The API key is sent in the `apiKey` request header and is never written to log files, database payloads, or report outputs.

## `vuln.nuclei`

Runs the external [Nuclei](https://github.com/projectdiscovery/nuclei) binary
against in-scope targets using **only templates the operator supplies**. The
module never downloads templates, never enables out-of-band interaction
(`-no-interactsh`), never disables the update check, and never interprets a
template result as an exploit.

Safety controls:

- The module skips cleanly when the binary is absent, `config.tools.enabled` is
  `false`, no templates are configured, or the scan is offline.
- Every template file or directory is resolved locally, hashed with SHA-256, and
  logged with its source path before the process starts. The digest is also
  stored in finding evidence so a report can be tied to the exact inputs.
- Targets come from in-scope URL assets emitted by `active.http`, or the target
  root when no URL assets exist. Each target host is revalidated through the
  scope guard and must resolve to an allowed address before it is passed to
  Nuclei. Hosts outside scope or resolving to denied addresses are dropped.
- The process is invoked with an argument array (never a shell), runs with a
  bounded wall-clock timeout, and its stdout is capped before JSONL parsing.
- Only metadata is retained: template id, name, severity, matched URL, matcher,
  type, tags, references, and bounded extracted values. Raw requests and
  responses are not stored.

Templates are separate works of authorship with their own licences. Review any
template before running it, and only use templates you are authorized to run.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `templates` | `[]` | list of paths | Template files or directories. Required to run. |
| `severity` | `[]` | `info`, `low`, `medium`, `high`, `critical`, `unknown` | Optional severity filter passed to Nuclei. |
| `max_targets` | `25` | `1`–`200` | Maximum in-scope targets passed to Nuclei. |
| `max_results` | `200` | `1`–`1000` | Maximum parsed results turned into findings. |
| `timeout_s` | `300` | `1`–`3600` | Wall-clock limit for the whole process. |
| `request_timeout_s` | `10` | `1`–`60` | Per-request timeout passed to Nuclei. |
| `rate_limit` | `50` | `1`–`1000` | Requests per second passed to Nuclei. |

## `vuln.config`

Consolidates configuration observations from data collected earlier in the
scan. It is network-free and does not re-contact the target.

- **Headers:** reads the `missing_security_headers` and
  `weak_security_headers` attributes that `active.headers` stored on URL assets.
- **TLS:** reads `tls_weak_protocol`, `tls_expired`, `tls_expiring`, and
  `tls_trusted` from `service` assets emitted by `active.tls`.
- **Exposed files:** reads confirmed URLs from `fuzz.discovery`,
  `fuzz.backups`, `fuzz.js`, `fuzz.api`, and `fuzz.recursive`, and matches the
  path against a narrow set of sensitive names (`.env`, Git/SVN metadata,
  `web.config`, `phpinfo.php`, `server-status`, private-key and credential file
  names, backups, and editor files). A match is an observation, not proof that
  the file contains secrets; the response is not downloaded again.

The module emits `vuln.config.headers`, `vuln.config.tls`, and
`vuln.config.exposed_files` summary findings plus per-item findings. Configure
`max_urls` (default `500`), `check_headers`, `check_tls`, `check_exposed_files`,
and `max_findings_per_category` (default `50`).

## Commands

```bash
# Explicit CVE lookup without target traffic
reconforge scan example.com --module vuln.cve -o "vuln.cve.cve_ids=[CVE-2021-44228]"

# Explicit CPE lookup
reconforge scan example.com --module vuln.cve -o "vuln.cve.cpes=[cpe:2.3:a:apache:http_server:2.4.49]"

# Full pipeline: active tech fingerprinting + NVD CVE correlation
reconforge scan example.com -m active.ports -m active.services -m active.http -m active.tech -m vuln.cve --authorized

# Run operator-supplied Nuclei templates against authorized in-scope targets
reconforge scan example.com -m active.http -m vuln.nuclei \
  -o "vuln.nuclei.templates=[/path/to/templates]" --authorized

# Consolidate header, TLS, and exposed-file findings from earlier modules
reconforge scan example.com -m active.ports -m active.services -m active.http \
  -m active.headers -m active.tls -m vuln.config --authorized

# Deep profile includes vuln.cve and vuln.config; vuln.nuclei skips without templates
reconforge scan example.com --profile deep --authorized
```

## Not implemented yet

Broader cross-source exposure correlation and reporting remain planned for later
phases. See [ROADMAP.md](ROADMAP.md).
