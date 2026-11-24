# Vulnerability Intelligence

Vulnerability-intelligence modules query public vulnerability databases or run
opt-in checks against authorized targets. They record potential exposures, CVSS
scores, weakness classifications, and reference links without performing exploit
payload delivery, credential attacks, or destructive actions.

Phase 7 is in progress. `vuln.cve` is implemented; Nuclei integration, broader
exposure correlation, and configuration analysis findings listed in
[ROADMAP.md](ROADMAP.md) are planned.

## Modules

| Slug | Name | Source | Requires network | Needs a provider | Needs authorization |
| --- | --- | --- | --- | --- | --- |
| `vuln.cve` | NVD CVE intelligence | NIST NVD REST API 2.0 | Yes | `nvd` | No |

`vuln.cve` is included by the `deep` profile through the `vuln` category and can
be invoked directly with `--module vuln.cve`. Because it queries only NVD and makes no requests to the target, `vuln.cve` itself does not require `--authorized`. However, when `vuln.cve` correlates technologies, it seeds from `active.tech`, which does require `--authorized`.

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

## Commands

```bash
# Explicit CVE lookup without target traffic
reconforge scan example.com --module vuln.cve -o "vuln.cve.cve_ids=[CVE-2021-44228]"

# Explicit CPE lookup
reconforge scan example.com --module vuln.cve -o "vuln.cve.cpes=[cpe:2.3:a:apache:http_server:2.4.49]"

# Full pipeline: active tech fingerprinting + NVD CVE correlation
reconforge scan example.com -m active.ports -m active.services -m active.http -m active.tech -m vuln.cve --authorized

# Deep profile includes vuln.cve automatically
reconforge scan example.com --profile deep --authorized
```

## Not implemented yet

The following Phase 7 capability areas are planned and not yet implemented:
Nuclei template-based scanning, broader vulnerability exposure correlation, document metadata extraction, domain/email/company intelligence, historical asset correlation, and public cloud exposure indicators. See [ROADMAP.md](ROADMAP.md).
