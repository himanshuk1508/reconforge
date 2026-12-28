# ReconForge Report: Acme Lab

| Field | Value |
| --- | --- |
| Generated | 2026-01-16T12:00:00.000000Z |
| Schema version | 1 |
| Kind | reconforge.report |

## Workspace

| Field | Value |
| --- | --- |
| Name | Acme Lab |
| Slug | acme-lab |
| ID | ws_fixed |
| Created | 2026-01-10T09:00:00.000000Z |
| Updated | 2026-01-11T09:00:00.000000Z |
| Authorization reference | TICKET-123 |
| Scope digest | 91049ce9757426e22f1c059dab06622180a3bc2052f2b78861968860ee2258c4 |

## Authorization and Scope

> This report documents reconnaissance performed only within the scope recorded below and the workspace scope digest. Findings describe observations and potential issues; they are not proof of exploitability.

| Field | Value |
| --- | --- |
| Authorization reference | TICKET-123 |
| Authorization confirmed | yes |
| Scope digest | 91049ce9757426e22f1c059dab06622180a3bc2052f2b78861968860ee2258c4 |

| Scope rule | Value |
| --- | --- |
| Allow domain | example.com (subdomains: yes) |
| Allow IP/network | 93.184.216.0/24 |
| Allow ports | 80, 443 |
| Allow schemes | http, https |
| Allow methods | GET, HEAD |
| Deny domain | deny.example.com (subdomains: yes) |

## Scan

| Field | Value |
| --- | --- |
| ID | scan_fixed |
| Target | example.com |
| Profile | safe |
| Command | scan |
| Status | completed |
| Started | 2026-01-15T10:00:00.000000Z |
| Finished | 2026-01-15T10:00:30.000000Z |
| Scope digest | aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa |
| Authorization reference | TICKET-123 |
| Tool version | 0.1.0-test |

### Modules

| Module | Category | Status | Started | Finished | Metrics | Error |
| --- | --- | --- | --- | --- | --- | --- |
| passive.dns | passive | ok | 2026-01-15T10:00:25.000000Z | 2026-01-15T10:00:30.000000Z | {&quot;records&quot;:1,&quot;requests&quot;:2} | - |

## Methodology

1. **Inventory.** Workspace assets and findings were read from the local SQLite store without modifying scan state.
2. **Collection.** Scan scan_fixed ran profile safe against example.com using the scan command.
3. **Scope enforcement.** Every active network operation was validated against the recorded scope policy before execution, including redirects and resolved addresses.
4. **Confidence.** Findings record observations and inference with explicit severity and confidence; severity alone is not a claim of exploitability.
5. **Redaction.** Credential-shaped values, sensitive mapping keys, and sensitive URL query parameters were redacted before rendering.

## Summary

| Metric | Count |
| --- | --- |
| Scans | 1 |
| Assets | 3 |
| Findings | 2 |

### Assets by Kind

| Kind | Count |
| --- | --- |
| domain | 1 |
| subdomain | 1 |
| url | 1 |

### Findings by Severity

| Severity | Count |
| --- | --- |
| critical | 1 |
| high | 1 |

### Module Outcomes

| Status | Count |
| --- | --- |
| ok | 1 |

## Assets

Total stored assets: 3

Assets included: 3 (truncated: no)

| Kind | Value | In scope | First seen | Last seen | Attributes |
| --- | --- | --- | --- | --- | --- |
| domain | example.com | yes | 2026-01-15T10:00:30.000000Z | 2026-01-15T10:00:30.000000Z | {&quot;source&quot;:&quot;passive&quot;} |
| subdomain | api.example.com | yes | 2026-01-15T10:00:30.000000Z | 2026-01-15T10:00:30.000000Z | {} |
| url | https://api.example.com/v1?view=1 | yes | 2026-01-15T10:00:30.000000Z | 2026-01-15T10:00:30.000000Z | {} |

## Findings

Total stored findings: 2

Findings included: 2 (truncated: no)

| Severity | Count |
| --- | --- |
| critical | 1 |
| high | 1 |

### Critical (1)

#### Weak TLS protocol

| Field | Value |
| --- | --- |
| Severity | critical |
| Confidence | medium |
| Module | active.tls |
| Type | tls.weak_protocol |
| Asset | api.example.com |
| First seen | 2026-01-15T10:00:30.000000Z |
| Last seen | 2026-01-15T10:00:30.000000Z |
| Tags | tls |
| References | - |

The endpoint negotiated TLSv1.0.

Evidence: `{&quot;protocol&quot;:&quot;TLSv1.0&quot;}`

### High (1)

#### Missing security header

| Field | Value |
| --- | --- |
| Severity | high |
| Confidence | high |
| Module | active.headers |
| Type | headers.missing |
| Asset | example.com |
| First seen | 2026-01-15T10:00:30.000000Z |
| Last seen | 2026-01-15T10:00:30.000000Z |
| Tags | headers |
| References | https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP |

The response omits Content-Security-Policy.

Evidence: `{&quot;header&quot;:&quot;content-security-policy&quot;}`

## Limitations

- Reconnaissance results reflect only the modules and wordlists executed during the recorded scans; unrun checks may reveal additional assets or findings.
- Passive and third-party sources can be stale or incomplete; absence of an asset is not proof of nonexistence.
- Findings describe observations and potential issues; they are not proof of exploitability and should be validated by an authorized analyst.
- Scope decisions and authorization apply to the workspace scope digest recorded at report time; historical scans retain their own scope digest.

## Tool Versions

| Tool | Version |
| --- | --- |
| python | 3.12.0 |
| reconforge | 0.1.0-test |
| report_schema | 1 |

## Appendix

| Field | Value |
| --- | --- |
| Redaction applied | yes |
| Max assets | 10000 |
| Max findings | 5000 |
| Truncated assets | no |
| Truncated findings | no |

- All dynamic text, mapping values, and URL query parameters pass through the report redaction pass before rendering.
- CSV exports prefix formula-leading cells; HTML reports autoescape dynamic values and load no remote assets.
- An asset is an observable entity; a finding is an observation or interpretation about an asset.
