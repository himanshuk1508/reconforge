# Passive Reconnaissance

Passive modules answer questions about a target **without sending traffic to the
target**. They query the operator's recursive DNS resolver or public third-party
data sources, then store what they learn with an explicit in-scope flag.

Out-of-scope names, addresses, and URLs are stored for visibility but are never
queued for later phases. Scope remains exactly what the workspace's `scope.yml`
declares.

## Modules in this phase

| Slug | Name | Source | Requires network | Needs a provider |
| --- | --- | --- | --- | --- |
| `passive.dns` | Passive DNS records | Recursive resolver | Yes | No |
| `passive.dnssec` | DNSSEC posture | Recursive resolver | Yes | No |
| `passive.mail` | Mail authentication posture | Recursive resolver | Yes | No |
| `passive.ct` | Certificate Transparency logs | crt.sh | Yes | `crtsh` |
| `passive.wayback` | Wayback Machine historical URLs | web.archive.org CDX | Yes | `wayback` |
| `passive.rdap` | RDAP registration data | IANA RDAP bootstrap | Yes | `rdap` |

All six modules are registered by `core.registry.default_registry()` and are
selected by the built-in `passive` and `safe` profiles.

### `passive.dns`

Queries A, AAAA, CNAME, MX, NS, TXT, SOA, and CAA records. Address, host, and
domain assets are normalized and classified (`domain`, `subdomain`, `host`, `ip`).
TXT, MX, SOA, and CAA content becomes findings rather than assets. A failure in
one record type yields a `partial` result; only a total failure raises.

Config keys: `record_types` (default `A, AAAA, CNAME, MX, NS, TXT, SOA, CAA`) and
`max_records_per_type` (default `100`, maximum `1000`).

### `passive.dnssec`

Reads DS and DNSKEY records and reports whether the zone publishes both. It also
lists the DNSKEY algorithms by their IANA numbers and names. This is a **posture**
check, not full chain validation; validating the chain needs a local trust
anchor, which is deliberately out of scope for this module.

Config key: `max_records` (default `50`).

### `passive.mail`

Reads SPF and DMARC TXT records and probes a list of common DKIM selectors. It
never guesses, contacts, or verifies an email address. Missing SPF or DMARC is a
low-severity finding; a revoked DKIM key (`p=`) is a medium-severity finding.

Config keys: `dkim_selectors` (default `default, google, selector1, selector2, k1,
dkim`) and `max_selectors` (default `20`).

### `passive.ct`

Queries crt.sh for certificates that mention the domain and its subdomains.
Certificate names become host assets; issuer, validity dates, and name counts
become a finding. Wildcard entries are reduced to their parent name; invalid
names are dropped rather than guessed. A rate-limited response produces a
`partial` result with no assets instead of a failed scan.

Config keys: `max_entries` (default `500`, maximum `5000`) and `max_names`
(default `1000`, maximum `5000`).

### `passive.wayback`

Pages through the Wayback CDX index with resume keys, bounded by page and URL
caps. Archived URLs become `url` assets, their hosts become host assets, and URLs
ending in common sensitive suffixes (`.env`, `.sql`, `.bak`, `.git`, and similar)
produce a low-severity finding.

Config keys: `max_urls` (default `1000`, maximum `5000`), `max_pages` (default `5`,
maximum `20`), and `page_size` (default `200`, maximum `1000`).

### `passive.rdap`

Resolves the authoritative RDAP service through IANA's public bootstrap, then
reads registration status, registrar, events, nameservers, and the secure-DNS
flag. Registrant contact details are not stored. Nameservers become host assets;
registration holds and near-term expiry are reported as findings.

Config key: `max_nameservers` (default `100`).

## Provider behavior

Provider access is deliberately separate from the target-facing HTTP client:

- HTTPS only, a fixed host allowlist per adapter, and no redirects.
- Bounded response bodies and request timeouts.
- Responses validated before use; malformed payloads raise
  `ProviderMalformedResponse`.
- Results cached in the workspace `cache` table with a provider TTL, so repeated
  scans do not spend free-tier quota.
- HTTP 429 raises `ProviderRateLimited`, which modules translate into a
  `partial` result. Other provider failures become an `error` result for that
  module only.

Adapters in this phase: `crtsh`, `wayback`, and `rdap`. Every adapter has a frozen
JSON fixture under `tests/fixtures/passive/`, and unit tests never call the
network.

## Running passive modules

`scan` needs a workspace because scope and storage belong to the workspace.

```bash
reconforge workspace create acme --scope acme-scope.yml --authorization-ref TICKET-42

# Every module selected by the default profile.
reconforge scan example.com

# One module, or several.
reconforge scan example.com --module passive.dns
reconforge scan example.com --module passive.dns --module passive.mail

# Machine-readable output.
reconforge --json scan example.com --module passive.ct
```

Narrowing a profile with `--module` recomputes `requires_authorization` from the
selected modules, so a passive-only selection does not ask for an active-testing
confirmation. Scope checks still apply to the target and to every discovered
asset.

Exit codes: `0` completed, `4` partial, `1` failed or unexpected error, `3` scope
denied, `130` interrupted.

## Privacy and quotas

- DNS modules talk only to the configured recursive resolver.
- crt.sh, the Internet Archive, and IANA see the queried domain. That is inherent
  to using public sources; no other data is sent.
- No accounts, tokens, or paid tiers are required for any module in this phase.
- No module sends data about the operator, the workspace, or other assets.
- Results are cached locally under the workspace data directory.
