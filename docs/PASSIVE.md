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
| `passive.ptr` | Reverse DNS correlation | Recursive resolver | Yes | No |
| `passive.asn` | ASN and netblock lookup | Team Cymru DNS | Yes | No |
| `passive.ipintel` | IP geolocation and network intelligence | ipwho.is | Yes | `ipwhois` |
| `passive.emails` | Published email discovery | Recursive resolver | Yes | No |
| `passive.tech` | Technology intelligence | Recursive resolver | Yes | No |

All eleven modules are registered by `core.registry.default_registry()` and are
selected by the built-in `passive` and `safe` profiles.

Phase 7 adds `osint.github` and `vuln.cve` to the same provider-backed family,
but neither is a passive-DNS module; see [OSINT.md](OSINT.md) and
[VULN.md](VULN.md) for their queries, credentials, pacing, and privacy behaviour.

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

### `passive.ptr`

Resolves the target to A and AAAA addresses (or accepts an IP target directly),
asks the resolver for PTR names, and, when `forward_confirm` is on, forward-resolves
each name to check that it points back to the queried address. Names become host
assets with `forward_confirmed` and `address` attributes; addresses become IP
assets. The module never contacts the target. A failed forward lookup leaves the
name unconfirmed rather than failing the module.

Config keys: `max_addresses` (default `100`, maximum `1000`),
`max_names_per_address` (default `10`, maximum `50`), and `forward_confirm`
(default `true`).

### `passive.asn`

Maps each globally routable address to its origin ASN and covering prefix through
Team Cymru's free DNS service, then optionally resolves the ASN's registered
organisation name. Addresses, netblocks, ASNs, and organisations become assets.
A netblock is marked in scope only when the *whole* block is contained in a
configured allow-network and does not overlap a denied network, so a single
in-scope address never widens scope to an entire ISP range.

Config keys: `max_addresses` (default `50`, maximum `500`), `max_origins`
(default `100`, maximum `1000`), and `include_names` (default `true`).

### `passive.ipintel`

Looks up country, region, city, coarse coordinates, ASN, and organisation for
resolved addresses through ipwho.is. Only globally routable addresses are sent;
private, link-local, and reserved ranges never leave the host. Results are
attributed to the provider and carry medium confidence because geolocation is
approximate.

Config key: `max_addresses` (default `25`, maximum `200`).

### `passive.emails`

Extracts target-owned mailboxes from what the domain already publishes in DNS:
DMARC `rua`/`ruf` reporting URIs, addresses embedded in TXT records, and the SOA
responsible-mailbox convention. Addresses whose domain is not the target or one
of its subdomains are dropped, so vendor report mailboxes are not harvested.
SOA-derived addresses are labelled low confidence and are a naming convention,
not a verified mailbox. The module never sends mail and never contacts an MX
host.

Config keys: `max_emails` (default `50`, maximum `500`), `include_soa` (default
`true`), and `include_txt` (default `true`).

### `passive.tech`

Matches NS, MX, TXT, and CNAME records against a bundled signature table to infer
DNS, mail, CDN, hosting, SaaS, and verification providers. Each technology asset
records the category, the matching record, and the source record type. This is
inference from public DNS data only; header, HTML, and well-known-path
fingerprinting belongs to the active phase and is not performed here.

Config keys: `probe_names` (default `["www"]`) and `max_technologies` (default
`100`, maximum `500`).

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

Adapters in this phase: `crtsh`, `wayback`, `rdap`, and `ipwhois`. Every adapter
has a frozen JSON fixture under `tests/fixtures/passive/`, and unit tests never
call the network. Team Cymru's ASN data is consumed over DNS through the same
recursive resolver as the DNS modules, so it needs no HTTP adapter or key.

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
- `passive.asn` reveals the queried addresses to Team Cymru's DNS service.
- `passive.ipintel` sends only globally routable addresses to ipwho.is and
  receives coarse, city-level geolocation. Private and reserved addresses are
  never sent.
- `passive.emails` reads DNS only; it does not verify mailboxes and does not
  contact mail servers.
- `passive.tech` makes no third-party request beyond the recursive resolver.
- No accounts, tokens, or paid tiers are required for any module in this phase.
- No module sends data about the operator, the workspace, or other assets.
- Results are cached locally under the workspace data directory. Provider caches
  use per-adapter TTLs; DNS answers are cached for the scan by the resolver
  client.

## Quotas and limits

| Source | Key required | Default quota posture |
| --- | --- | --- |
| Recursive resolver | No | One query per name/type; cached for the scan. |
| crt.sh | No | Capped entries and names; 24-hour provider cache. |
| Wayback CDX | No | Capped pages and URLs; 12-hour provider cache. |
| IANA RDAP bootstrap | No | 7-day bootstrap and 24-hour result cache. |
| Team Cymru DNS | No | One origin query per address and one name query per ASN. |
| ipwho.is | No | Free tier; one request per address; 24-hour provider cache. A 429 produces a `partial` result. |

## Subdomain discovery

`subdomain.passive` reuses the crt.sh and Wayback adapters described above,
`subdomain.bruteforce` resolves wordlist candidates through the operator's
resolver, `subdomain.merge` deterministically deduplicates earlier-phase assets,
and `subdomain.alive` performs scope-checked HTTP checks on assets discovered
earlier in the scan. Their candidate filtering, wildcard handling, permutation
and recursion rules, confidence scoring, limits, and authorization requirements
are documented in [SUBDOMAINS.md](SUBDOMAINS.md).
