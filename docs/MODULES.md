# Module Catalogue

This document is the catalogue of the forty-one built-in modules shipped
with ReconForge 1.0.0. It complements the per-area guides: passive modules
in [PASSIVE.md](PASSIVE.md), subdomain modules in
[SUBDOMAINS.md](SUBDOMAINS.md), active modules in [ACTIVE.md](ACTIVE.md),
fuzzing in [FUZZ.md](FUZZ.md), OSINT in [OSINT.md](OSINT.md), and
vulnerability intelligence in [VULN.md](VULN.md).

The slug, category, authorization flag, network flag, dependency list, and
configuration defaults below mirror the module classes;
`tests/test_public_api.py` keeps this catalogue in sync with the code.

## Execution model

- Every module subclasses `BaseModule`, declares a slug, category, config
  dataclass, and dependency tuple, and returns the standard `ModuleResult`
  envelope. The engine persists assets and findings; modules never open the
  database.
- Modules run in category order: `passive`, `osint`, `subdomain`, `active`,
  `fuzz`, `vuln`. A module whose dependency appears earlier in the same
  category runs in a later sub-phase so it can read the dependency assets
  through `ExecutionContext.known_assets`.
- `requires_authorization: true` modules refuse to run without
  `--authorized` and a confirmed workspace scope. `requires_network: true`
  modules may contact the target or a public provider; `false` modules are
  network-free analyses of already collected data. Active-category modules
  require `--authorized` even when they only read stored data.
- Configuration defaults can be overridden per module through a profile
  `options` block; unknown options and out-of-range values are rejected.
  Bounds are documented in the per-area guides and enforced by the module
  config dataclasses.
- Missing optional external tools or disabled providers make a module skip
  cleanly; a module error never aborts later phases.

## Module index

| Slug | Name | Category | Auth | Network | Dependencies |
| --- | --- | --- | --- | --- | --- |
| `passive.asn` | ASN and netblock lookup | `passive` | no | yes | none |
| `passive.ct` | Certificate Transparency logs | `passive` | no | yes | none |
| `passive.dns` | Passive DNS records | `passive` | no | yes | none |
| `passive.dnssec` | DNSSEC posture | `passive` | no | yes | none |
| `passive.emails` | Public email discovery | `passive` | no | yes | none |
| `passive.ipintel` | IP intelligence | `passive` | no | yes | none |
| `passive.mail` | Mail authentication posture | `passive` | no | yes | none |
| `passive.ptr` | Reverse DNS | `passive` | no | yes | none |
| `passive.rdap` | RDAP registration | `passive` | no | yes | none |
| `passive.tech` | Passive technology intelligence | `passive` | no | yes | none |
| `passive.wayback` | Wayback Machine | `passive` | no | yes | none |
| `osint.buckets` | Public cloud bucket indicators | `osint` | yes | no | none |
| `osint.cloud` | Cloud public intelligence | `osint` | no | yes | none |
| `osint.company` | Public company intelligence | `osint` | no | yes | none |
| `osint.documents` | Document metadata extraction | `osint` | no | no | none |
| `osint.github` | GitHub public intelligence | `osint` | no | yes | none |
| `osint.historical` | Historical asset discovery | `osint` | no | no | none |
| `subdomain.bruteforce` | Subdomain brute force | `subdomain` | no | yes | none |
| `subdomain.passive` | Passive subdomain aggregation | `subdomain` | no | yes | none |
| `active.crawl` | Bounded web crawler | `active` | yes | yes | `active.http` |
| `active.headers` | Active security header analysis | `active` | yes | no | `active.http` |
| `active.http` | Active HTTP probing | `active` | yes | yes | `active.services` |
| `active.methods` | HTTP method checks | `active` | yes | yes | `active.http` |
| `active.ports` | Active TCP port scanner | `active` | yes | yes | none |
| `active.screenshots` | Screenshot collection | `active` | yes | yes | `active.http` |
| `active.services` | Active service identification | `active` | yes | yes | `active.ports` |
| `active.tech` | Active technology fingerprinting | `active` | yes | yes | `active.http` |
| `active.tls` | Active TLS analysis | `active` | yes | yes | `active.services` |
| `subdomain.alive` | Subdomain HTTP alive check | `active` | yes | yes | none |
| `subdomain.merge` | Subdomain merge and confidence | `active` | no | no | none |
| `fuzz.api` | API document discovery | `fuzz` | yes | yes | none |
| `fuzz.backups` | Backup file discovery | `fuzz` | yes | yes | none |
| `fuzz.discovery` | Content discovery | `fuzz` | yes | yes | none |
| `fuzz.graphql` | GraphQL endpoint discovery | `fuzz` | yes | yes | none |
| `fuzz.js` | JavaScript endpoint extraction | `fuzz` | yes | yes | none |
| `fuzz.params` | Parameter discovery | `fuzz` | yes | yes | none |
| `fuzz.recursive` | Recursive directory discovery | `fuzz` | yes | yes | none |
| `fuzz.vhosts` | Virtual-host discovery | `fuzz` | yes | yes | none |
| `vuln.config` | Configuration analysis | `vuln` | no | no | `active.headers`, `active.tls` |
| `vuln.cve` | NVD CVE intelligence | `vuln` | no | yes | `active.tech` |
| `vuln.nuclei` | Nuclei template scanning | `vuln` | yes | yes | `active.http` |

## Module reference

### Passive modules

Detailed behaviour, scope rules, findings, and examples: [PASSIVE.md](PASSIVE.md).

#### `passive.asn`

**Name:** ASN and netblock lookup  
**Category:** `passive`  
**Description:** Map resolved addresses to origin ASNs, prefixes, and organisations.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_addresses=50`, `max_origins=100`, `include_names=True`

#### `passive.ct`

**Name:** Certificate Transparency logs  
**Category:** `passive`  
**Description:** Discover names published in Certificate Transparency via crt.sh.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_entries=500`, `max_names=1000`

#### `passive.dns`

**Name:** Passive DNS records  
**Category:** `passive`  
**Description:** Enumerate A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, and SRV records.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `record_types=('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA')`, `max_records_per_type=100`

#### `passive.dnssec`

**Name:** DNSSEC posture  
**Category:** `passive`  
**Description:** Report published DS and DNSKEY records without full validation.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_records=50`

#### `passive.emails`

**Name:** Public email discovery  
**Category:** `passive`  
**Description:** Extract published security and contact mailboxes from DNS records.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_emails=50`, `include_soa=True`, `include_txt=True`

#### `passive.ipintel`

**Name:** IP intelligence  
**Category:** `passive`  
**Description:** Look up country, city, ASN, and organisation for resolved addresses.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_addresses=25`

#### `passive.mail`

**Name:** Mail authentication posture  
**Category:** `passive`  
**Description:** Analyze published SPF, DMARC, and DKIM records.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `dkim_selectors=('default', 'google', 'selector1', 'selector2', 'k1', 'dkim')`, `max_selectors=20`

#### `passive.ptr`

**Name:** Reverse DNS  
**Category:** `passive`  
**Description:** Correlate resolved addresses with PTR names and confirm them forward.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_addresses=100`, `max_names_per_address=10`, `forward_confirm=True`

#### `passive.rdap`

**Name:** RDAP registration  
**Category:** `passive`  
**Description:** Read domain registration status, registrar, events, and nameservers.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_nameservers=100`

#### `passive.tech`

**Name:** Passive technology intelligence  
**Category:** `passive`  
**Description:** Fingerprint DNS, mail, and hosting providers from public records.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `probe_names=('www',)`, `max_technologies=100`

#### `passive.wayback`

**Name:** Wayback Machine  
**Category:** `passive`  
**Description:** Discover historical URLs from the Internet Archive CDX index.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_urls=1000`, `max_pages=5`, `page_size=200`

### OSINT modules

Detailed behaviour, scope rules, findings, and examples: [OSINT.md](OSINT.md).

#### `osint.buckets`

**Name:** Public cloud bucket indicators  
**Category:** `osint`  
**Description:** Derive and optionally verify public cloud bucket names for the target.  
**Requires authorization:** yes  
**Requires network:** no  
**Dependencies:** none

**Config defaults:** `providers=('aws', 'gcs', 'azure')`, `extra_names=()`, `max_candidates=40`, `max_probes=60`, `verify_public=False`, `request_timeout_s=5.0`

#### `osint.cloud`

**Name:** Cloud public intelligence  
**Category:** `osint`  
**Description:** Search public repositories that mention the target domain in their metadata.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_results=25`, `include_forks=False`, `include_archived=True`

#### `osint.company`

**Name:** Public company intelligence  
**Category:** `osint`  
**Description:** Extract business background and organizational details from Wikipedia.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_results=5`

#### `osint.documents`

**Name:** Document metadata extraction  
**Category:** `osint`  
**Description:** Extract metadata (author, producer, creation date) from public documents.  
**Requires authorization:** no  
**Requires network:** no  
**Dependencies:** none

**Config defaults:** `max_documents=20`, `extract_author=True`, `extract_producer=True`

#### `osint.github`

**Name:** GitHub public intelligence  
**Category:** `osint`  
**Description:** Search public GitHub repositories that mention the target domain.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_results=25`, `include_forks=False`, `include_archived=True`

#### `osint.historical`

**Name:** Historical asset discovery  
**Category:** `osint`  
**Description:** Correlate historical assets across passive data sources.  
**Requires authorization:** no  
**Requires network:** no  
**Dependencies:** none

**Config defaults:** `max_correlations=50`

### Subdomain modules

Detailed behaviour, scope rules, findings, and examples: [SUBDOMAINS.md](SUBDOMAINS.md).

#### `subdomain.bruteforce`

**Name:** Subdomain brute force  
**Category:** `subdomain`  
**Description:** Resolve bundled and operator wordlist labels with wildcard filtering.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `wordlist=None`, `include_bundled=True`, `max_candidates=2000`, `shard_size=100`, `concurrency=20`, `wildcard_probes=3`, `wildcard_filter=True`, `max_addresses_per_name=10`, `permute=True`, `permutation_depth=1`, `max_permutations=500`, `recursive_depth=0`, `max_recursive_candidates=200`

#### `subdomain.passive`

**Name:** Passive subdomain aggregation  
**Category:** `subdomain`  
**Description:** Collect target subdomains from public CT and archive indexes.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `sources=('crtsh', 'wayback')`, `max_names=1000`, `validate=True`, `resolve_concurrency=10`, `max_addresses_per_name=10`

### Active modules

Detailed behaviour, scope rules, findings, and examples: [ACTIVE.md](ACTIVE.md).

#### `active.crawl`

**Name:** Bounded web crawler  
**Category:** `active`  
**Description:** Crawl in-scope pages within depth, page, and robots limits.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** `active.http`

**Config defaults:** `max_pages=50`, `max_depth=2`, `concurrency=5`, `max_links_per_page=200`, `max_redirects=2`, `respect_robots=True`, `use_sitemaps=True`, `max_sitemaps=3`

#### `active.headers`

**Name:** Active security header analysis  
**Category:** `active`  
**Description:** Analyse response security headers collected by active.http.  
**Requires authorization:** yes  
**Requires network:** no  
**Dependencies:** `active.http`

**Config defaults:** `max_urls=100`, `check_csp=True`, `check_hsts=True`, `flag_inline_csp=True`

#### `active.http`

**Name:** Active HTTP probing  
**Category:** `active`  
**Description:** Probe in-scope web services for status, title, redirects, and hashes.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** `active.services`

**Config defaults:** `max_hosts=50`, `concurrency=5`, `schemes=('https', 'http')`, `max_redirects=5`

#### `active.methods`

**Name:** HTTP method checks  
**Category:** `active`  
**Description:** Probe scope-allowed HTTP methods and report advertised methods.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** `active.http`

**Config defaults:** `methods=('OPTIONS',)`, `max_urls=50`, `concurrency=5`, `max_redirects=0`

#### `active.ports`

**Name:** Active TCP port scanner  
**Category:** `active`  
**Description:** Probe in-scope hosts for open TCP ports with a bounded connect scan.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `ports=(21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 27017)`, `max_hosts=50`, `max_addresses=4`, `concurrency=20`, `connect_timeout_s=2.0`

#### `active.screenshots`

**Name:** Screenshot collection  
**Category:** `active`  
**Description:** Capture headless browser screenshots of in-scope web targets.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** `active.http`

**Config defaults:** `max_urls=10`, `concurrency=2`, `timeout_s=10.0`, `width=1280`, `height=720`, `wait_for_load=True`

#### `active.services`

**Name:** Active service identification  
**Category:** `active`  
**Description:** Identify services on open TCP ports without intrusive probes.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** `active.ports`

**Config defaults:** `ports=(21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 27017)`, `max_hosts=50`, `max_addresses=4`, `concurrency=10`, `connect_timeout_s=2.0`, `tls_timeout_s=5.0`, `probe_tls=True`, `probe_http=True`, `fallback_scan=True`

#### `active.tech`

**Name:** Active technology fingerprinting  
**Category:** `active`  
**Description:** Fingerprint web technologies from scoped headers and HTML.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** `active.http`

**Config defaults:** `max_urls=50`, `concurrency=5`, `max_redirects=3`, `fetch_html=True`, `max_technologies=100`

#### `active.tls`

**Name:** Active TLS analysis  
**Category:** `active`  
**Description:** Inspect TLS endpoints for certificate, protocol, and expiry metadata.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** `active.services`

**Config defaults:** `ports=(443, 465, 636, 990, 993, 995, 8443)`, `max_hosts=50`, `max_addresses=4`, `concurrency=5`, `connect_timeout_s=2.0`, `handshake_timeout_s=5.0`, `expiry_warning_days=30`, `fallback_scan=True`

#### `subdomain.alive`

**Name:** Subdomain HTTP alive check  
**Category:** `active`  
**Description:** Probe in-scope subdomains discovered earlier for an HTTP response.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_hosts=50`, `concurrency=5`, `schemes=('https', 'http')`, `use_head=True`, `fallback_get=True`, `max_redirects=3`

#### `subdomain.merge`

**Name:** Subdomain merge and confidence  
**Category:** `active`  
**Description:** Merge host assets from earlier modules and score their confidence.  
**Requires authorization:** no  
**Requires network:** no  
**Dependencies:** none

**Config defaults:** `max_hosts=5000`, `sample_size=50`

### Fuzzing modules

Detailed behaviour, scope rules, findings, and examples: [FUZZ.md](FUZZ.md).

#### `fuzz.api`

**Name:** API document discovery  
**Category:** `fuzz`  
**Description:** Detect and parse in-scope OpenAPI and Swagger documents.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `wordlist=None`, `include_bundled=True`, `max_candidates=100`, `max_seeds=3`, `max_endpoints=250`, `concurrency=5`, `baseline_samples=3`, `similarity_threshold=0.95`, `max_redirects=0`, `max_body_bytes=65536`, `max_document_bytes=524288`

#### `fuzz.backups`

**Name:** Backup file discovery  
**Category:** `fuzz`  
**Description:** Probe bounded backup-file names derived from in-scope URLs.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `wordlist=None`, `include_bundled=True`, `suffixes=('.bak', '.old', '.orig', '.save', '.tmp', '.copy', '~')`, `max_candidates=300`, `max_sources=5`, `concurrency=5`, `baseline_samples=3`, `similarity_threshold=0.95`, `max_redirects=0`, `max_body_bytes=65536`

#### `fuzz.discovery`

**Name:** Content discovery  
**Category:** `fuzz`  
**Description:** Discover in-scope paths with bounded requests and soft-404 filtering.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `wordlist=None`, `include_bundled=True`, `extensions=()`, `max_candidates=500`, `max_seeds=3`, `concurrency=5`, `baseline_samples=3`, `similarity_threshold=0.95`, `max_redirects=0`, `max_body_bytes=65536`

#### `fuzz.graphql`

**Name:** GraphQL endpoint discovery  
**Category:** `fuzz`  
**Description:** Detect in-scope GraphQL endpoints and optionally introspect them safely.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `wordlist=None`, `include_bundled=True`, `max_candidates=50`, `max_seeds=3`, `max_introspections=10`, `concurrency=5`, `baseline_samples=2`, `similarity_threshold=0.95`, `introspect=False`, `max_types=200`, `max_redirects=0`, `max_body_bytes=65536`, `max_document_bytes=524288`

#### `fuzz.js`

**Name:** JavaScript endpoint extraction  
**Category:** `fuzz`  
**Description:** Extract in-scope endpoint references from JavaScript without executing it.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `max_pages=5`, `max_scripts=25`, `max_extracted=500`, `max_script_bytes=1048576`, `max_html_bytes=524288`, `max_inline_bytes=262144`, `include_inline=True`, `concurrency=5`, `max_redirects=1`

#### `fuzz.params`

**Name:** Parameter discovery  
**Category:** `fuzz`  
**Description:** Discover in-scope query parameters with baseline and control comparison.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `wordlist=None`, `include_bundled=True`, `value='reconforge'`, `max_endpoints=5`, `max_params=100`, `concurrency=5`, `baseline_samples=2`, `similarity_threshold=0.95`, `max_redirects=0`, `max_body_bytes=65536`

#### `fuzz.recursive`

**Name:** Recursive directory discovery  
**Category:** `fuzz`  
**Description:** Recurse bounded wordlist discovery into confirmed in-scope directories.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `wordlist=None`, `include_bundled=True`, `max_depth=1`, `max_directories=10`, `max_candidates=500`, `concurrency=5`, `baseline_samples=2`, `similarity_threshold=0.95`, `max_redirects=0`, `max_body_bytes=65536`

#### `fuzz.vhosts`

**Name:** Virtual-host discovery  
**Category:** `fuzz`  
**Description:** Detect in-scope virtual hosts by varying the Host header.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** none

**Config defaults:** `wordlist=None`, `include_bundled=True`, `schemes=('https', 'http')`, `max_candidates=100`, `concurrency=5`, `baseline_samples=2`, `similarity_threshold=0.95`, `max_body_bytes=65536`

### Vulnerability intelligence modules

Detailed behaviour, scope rules, findings, and examples: [VULN.md](VULN.md).

#### `vuln.config`

**Name:** Configuration analysis  
**Category:** `vuln`  
**Description:** Summarise header, TLS, and exposed-file configuration findings.  
**Requires authorization:** no  
**Requires network:** no  
**Dependencies:** `active.headers`, `active.tls`

**Config defaults:** `max_urls=500`, `check_headers=True`, `check_tls=True`, `check_exposed_files=True`, `max_findings_per_category=50`

#### `vuln.cve`

**Name:** NVD CVE intelligence  
**Category:** `vuln`  
**Description:** Look up CVEs and correlate versioned technologies through the NVD API.  
**Requires authorization:** no  
**Requires network:** yes  
**Dependencies:** `active.tech`

**Config defaults:** `cve_ids=()`, `cpes=()`, `match_technologies=True`, `max_technologies=10`, `max_versions_per_technology=2`, `max_cpes=20`, `max_cves_per_technology=10`, `max_cves=50`, `include_rejected=False`

#### `vuln.nuclei`

**Name:** Nuclei template scanning  
**Category:** `vuln`  
**Description:** Run operator-supplied Nuclei templates against authorized in-scope targets.  
**Requires authorization:** yes  
**Requires network:** yes  
**Dependencies:** `active.http`

**Config defaults:** `templates=()`, `severity=()`, `max_targets=25`, `max_results=200`, `timeout_s=300`, `request_timeout_s=10`, `rate_limit=50`
