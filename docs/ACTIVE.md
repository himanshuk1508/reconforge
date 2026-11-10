# Active Reconnaissance

Phase 5 performs safe, native active checks against authorized targets. Every
module in this phase requires both a confirmed scope file and the `--authorized`
CLI flag. Active modules use the shared scope guard and never open a connection
until the hostname, resolved addresses, and port have passed validation.

Phase 5 is **in progress**. The first implemented module is `active.ports`; the
rest of the phase remains planned.

| Slug | Name | Target traffic | Status |
| --- | --- | --- | --- |
| `active.ports` | Active TCP port scanner | TCP connect attempts, no payload | Implemented |
| `active.services` | Service detection | Planned | Not implemented |
| `active.http` | HTTP probing | Planned | Not implemented |
| `active.tls` | TLS analysis | Planned | Not implemented |
| `active.crawl` | Web crawler | Planned | Not implemented |
| `active.headers` | Security header analysis | Planned | Not implemented |
| `active.tech` | Technology fingerprinting | Planned | Not implemented |
| `active.methods` | HTTP method checks | Planned | Not implemented |
| `active.screenshots` | Optional Playwright screenshots | Planned | Not implemented |

---

## `active.ports`

A bounded TCP connect scanner. It scans the target plus in-scope `domain`,
`subdomain`, and `host` assets discovered earlier in the scan, stopping at
`max_hosts`. For each candidate host it:

1. Asks the scope guard to validate the hostname and every resolved address.
2. Pins the validated address literals for the connection attempts.
3. Filters the configured ports through the scope port allowlist.
4. Opens a TCP connection, immediately closes it, and records the outcome.
5. Emits one `service` asset per open host/port pair in `host:port/tcp` form.

The scanner is a **connect scan**: it completes the TCP handshake and closes the
socket. It does not send application data, request banners, use raw sockets, or
perform SYN scanning.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `ports` | common TCP ports | 1–1024 entries | Ports to probe; duplicates are removed. |
| `max_hosts` | `50` | 1–1000 | Candidate hosts scanned per run. |
| `max_addresses` | `4` | 1–32 | Validated addresses tried per host. |
| `concurrency` | `20` | 1–100 | Concurrent connection attempts. |
| `connect_timeout_s` | `2.0` | 0.1–10 | Timeout for each connection attempt. |

The default port set is:

```text
21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587,
993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 27017
```

Every connection attempt acquires the scan's shared rate limiter, so
`rate_limit.global_rps` and `rate_limit.per_host_rps` apply to port scanning
exactly as they do to HTTP requests. Cancellation is checked before host
resolution and before every connection attempt.

### Scope behaviour

- The target and known assets are filtered to the target tree before probing.
- `allow.ports` is optional. When it is set, ports outside the list are skipped
  and counted in `scope_filtered_ports`; when it is absent, the configured port
  set is not restricted further.
- If a hostname resolves to any address outside scope, the guard fails closed,
  the host is skipped, and the module reports a scope error. Other hosts continue.
- A DNS or scope failure for one host produces a `partial` result; successful
  hosts still emit service assets.

### Metrics and findings

The module records `hosts`, `hosts_resolved`, `ports`, `scope_filtered_ports`,
`attempts`, `open`, `closed`, `timeouts`, and `probe_errors`. Closed ports,
timeouts, and connection errors are ordinary probe outcomes, not module errors.

When at least one port is open, the module emits one `active.ports` finding with
the host and open-port counts plus a bounded sample of open services. No finding
is emitted when every probe is closed or filtered.

### Example

```yaml
version: 1
name: lab-ports
description: Scan two ports on an authorized lab target.
modules: [active.ports]
options:
  active.ports:
    ports: [80, 443]
    max_hosts: 5
requires_authorization: true
```

```bash
reconforge scan example.com --profile lab-ports.yml --authorized
```

The built-in `standard` and `deep` profiles include `active.ports` because they
select the `active` category. The default `safe` profile does not.

---

## Current limitations

- Service detection, HTTP probing, TLS analysis, crawling, header analysis,
  technology fingerprinting, method checks, and screenshots are not implemented.
- The scanner has no per-port shard checkpoint; an interrupted run restarts the
  module and relies on asset deduplication.
- `active.ports` records open ports only. It does not infer service names,
  versions, or TLS properties.
