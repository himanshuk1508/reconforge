# Subdomain Enumeration

Phase 4 discovers subdomains **inside the scan target's tree** and validates them
through the operator's recursive resolver, with an optional scope-checked HTTP
alive check afterwards. Discovery modules never run external binaries and never
query paid services. Every candidate is normalised and checked against the target
before a DNS query or HTTP request is made; every resulting asset is stored with
an explicit in-scope flag.

Two discovery modules, one merge pass, and one validation module exist today:

| Slug | Name | Source | Target traffic |
| --- | --- | --- | --- |
| `subdomain.passive` | Passive subdomain aggregation | crt.sh and the Wayback Machine | None |
| `subdomain.bruteforce` | Subdomain brute force | Bundled and operator wordlists, DNS | DNS queries only |
| `subdomain.merge` | Merge and confidence scoring | Assets discovered earlier in the scan | None |
| `subdomain.alive` | HTTP alive check | Assets discovered earlier in the scan | HEAD, optional GET |

All four are registered by `core.registry.default_registry()`. The built-in
`safe` profile selects passive modules plus `subdomain.passive` and
`subdomain.merge`; `standard` and `deep` also select `subdomain.bruteforce` and
`subdomain.alive`. The discovery and merge modules do not require authorization
confirmation by themselves, while `subdomain.alive` is an active module and
requires `--authorized`. Every scan still refuses a target outside the workspace
scope.

## Candidate handling

Discovery sources are untrusted. Before use, a candidate is:

1. case-folded and stripped of a trailing dot;
2. stripped of a leading `*.` wildcard label;
3. rejected unless it sits strictly below the target (`api.example.com` for
   `example.com`, never the apex and never `evil.example.net`);
4. rejected if any label is invalid for DNS;
5. deduplicated and bounded by the module's configured cap.

Candidates that resolve are stored as `subdomain` or `host` assets with their
addresses and CNAMEs in attributes. Every resolved address also becomes an `ip`
asset. Addresses outside the workspace scope are still stored for visibility but
are marked `in_scope: false` and are not queued for later phases.

## `subdomain.passive`

Queries public certificate-transparency and archive indexes for names that belong
to the target, then optionally validates each name with A, AAAA, and CNAME
lookups.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `sources` | `["crtsh", "wayback"]` | `crtsh`, `wayback` | Public indexes to query. |
| `max_names` | `1000` | 1–20000 | Maximum distinct names kept. |
| `validate` | `true` | boolean | Resolve candidates through DNS. |
| `resolve_concurrency` | `10` | 1–100 | Concurrent DNS lookups. |
| `max_addresses_per_name` | `10` | 1–100 | Addresses retained per name. |

Behaviour:

- crt.sh results contribute the certificate common name and every SAN. Wayback
  results contribute the hostname of each archived URL. Sources are recorded per
  asset in the `sources` attribute.
- Disabling every configured provider makes the module return `skipped`. If at
  least one source succeeds and another fails, the module returns `partial` with
  the successful results. If every enabled source fails, the module raises a
  network error for that module only.
- `validate: false` stores names without contacting DNS and marks their
  `resolved` attribute as `null`.
- The summary finding uses `high` confidence when crt.sh is enabled and `medium`
  otherwise. At most 500 IP assets are emitted.

## `subdomain.bruteforce`

Resolves labels from the bundled list and an optional operator wordlist, then
optionally permutes the names that resolved.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `wordlist` | `null` | path string | Optional operator wordlist. |
| `include_bundled` | `true` | boolean | Use the bundled small wordlist. |
| `max_candidates` | `2000` | 1–50000 | Total label cap. |
| `shard_size` | `100` | 1–1000 | Names resolved per cancellation checkpoint. |
| `concurrency` | `20` | 1–100 | Concurrent names per shard. |
| `wildcard_probes` | `3` | 2–10 | Random labels used to detect a catch-all. |
| `wildcard_filter` | `true` | boolean | Discard catch-all answers. |
| `max_addresses_per_name` | `10` | 1–100 | Addresses retained per name. |
| `permute` | `true` | boolean | Generate permutations of resolved names. |
| `permutation_depth` | `1` | 1–3 | Permutation rounds. |
| `max_permutations` | `500` | 1–10000 | Generated-name cap. |
| `recursive_depth` | `0` | 0–3 | Recursion rounds beneath accepted names; `0` disables. |
| `max_recursive_candidates` | `200` | 1–5000 | Recursive candidate cap across all rounds. |

Wordlists are read with a 2 MiB size cap. Blank lines, `#` comments, and lines
with more than one token are ignored; labels are validated, case-folded, and
deduplicated in file order. The bundled list lives at
`src/reconforge/wordlists/subdomains.txt`, is hand-maintained in this repository
under Apache-2.0, and is intentionally short. No wordlist is downloaded at
runtime.

### Wildcard detection

Before brute forcing, the module resolves several random labels such as
`rf-wildcard-1a2b3c4d5e.example.com`:

- a zone is treated as wildcarded only when **at least two** probe labels resolve;
- the union of their addresses and CNAMEs becomes the catch-all record set;
- a candidate is discarded when *all* of its records are inside that set;
- a candidate that also returns a unique address or CNAME is kept, because the
  wildcard does not explain that answer.

Deeper zones are common (`*.dev.example.com`, for example), so permutation and
recursive candidates are grouped by their immediate parent and each new parent is
probed separately. A generated name is filtered against the zone that governs it,
not just the target's zone. Per-parent probing is bounded to 50 parents per run;
once that budget is spent, deeper names fall back to no parent-specific filter
rather than issuing unbounded DNS traffic.

The summary finding records whether a wildcard was detected, how many answers
were filtered, how many parent zones were probed, and a bounded sample of the
catch-all addresses. Detection errors make the result `partial`; a total failure
of every probe at the target raises a network error. A parent whose probes all
fail contributes an error but does not abort recursion.

### Rate limiting, sharding, cancellation

The module uses the scan's shared `HostRateLimiter` (the same buckets that govern
the HTTP client), so DNS candidates respect `rate_limit.global_rps` and
`rate_limit.per_host_rps`. Names are processed in shards, and the cancellation
token is checked before every shard. Cancelling a scan stops brute force at the
next shard boundary instead of running the full list.

### Permutations

Permutations apply prefix and suffix rules (`dev-`, `-staging`, numeric `1`/`2`)
to the first label of each resolved name, preserving any remaining labels. They
run for at most `permutation_depth` rounds, stop at `max_permutations`, exclude
names already tried, and are validated through the same resolver and wildcard
filter. This is bounded generation, distinct from recursive enumeration.

### Recursive enumeration

Recursion is opt-in and disabled by default (`recursive_depth: 0`). When enabled,
each round takes the names accepted in the previous round and resolves every
wordlist label beneath them (`label.api.example.com`, then
`label.label.api.example.com`, and so on). Recursion stops when:

- `recursive_depth` rounds have run (maximum 3);
- no child resolved in the previous round;
- the global `max_recursive_candidates` cap (maximum 5000) would be exceeded.

Children are deduplicated against every name already attempted, are resolved
through the same sharded, rate-limited path, and are filtered against the
wildcard zone of their immediate parent. Names filtered as catch-all answers do
not become parents in the next round. Metrics report `recursive` (accepted
children) and `recursive_candidates` (attempted children), and the finding
evidence carries the same values.

### `subdomain.merge`

A deterministic, network-free pass that consumes in-scope assets produced by
earlier scan phases and re-emits them with merged provenance and a confidence
score. It never opens a socket, never touches DNS, and does not require
authorization confirmation by itself. It runs in the `active` category phase,
after passive and subdomain discovery.

The engine already deduplicates assets by kind and normalized value before the
phase starts, unioning the `module_sources`, `addresses`, `cnames`, and `sources`
reported for each name. The merge module then:

- keeps only in-scope `domain`, `subdomain`, and `host` assets that equal the
  target or sit below it;
- annotates each one with its contributing `module_sources`, a `confidence`
  value, and `merged: true`;
- assigns confidence from the available evidence:
  - `high` when at least two modules independently reported the name;
  - `medium` when one module reported it and DNS evidence exists (an address or
    CNAME);
  - `low` otherwise;
- emits one aggregate finding with per-confidence counts, the contributing
  module list, and a bounded sample of merged hosts.

Scoring is a pure function of the stored evidence, so re-running a scan over the
same inputs produces the same confidence values. The module returns `skipped`
when no eligible assets exist.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `max_hosts` | `5000` | 1–50000 | Merged hosts emitted per run. |
| `sample_size` | `50` | 1–500 | Hosts included in the finding sample. |

### `subdomain.alive`

An optional active check that consumes in-scope `domain`, `subdomain`, and `host`
assets produced by earlier modules in the same scan. The engine runs modules in
category phases, so passive and subdomain discovery complete before `active`
modules start, and the discovered assets are injected through
`ExecutionContext.known_assets`. The module:

- keeps only assets marked `in_scope` that equal the target or sit below it;
- sends `HEAD` first, falling back to `GET` only for `405`/`501` responses;
- tries the configured schemes in order (default `https`, then `http`);
- records the final URL, status code, redirect chain, and elapsed time;
- never crawls, never submits credentials, and never sends a state-changing
  request;
- returns `skipped` when no eligible assets exist, and `partial` when some hosts
  answer and others fail.

| Key | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `max_hosts` | `50` | 1–1000 | In-scope hosts probed per run. |
| `concurrency` | `5` | 1–50 | Concurrent host probes. |
| `schemes` | `["https", "http"]` | `http`, `https` | Schemes tried in order. |
| `use_head` | `true` | boolean | Use `HEAD` for the first request. |
| `fallback_get` | `true` | boolean | Retry `405`/`501` with `GET`. |
| `max_redirects` | `3` | 0–10 | Redirects followed per request. |

Every request goes through the shared scope-checked HTTP client, so each redirect
hop is re-validated. The module requires authorization confirmation because it
contacts the target.

## Running the modules

`scan` needs a workspace because scope and storage belong to the workspace.

```bash
reconforge workspace create acme --scope acme-scope.yml

# Passive aggregation only.
reconforge scan example.com --module subdomain.passive

# Brute force only.
reconforge scan example.com --module subdomain.bruteforce

# Passive discovery, then merge duplicate names and score confidence.
reconforge scan example.com -m subdomain.passive -m subdomain.merge

# Brute force, then check which discovered names answer over HTTP.
reconforge scan example.com -m subdomain.bruteforce -m subdomain.alive --authorized

# The default safe profile: passive modules, passive aggregation, and merge;
# no brute force.
reconforge scan example.com

# The standard profile includes brute force and alive checks; it requires --authorized.
reconforge scan example.com --profile standard --authorized
```

Module options are set per profile. For example:

```yaml
version: 1
name: subdomain-lab
description: Bounded brute force for an authorized lab.
modules: [subdomain.bruteforce, subdomain.alive]
options:
  subdomain.bruteforce:
    wordlist: /path/to/names.txt
    include_bundled: true
    max_candidates: 500
    wildcard_filter: true
    permutation_depth: 1
    max_permutations: 100
    recursive_depth: 1
    max_recursive_candidates: 100
  subdomain.alive:
    max_hosts: 25
    concurrency: 5
requires_authorization: true
```

```bash
reconforge scan example.com --profile subdomain-lab.yml --authorized
```

## Current limitations

Phase 4 is complete for the deliverables listed in [ROADMAP.md](ROADMAP.md).
The following are known limitations and must not be claimed:

- permutations and validation run inside `subdomain.bruteforce`; there are no
  standalone permutation or validation modules;
- shard-level resumption. The engine checkpoints after each module completes, so
  an interrupted brute-force run restarts that module.

The discovery modules are deliberately self-contained and idempotent.
`subdomain.passive` overlaps `passive.ct` and `passive.wayback` in the sources it
queries, but it performs its own target-tree filtering and DNS validation and
does not consume their stored results. `subdomain.merge` and `subdomain.alive`
both run in the `active` phase, so neither sees the other's output during a scan;
merge does not consume the HTTP assets alive produces. Merge annotates discovery
output; it does not replace per-module findings, and the engine still stores each
module's own results.

## Related documentation

- [PASSIVE.md](PASSIVE.md) — provider transport, caching, quotas, and privacy.
- [ARCHITECTURE.md](ARCHITECTURE.md) — module contract and phase ordering.
- [CLI.md](CLI.md) — running modules through `reconforge scan`.
