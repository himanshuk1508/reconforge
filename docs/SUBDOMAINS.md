# Subdomain Enumeration

Phase 4 discovers subdomains **inside the scan target's tree** and validates them
through the operator's recursive resolver. The modules in this phase never send
HTTP traffic to the target, never run external binaries, and never query paid
services. Every candidate is normalised and checked against the target before a
DNS query is made; every resulting asset is stored with an explicit in-scope flag.

Two modules exist today:

| Slug | Name | Source | Target traffic |
| --- | --- | --- | --- |
| `subdomain.passive` | Passive subdomain aggregation | crt.sh and the Wayback Machine | None |
| `subdomain.bruteforce` | Subdomain brute force | Bundled and operator wordlists, DNS | DNS queries only |

Both are registered by `core.registry.default_registry()`. The built-in `safe`
profile selects passive modules plus `subdomain.passive`; `standard` and `deep`
also select `subdomain.bruteforce`. Neither module requires authorization
confirmation by itself, but a scan still refuses a target outside the workspace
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

The summary finding records whether a wildcard was detected, how many answers
were filtered, and a bounded sample of the catch-all addresses. Detection errors
make the result `partial`; a total failure of every probe raises a network error.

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
filter. This is bounded generation, not unbounded recursion.

## Running the modules

`scan` needs a workspace because scope and storage belong to the workspace.

```bash
reconforge workspace create acme --scope acme-scope.yml

# Passive aggregation only.
reconforge scan example.com --module subdomain.passive

# Brute force only.
reconforge scan example.com --module subdomain.bruteforce

# The default safe profile: passive modules + passive aggregation, no brute force.
reconforge scan example.com

# The standard profile includes brute force and requires --authorized.
reconforge scan example.com --profile standard --authorized
```

Module options are set per profile. For example:

```yaml
version: 1
name: subdomain-lab
description: Bounded brute force for an authorized lab.
modules: [subdomain.bruteforce]
options:
  subdomain.bruteforce:
    wordlist: /path/to/names.txt
    include_bundled: true
    max_candidates: 500
    wildcard_filter: true
    permutation_depth: 1
    max_permutations: 100
requires_authorization: false
```

```bash
reconforge scan example.com --profile subdomain-lab.yml
```

## Current limitations

Phase 4 is **partially implemented**. The following deliverables from
[ROADMAP.md](ROADMAP.md) are not available yet and must not be claimed:

- recursive enumeration beneath discovered subdomains;
- a standalone permutation or validation module;
- an optional HTTP alive check;
- cross-module deterministic merge and confidence scoring;
- engine-level asset injection so a later phase consumes assets produced by an
  earlier module;
- shard-level resumption. The engine checkpoints after each module completes, so
  an interrupted brute-force run restarts that module.

The two modules are deliberately self-contained and idempotent. `subdomain.passive`
overlaps `passive.ct` and `passive.wayback` in the sources it queries, but it
performs its own target-tree filtering and DNS validation and does not consume
their stored results.

## Related documentation

- [PASSIVE.md](PASSIVE.md) — provider transport, caching, quotas, and privacy.
- [ARCHITECTURE.md](ARCHITECTURE.md) — module contract and phase ordering.
- [CLI.md](CLI.md) — running modules through `reconforge scan`.
