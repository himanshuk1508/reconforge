# Performance Benchmarks

This page documents how ReconForge measures performance on representative
workspaces and records results from an actual run. Benchmarks are reproducible
from the repository with [`scripts/benchmark.py`](../scripts/benchmark.py) and
require no network access, external tools, or API keys.

## What the benchmark measures

The script creates a temporary SQLite workspace, fills it with synthetic
assets and findings, and times the paths that dominate report and comparison
workflows:

| Area | Operation measured |
| --- | --- |
| Storage persistence | Two `Storage.persist_module_result` calls that upsert assets, findings, and module runs, plus scan finalization. |
| Report building | `ReportBuilder.build` for the current scan: paginated reads, redaction, count aggregation, and document assembly at the default report caps (`max_assets=10000`, `max_findings=5000`). |
| Report rendering | `render_report` for `json`, `markdown`, `html`, and `csv`, including rendered UTF-8 byte size. |
| Comparison | `ScanComparator.compare` over the two scans and `render_comparison` for `json` and `markdown`. |
| Scope matching | In-memory `ScopeMatcher.check_url` and `check_ip` throughput over a fixed mix of 80% allowed and 20% denied targets. |

The benchmark does **not** measure live scan modules, DNS, HTTP, TLS, TCP
connects, browsers, external tools, provider APIs, or the engine scheduler.
Those depend on network latency, target behaviour, module configuration, and
rate limits, and are bounded by profile caps rather than raw throughput.

## Synthetic workspace shape

Defaults are `--assets 10000 --findings 5000 --scope-checks 20000
--page-size 500`.

- Assets are a deterministic mix of `domain`, `subdomain`, `url`, `host`,
  `endpoint`, and `service` values under `example.com`, each with small
  attributes.
- Findings are spread across severities, confidences, and five module/type
  templates, anchored to the synthetic assets with unique evidence.
- Two scans are persisted: a baseline with the first 95% of each inventory and
  a current scan with all items. The workspace therefore holds exactly the
  requested totals (for example 10,000 assets and 5,000 findings), while the
  comparison reports new and persistent deltas.
- When the requested totals exceed the report caps, the report records
  truncation rather than reading or rendering more than the cap.

Because the CLI default report caps are 10,000 assets and 5,000 findings, the
10,000/5,000 configuration is the largest untruncated default report.

## Recorded results

Recorded on 2026-12-28 with three runs per shape; values are medians in seconds
unless noted. The run used the pre-release source tree (`reconforge` version
string `0.1.0`), and the benchmark script only consumes public reporting,
storage, and scope APIs; the recorded workspace shapes, caps, and dataset
generation are unchanged for `1.0.0`.

Environment:

| Property | Value |
| --- | --- |
| Operating system | Ubuntu 26.04.1 LTS on WSL2, kernel `6.18.58.1-microsoft-standard-WSL2` |
| Python | CPython `3.12.16` |
| SQLite | `3.53.1` |
| Logical CPUs | 8 |
| Command | `python scripts/benchmark.py --assets <N> --findings <M> --scope-checks 20000 --json` |

### Large workspace: 10,000 assets, 5,000 findings

Scan totals: baseline 9,500 assets / 4,750 findings; current 10,000 / 5,000.
Persistence writes 19,500 asset observations and 9,750 finding observations
across both scans. Comparison summary: 500 new assets, 0 resolved, 9,500
persistent; 250 new findings, 0 resolved, 4,750 persistent. Database size:
`10,121,216` bytes (about 9.65 MiB).

| Operation | Median (s) |
| --- | ---: |
| Storage persist (both scans) | 6.4757 |
| Report build | 0.8785 |
| Report render JSON | 0.3252 |
| Report render Markdown | 0.3613 |
| Report render HTML | 0.5620 |
| Report render CSV | 0.2265 |
| Comparison build | 1.7281 |
| Comparison render JSON | 0.2213 |
| Comparison render Markdown | 0.1917 |
| Scope matching (20,000 checks) | 0.6413 |

Rendered sizes for the large report: JSON 7,049,108 bytes; Markdown 4,360,911
bytes; HTML 8,105,234 bytes; CSV 3,208,320 bytes. Comparison sizes: JSON
5,604,909 bytes; Markdown 1,658,897 bytes.

Derived rates from the same run: about 2,675 assets/s and 1,337 findings/s
persisted (the findings rate counts finding observations only; persistence
timing also includes asset upserts in the same transaction); report build
handles 10,000 assets and 5,000 findings in under one second; scope matching
runs at roughly 28,900 checks/s.

### Medium workspace: 1,000 assets, 500 findings

Scan totals: baseline 950 assets / 475 findings; current 1,000 / 500.
Comparison summary: 50 new assets, 0 resolved, 950 persistent; 25 new
findings, 0 resolved, 475 persistent. Database size: `1,183,744` bytes (about
1.13 MiB).

| Operation | Median (s) |
| --- | ---: |
| Storage persist (both scans) | 0.1686 |
| Report build | 0.0717 |
| Report render JSON | 0.0276 |
| Report render Markdown | 0.0371 |
| Report render HTML | 0.0787 |
| Report render CSV | 0.0275 |
| Comparison build | 0.1136 |
| Comparison render JSON | 0.0196 |
| Comparison render Markdown | 0.0193 |
| Scope matching (20,000 checks) | 0.6309 |

Rendered sizes for the medium report: JSON 707,982 bytes; Markdown 438,983
bytes; HTML 819,106 bytes; CSV 319,620 bytes. Comparison sizes: JSON 561,105
bytes; Markdown 166,739 bytes.

The first timed run of each shape showed warm-up effects (for example the
medium configuration's first run took 0.17 s for report build versus about
0.07 s on later runs). Treat one-shot results as approximate and compare like
for like.

## Limits and interpretation

- Benchmark numbers are single-process, single-threaded synchronous rendering
  plus async storage/report orchestration in one Python process. They were
  measured under WSL2 on a shared development machine, so absolute timings will
  differ across hardware, filesystems, and Python builds.
- Storage uses SQLite with the project's normal pragmas and one transaction
  per module result. Persistence time is dominated by per-row upserts and
  SQLite commits, not network I/O.
- The dataset is synthetic and uniform. Real workspaces may have more varied
  evidence sizes, long strings, and redaction work, but reporting remains
  bounded by the configured caps and per-string limits.
- Scope matching measures the compiled matcher only. A live request also
  resolves DNS and validates every answer through the scope guard, which adds
  network-dependent latency.
- Report and comparison caps protect latency and memory; growing a workspace
  beyond the caps increases the reported truncation flags instead of unbounded
  render time.

## Reproducing

From a development install (`pip install -e ".[dev]"`):

```bash
python scripts/benchmark.py
python scripts/benchmark.py --assets 1000 --findings 500 --json
python scripts/benchmark.py --assets 10000 --findings 5000 --scope-checks 20000 --json > bench.json
```

Use `--json` for machine-readable output, `--page-size` to vary storage
pagination, and `--scope-checks` to change the in-memory scope check count.
`tests/test_benchmark.py` runs small smoke checks in text and JSON modes.
