# Third-Party Dependencies and Licences

ReconForge is licensed under Apache-2.0. This document lists direct dependencies,
their licences, and how they are used. It is updated whenever a dependency is
added or removed.

**Policy:** core functionality may only depend on licences compatible with
Apache-2.0 distribution (MIT, BSD, ISC, Apache-2.0, PSF). Copyleft or
source-available tools are never linked, bundled, or required; where supported,
they are invoked as optional separate processes at the operator's discretion.

---

## 1. Runtime dependencies

| Package | Purpose | Licence | Notes |
| --- | --- | --- | --- |
| [Typer](https://pypi.org/project/typer/) | CLI framework | MIT | Built on Click (BSD-3-Clause) and typing extensions |
| [Rich](https://pypi.org/project/rich/) | Terminal tables, progress, colour | MIT | Output is sanitized before rendering |
| [HTTPX](https://pypi.org/project/httpx/) | Async HTTP client | BSD-3-Clause | Not to be confused with ProjectDiscovery's `httpx` binary |
| [dnspython](https://pypi.org/project/dnspython/) | Async DNS resolution and record parsing | ISC | No DNS-over-HTTPS requirement |
| [BeautifulSoup4](https://pypi.org/project/beautifulsoup4/) | HTML/XML parsing | MIT | Optional parser backends are not required |
| [Jinja2](https://pypi.org/project/Jinja2/) | HTML/Markdown report templates | BSD-3-Clause | Autoescaping enabled |
| [PyYAML](https://pypi.org/project/PyYAML/) | Configuration and scope files | MIT | `safe_load` only |
| [tldextract](https://pypi.org/project/tldextract/) | Public suffix / registrable domain handling | BSD-3-Clause | May fetch the Public Suffix List on first use; offline snapshot support is an open question (ADR 21.1) |

Transitive dependencies are resolved by pip and retain their own licences. For
release artifacts, a CycloneDX 1.5 JSON SBOM listing the resolved runtime
dependency closure and recorded licence metadata is generated from a clean
runtime install with [`scripts/sbom.py`](../scripts/sbom.py); see
[RELEASE.md](RELEASE.md) for the release procedure. Development and browser
extras are excluded from the runtime SBOM.

Python itself is distributed under the PSF License Agreement. SQLite is in the
public domain.

---

## 2. Optional extras

| Package | Extra | Purpose | Licence |
| --- | --- | --- | --- |
| [Playwright for Python](https://pypi.org/project/playwright/) | `browser` | Headless screenshots | Apache-2.0 |

Playwright downloads browser binaries (Chromium, Firefox, WebKit) separately.
Those binaries carry their own licences and notices, are installed by the
operator, and are **not** redistributed by ReconForge. Screenshot collection is
optional; the core framework works without a browser.

---

## 3. Development and test dependencies

| Package | Purpose | Licence |
| --- | --- | --- |
| [pytest](https://pypi.org/project/pytest/) | Test runner | MIT |
| [pytest-asyncio](https://pypi.org/project/pytest-asyncio/) | Async test support | Apache-2.0 |
| [pytest-cov](https://pypi.org/project/pytest-cov/) | Coverage integration | MIT |
| [coverage.py](https://pypi.org/project/coverage/) | Coverage measurement | Apache-2.0 |
| [respx](https://pypi.org/project/respx/) | HTTPX mocking | BSD-3-Clause |
| [Ruff](https://pypi.org/project/ruff/) | Linting and formatting | MIT |
| [mypy](https://pypi.org/project/mypy/) | Static typing | MIT |
| [typeshed stubs](https://pypi.org/project/types-PyYAML/) (`types-PyYAML`, `types-beautifulsoup4`) | Type information | Apache-2.0 |
| [setuptools](https://pypi.org/project/setuptools/) | Build backend | MIT |
| [wheel](https://pypi.org/project/wheel/) | Build artifact support | MIT |

Development dependencies are not distributed with ReconForge wheels and do not
affect runtime licensing.

---

## 4. Optional external tools (not bundled, not required)

ReconForge can invoke these binaries when the operator has installed them. They
are separate processes: ReconForge does not link against, embed, or redistribute
them. Each tool's licence and terms remain the operator's responsibility.

| Tool | Capability | Licence (verified upstream) |
| --- | --- | --- |
| [Subfinder](https://github.com/projectdiscovery/subfinder) | Passive subdomain discovery | MIT |
| [Amass](https://github.com/owasp-amass/amass) | Attack-surface / DNS enumeration | Apache-2.0 |
| [HTTPX](https://github.com/projectdiscovery/httpx) | HTTP probing (binary) | MIT |
| [Naabu](https://github.com/projectdiscovery/naabu) | Port scanning | MIT |
| [FFUF](https://github.com/ffuf/ffuf) | Content discovery / fuzzing | MIT |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | Template-based vulnerability checks | MIT |
| [Nmap](https://github.com/nmap/nmap) | Port and service scanning | Nmap Public Source License (NPSL), not OSI-approved |

Important notes:

- **Nmap's NPSL** is not an OSI-approved open-source licence and carries
  redistribution and branding conditions. ReconForge only executes an
  operator-installed Nmap binary, never bundles or redistributes it, and does not
  require it for core functionality.
- Nuclei **templates** are separate works of authorship with their own licences.
  ReconForge records the template source and digest but does not redistribute
  template collections. Operators must review templates before use and must not
  use templates that perform exploitation or destructive actions.
- Tool versions and output formats change. ReconForge probes versions and treats
  tool output as untrusted input. The shared runner and adapters are documented
  in `docs/ARCHITECTURE.md`; `reconforge doctor --tools` reports installed
  versions, required minimums, paths, and capabilities. Missing tools remain
  informational and never fail native functionality.
- Packaging assets (man page and shell completions under `packaging/`) are
  original ReconForge files and add no third-party dependency or licence.

---

## 5. Public data sources

ReconForge queries public, free sources such as RDAP registries, Certificate
Transparency logs, the Internet Archive Wayback Machine, Team Cymru's IP-to-ASN
DNS service, the ipwho.is geolocation API, public DNS, and optionally the GitHub
API and the NIST National Vulnerability Database (NVD) API 2.0. These services
have their own terms of use, rate limits, and privacy policies. ReconForge:

- identifies itself with a descriptive User-Agent where the service permits it;
- caches responses and respects documented rate limits;
- does not scrape paywalled or authenticated content;
- does not require an account for core functionality;
- stores only the data needed for reconnaissance results.

Operators are responsible for complying with each provider's terms. The
implemented sources, their quotas, and their privacy implications are documented
in [PASSIVE.md](PASSIVE.md), [OSINT.md](OSINT.md), and [VULN.md](VULN.md).

---

## 6. Licence compatibility summary

- Apache-2.0 is compatible with MIT, BSD-2/3-Clause, ISC, and PSF-licensed
  dependencies for distribution.
- Apache-2.0 components retain their NOTICE requirements; dependencies that
  require attribution are listed above.
- No GPL, AGPL, SSPL, or proprietary code is linked into the core.
- Optional copyleft/source-available binaries (notably Nmap) are only invoked as
  separate processes and are never required, bundled, or redistributed.
- If a dependency changes licence, it must be reviewed before the next release;
  incompatible changes result in replacement or removal, not silent acceptance.

This document is informational and not legal advice. Distributors should review
the licences of the exact dependency versions they ship.
