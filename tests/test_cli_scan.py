"""End-to-end tests for the ``scan`` command.

The DNS client is patched at the command module boundary so these tests never
touch the network while still exercising profile selection, scope enforcement,
persistence, and both output modes.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reconforge.cli.commands import scan as scan_commands
from reconforge.cli.main import app
from reconforge.net.client import HttpResult
from reconforge.net.dns import DnsRecord
from reconforge.net.ports import TcpProbe, TcpState
from reconforge.net.tls import TlsCertificate, TlsProbe
from reconforge.providers.github import GitHubRepository
from tests.support import FakeResolver

runner = CliRunner()


class FakeDnsRecordClient:
    """Deterministic stand-in for the record-level DNS client."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        self.args = args
        self.kwargs = kwargs

    async def query(
        self,
        name: str,
        rdtype: str,
        *,
        lifetime: float | None = None,
    ) -> tuple[DnsRecord, ...]:
        if rdtype == "A":
            return (DnsRecord("A", "93.184.216.34"),)
        if rdtype == "MX":
            return (DnsRecord("MX", "mail.example.com", priority=10),)
        return ()


class FakeTcpClient:
    """Answers the configured ports as open and everything else as closed."""

    def __init__(self, open_ports: set[int] | None = None) -> None:
        self.open_ports = open_ports or {443}
        self.calls: list[tuple[str, int]] = []

    async def connect(self, address: str, port: int, *, timeout_s: float) -> TcpProbe:
        self.calls.append((address, port))
        state = TcpState.OPEN if port in self.open_ports else TcpState.CLOSED
        return TcpProbe(address, port, state)


class FakeTlsClient:
    """Reports a verified TLS handshake for every inspected port."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, int, str]] = []

    async def inspect(
        self,
        address: str,
        port: int,
        *,
        server_hostname: str,
        timeout_s: float,
    ) -> TlsProbe:
        self.calls.append((address, port, server_hostname))
        return TlsProbe(
            address=address,
            port=port,
            detected=True,
            trusted=True,
            protocol="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256",
            certificate=TlsCertificate(subject=server_hostname),
        )


class FakeBrowserClient:
    """Returns a fixed PNG for every screenshot call and records URLs."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        self.calls: list[str] = []
        self.closed = False

    async def screenshot(self, url: str, **kwargs: object) -> bytes:
        self.calls.append(url)
        return b"\x89PNG\r\n\x1a\nfake"

    async def close(self) -> None:
        self.closed = True


class FakeHttpClient:
    """Always answers HEAD/GET with a 200 and records the requested URLs."""

    def __init__(
        self,
        *args: object,
        headers: dict[str, str] | None = None,
        content: bytes = b"",
        **kwargs: object,
    ) -> None:
        self.headers = headers or {}
        self.content = content
        self.calls: list[tuple[str, str]] = []

    async def request(self, method: str, url: str, **kwargs: object) -> HttpResult:
        self.calls.append((method, url))
        return HttpResult(
            url=url,
            status_code=200,
            headers=self.headers,
            content=self.content,
        )

    async def aclose(self) -> None:
        return None


class HostAwareHttpClient:
    """Routes responses by Host header and records the pinned address."""

    def __init__(
        self,
        routes: dict[str, tuple[int, bytes]],
        *,
        default: tuple[int, bytes] = (200, b"<h1>default page</h1>"),
    ) -> None:
        self.routes = routes
        self.default = default
        self.calls: list[tuple[str, str, str, str | None]] = []

    async def request(self, method: str, url: str, **kwargs: object) -> HttpResult:
        headers = kwargs.get("headers")
        host = ""
        if isinstance(headers, dict):
            host = str(headers.get("Host", ""))
        address = kwargs.get("address")
        self.calls.append((method, url, host, str(address) if address is not None else None))
        status_code, content = self.routes.get(host, self.default)
        return HttpResult(
            url=url,
            status_code=status_code,
            headers={"content-type": "text/html"},
            content=content,
        )

    async def aclose(self) -> None:
        return None


class RouteAwareHttpClient:
    """Returns configured responses per URL and records every request."""

    def __init__(
        self,
        routes: dict[str, tuple[int, bytes]],
        *,
        default: tuple[int, bytes] = (404, b""),
    ) -> None:
        self.routes = routes
        self.default = default
        self.calls: list[tuple[str, str]] = []

    async def request(self, method: str, url: str, **kwargs: object) -> HttpResult:
        self.calls.append((method, url))
        status_code, content = self.routes.get(url, self.default)
        return HttpResult(
            url=url,
            status_code=status_code,
            headers={"content-type": "text/html"},
            content=content,
        )

    async def aclose(self) -> None:
        return None


class GraphqlHttpClient:
    """Serves GraphQL detection and introspection responses by request body."""

    def __init__(
        self,
        routes: dict[str, tuple[int, bytes]],
        *,
        schema: bytes,
        default: tuple[int, bytes] = (404, b"not found"),
    ) -> None:
        self.routes = routes
        self.schema = schema
        self.default = default
        self.calls: list[tuple[str, str, bytes]] = []

    async def request(self, method: str, url: str, **kwargs: object) -> HttpResult:
        content = kwargs.get("content")
        body = content if isinstance(content, bytes) else b""
        self.calls.append((method, url, body))
        if b"__schema" in body:
            status_code, response = 200, self.schema
        else:
            status_code, response = self.routes.get(url, self.default)
        return HttpResult(
            url=url,
            status_code=status_code,
            headers={"content-type": "application/json"},
            content=response,
        )

    async def aclose(self) -> None:
        return None


class ContentTypeHttpClient:
    """Routes responses by URL and returns a per-route content type."""

    def __init__(
        self,
        routes: dict[str, tuple[int, bytes, str]],
        *,
        default: tuple[int, bytes, str] = (404, b"<h1>Not found</h1>", "text/html"),
    ) -> None:
        self.routes = routes
        self.default = default
        self.calls: list[tuple[str, str]] = []

    async def request(self, method: str, url: str, **kwargs: object) -> HttpResult:
        self.calls.append((method, url))
        status_code, content, content_type = self.routes.get(url, self.default)
        return HttpResult(
            url=url,
            status_code=status_code,
            headers={"content-type": content_type},
            content=content,
        )

    async def aclose(self) -> None:
        return None


@pytest.fixture
def fake_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan_commands, "DnsRecordClient", FakeDnsRecordClient)


def _env(tmp_path: Path) -> dict[str, str]:
    return {
        "HOME": str(tmp_path / "home"),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "XDG_STATE_HOME": str(tmp_path / "state"),
    }


def _scope_file(
    tmp_path: Path,
    *,
    domain: str = "example.com",
    confirmed: bool = True,
    methods: str = "GET, HEAD",
) -> Path:
    path = tmp_path / "scope.yml"
    path.write_text(
        "version: 1\n"
        "authorization:\n"
        "  reference: TICKET-1\n"
        f"  confirmed: {'true' if confirmed else 'false'}\n"
        "allow:\n"
        f"  domains: [{domain}]\n"
        f"  methods: [{methods}]\n",
        encoding="utf-8",
    )
    return path


def _create_workspace(
    tmp_path: Path,
    *,
    domain: str = "example.com",
    confirmed: bool = True,
    methods: str = "GET, HEAD",
) -> dict[str, str]:
    env = _env(tmp_path)
    created = runner.invoke(
        app,
        [
            "workspace",
            "create",
            "Acme",
            "--scope",
            str(_scope_file(tmp_path, domain=domain, confirmed=confirmed, methods=methods)),
        ],
        env=env,
    )
    assert created.exit_code == 0, created.stdout + created.stderr
    return env


def test_scan_json_runs_a_single_module_and_persists_results(
    tmp_path: Path,
    fake_dns: None,
) -> None:
    env = _create_workspace(tmp_path)

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--module", "passive.dns"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    assert payload["ok"] is True
    summary = payload["scan"]
    assert summary["status"] == "completed"
    assert summary["assets"] >= 2
    assert summary["findings"] >= 1
    assert [module["module"] for module in summary["modules"]] == ["passive.dns"]
    assert summary["modules"][0]["status"] == "ok"


def test_scan_text_output_reports_the_run(tmp_path: Path, fake_dns: None) -> None:
    env = _create_workspace(tmp_path)

    result = runner.invoke(
        app,
        ["scan", "example.com", "--module", "passive.dns"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    assert "scan" in result.stdout
    assert "passive.dns" in result.stdout
    assert "assets:" in result.stdout


def test_scan_runs_a_phase3_correlation_module(tmp_path: Path, fake_dns: None) -> None:
    env = _create_workspace(tmp_path)

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--module", "passive.ptr"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    summary = payload["scan"]
    assert [module["module"] for module in summary["modules"]] == ["passive.ptr"]
    assert summary["assets"] >= 1
    assert summary["modules"][0]["status"] == "ok"


def test_scan_runs_github_osint_without_authorization(
    tmp_path: Path,
    fake_dns: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reconforge.modules.osint import github as github_module

    class FakeGitHubProvider:
        def __init__(self, runtime: object) -> None:
            self.runtime = runtime

        async def search_repositories(
            self,
            query: str,
            *,
            max_results: int = 25,
        ) -> tuple[GitHubRepository, ...]:
            assert query == '"example.com" in:name,description is:public'
            return (
                GitHubRepository(
                    full_name="example-labs/example.com-portal",
                    url="https://github.com/example-labs/example.com-portal",
                    owner_login="example-labs",
                    owner_type="Organization",
                    owner_url="https://github.com/example-labs",
                    description="Customer portal for example.com",
                    homepage=None,
                    language="TypeScript",
                    topics=("portal",),
                    stars=42,
                    forks=3,
                    archived=False,
                    fork=False,
                    updated_at="2026-01-01T00:00:00Z",
                ),
            )

    monkeypatch.setattr(github_module, "GitHubProvider", FakeGitHubProvider)
    env = _create_workspace(tmp_path)

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--module", "osint.github"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["osint.github"]
    assert summary["modules"][0]["status"] == "ok"
    assert summary["assets"] >= 2
    assert summary["findings"] >= 1


def test_scan_runs_cve_lookup_without_authorization(
    tmp_path: Path,
    fake_dns: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reconforge.modules.vuln import cve as cve_module
    from reconforge.providers.nvd import parse_nvd_response

    payload = json.loads(
        (Path(__file__).parent / "fixtures" / "vuln" / "nvd_cve.json").read_text(encoding="utf-8")
    )
    record = parse_nvd_response(payload, max_results=1).cves[0]

    class FakeNvdProvider:
        def __init__(self, runtime: object) -> None:
            self.runtime = runtime

        async def lookup_cve(self, cve_id: str):
            assert cve_id == "CVE-2021-44228"
            return record

        async def search_cpe(self, cpe: str, *, max_results: int = 50):
            raise AssertionError("no CPE query was expected")

    monkeypatch.setattr(cve_module, "NvdProvider", FakeNvdProvider)
    env = _create_workspace(tmp_path)
    profile = tmp_path / "cve-profile.yml"
    profile.write_text(
        "version: 1\n"
        "name: cve-integration\n"
        "description: Look up one CVE.\n"
        "modules: [vuln.cve]\n"
        "options:\n"
        "  vuln.cve:\n"
        "    cve_ids: [CVE-2021-44228]\n"
        "requires_authorization: false\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile)],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["vuln.cve"]
    assert summary["modules"][0]["status"] == "ok"
    assert summary["assets"] >= 1
    assert summary["findings"] >= 1


def test_scan_runs_subdomain_bruteforce_end_to_end(
    tmp_path: Path,
    fake_dns: None,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    words = tmp_path / "words.txt"
    words.write_text("www\napi\n", encoding="utf-8")
    profile = tmp_path / "subdomain-profile.yml"
    profile.write_text(
        "version: 1\n"
        "name: subdomain-integration\n"
        "description: Brute force a tiny wordlist.\n"
        "modules: [subdomain.bruteforce]\n"
        "options:\n"
        "  subdomain.bruteforce:\n"
        f"    wordlist: {json.dumps(str(words))}\n"
        "    include_bundled: false\n"
        "    wildcard_filter: false\n"
        "    permute: false\n"
        "requires_authorization: false\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile)],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["subdomain.bruteforce"]
    assert summary["modules"][0]["status"] == "ok"
    assert summary["assets"] >= 2
    assert summary["findings"] >= 1


def test_scan_runs_active_port_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    tcp = FakeTcpClient()
    monkeypatch.setattr(scan_commands, "TcpConnector", lambda: tcp)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    profile = tmp_path / "active-ports.yml"
    profile.write_text(
        "version: 1\n"
        "name: active-ports\n"
        "description: Probe two TCP ports on the scan target.\n"
        "modules: [active.ports]\n"
        "options:\n"
        "  active.ports:\n"
        "    ports: [80, 443]\n"
        "    max_hosts: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["active.ports"]
    assert summary["modules"][0]["status"] == "ok"
    assert summary["modules"][0]["assets"] == 1
    assert summary["findings"] >= 1
    assert tcp.calls == [("93.184.216.34", 80), ("93.184.216.34", 443)]


def test_scan_identifies_services_after_port_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    tcp = FakeTcpClient({443})
    tls = FakeTlsClient()
    http = FakeHttpClient()
    monkeypatch.setattr(scan_commands, "TcpConnector", lambda: tcp)
    monkeypatch.setattr(scan_commands, "TlsInspector", lambda: tls)
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    profile = tmp_path / "active-services.yml"
    profile.write_text(
        "version: 1\n"
        "name: active-services\n"
        "description: Scan two ports, then identify the open service.\n"
        "modules: [active.ports, active.services]\n"
        "options:\n"
        "  active.ports:\n"
        "    ports: [80, 443]\n"
        "    max_hosts: 1\n"
        "  active.services:\n"
        "    ports: [80, 443]\n"
        "    max_hosts: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == [
        "active.ports",
        "active.services",
    ]
    assert [module["status"] for module in summary["modules"]] == ["ok", "ok"]
    assert summary["modules"][1]["assets"] == 1
    assert tcp.calls == [("93.184.216.34", 80), ("93.184.216.34", 443)]
    assert tls.calls == [("93.184.216.34", 443, "example.com")]
    assert http.calls == [("HEAD", "https://example.com:443/")]


def test_scan_probes_http_after_service_identification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    tcp = FakeTcpClient({443})
    tls = FakeTlsClient()
    http = FakeHttpClient()
    monkeypatch.setattr(scan_commands, "TcpConnector", lambda: tcp)
    monkeypatch.setattr(scan_commands, "TlsInspector", lambda: tls)
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    profile = tmp_path / "active-http.yml"
    profile.write_text(
        "version: 1\n"
        "name: active-http\n"
        "description: Scan, identify, then probe the web service.\n"
        "modules: [active.http, active.ports, active.services]\n"
        "options:\n"
        "  active.ports:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.services:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.http:\n"
        "    max_hosts: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == [
        "active.ports",
        "active.services",
        "active.http",
    ]
    assert [module["status"] for module in summary["modules"]] == ["ok", "ok", "ok"]
    assert summary["modules"][2]["assets"] == 1
    assert tcp.calls == [("93.184.216.34", 443)]
    assert tls.calls == [("93.184.216.34", 443, "example.com")]
    assert http.calls == [
        ("HEAD", "https://example.com:443/"),
        ("GET", "https://example.com:443/"),
    ]


def test_scan_analyses_headers_after_http_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    tcp = FakeTcpClient({443})
    tls = FakeTlsClient()
    http = FakeHttpClient(
        headers={
            "server": "nginx/1.24.0",
            "x-content-type-options": "nosniff",
            "content-type": "text/html; charset=utf-8",
        }
    )
    monkeypatch.setattr(scan_commands, "TcpConnector", lambda: tcp)
    monkeypatch.setattr(scan_commands, "TlsInspector", lambda: tls)
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    profile = tmp_path / "active-headers.yml"
    profile.write_text(
        "version: 1\n"
        "name: active-headers\n"
        "description: Probe the web service, then analyse its headers.\n"
        "modules: [active.headers, active.http, active.ports, active.services]\n"
        "options:\n"
        "  active.ports:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.services:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.http:\n"
        "    max_hosts: 1\n"
        "  active.headers:\n"
        "    max_urls: 5\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == [
        "active.ports",
        "active.services",
        "active.http",
        "active.headers",
    ]
    assert [module["status"] for module in summary["modules"]] == ["ok", "ok", "ok", "ok"]
    assert summary["modules"][3]["assets"] == 1
    assert tcp.calls == [("93.184.216.34", 443)]
    assert tls.calls == [("93.184.216.34", 443, "example.com")]
    assert http.calls == [
        ("HEAD", "https://example.com:443/"),
        ("GET", "https://example.com:443/"),
    ]


def test_scan_fingerprints_technology_after_http_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    tcp = FakeTcpClient({443})
    tls = FakeTlsClient()
    http = FakeHttpClient(
        headers={"server": "nginx/1.24.0", "content-type": "text/html"},
        content=b'<html><head><meta name="generator" content="WordPress 6.4.2"></head></html>',
    )
    monkeypatch.setattr(scan_commands, "TcpConnector", lambda: tcp)
    monkeypatch.setattr(scan_commands, "TlsInspector", lambda: tls)
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    profile = tmp_path / "active-tech.yml"
    profile.write_text(
        "version: 1\n"
        "name: active-tech\n"
        "description: Probe the web service, then fingerprint its technology.\n"
        "modules: [active.tech, active.http, active.ports, active.services]\n"
        "options:\n"
        "  active.ports:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.services:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.http:\n"
        "    max_hosts: 1\n"
        "  active.tech:\n"
        "    max_urls: 5\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == [
        "active.ports",
        "active.services",
        "active.http",
        "active.tech",
    ]
    assert [module["status"] for module in summary["modules"]] == ["ok", "ok", "ok", "ok"]
    assert summary["modules"][3]["assets"] == 2
    assert http.calls == [
        ("HEAD", "https://example.com:443/"),
        ("GET", "https://example.com:443/"),
        ("GET", "https://example.com/"),
    ]


def test_scan_checks_methods_after_http_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path, methods="GET, HEAD, OPTIONS")
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    tcp = FakeTcpClient({443})
    tls = FakeTlsClient()
    http = FakeHttpClient(
        headers={
            "server": "nginx/1.24.0",
            "content-type": "text/html",
            "allow": "GET, HEAD, OPTIONS",
        },
    )
    monkeypatch.setattr(scan_commands, "TcpConnector", lambda: tcp)
    monkeypatch.setattr(scan_commands, "TlsInspector", lambda: tls)
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    profile = tmp_path / "active-methods.yml"
    profile.write_text(
        "version: 1\n"
        "name: active-methods\n"
        "description: Probe the web service, then check its allowed methods.\n"
        "modules: [active.methods, active.http, active.ports, active.services]\n"
        "options:\n"
        "  active.ports:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.services:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.http:\n"
        "    max_hosts: 1\n"
        "  active.methods:\n"
        "    max_urls: 5\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == [
        "active.ports",
        "active.services",
        "active.http",
        "active.methods",
    ]
    assert [module["status"] for module in summary["modules"]] == ["ok", "ok", "ok", "ok"]
    assert summary["modules"][3]["assets"] == 1
    assert http.calls == [
        ("HEAD", "https://example.com:443/"),
        ("GET", "https://example.com:443/"),
        ("OPTIONS", "https://example.com/"),
    ]


def test_scan_crawls_after_http_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    tcp = FakeTcpClient({443})
    tls = FakeTlsClient()
    http = FakeHttpClient(
        headers={"server": "nginx/1.24.0", "content-type": "text/html"},
        content=b'<html><body><a href="/next">next</a></body></html>',
    )
    monkeypatch.setattr(scan_commands, "TcpConnector", lambda: tcp)
    monkeypatch.setattr(scan_commands, "TlsInspector", lambda: tls)
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    profile = tmp_path / "active-crawl.yml"
    profile.write_text(
        "version: 1\n"
        "name: active-crawl\n"
        "description: Probe the web service, then crawl its links.\n"
        "modules: [active.crawl, active.http, active.ports, active.services]\n"
        "options:\n"
        "  active.ports:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.services:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.http:\n"
        "    max_hosts: 1\n"
        "  active.crawl:\n"
        "    max_pages: 5\n"
        "    max_depth: 0\n"
        "    respect_robots: false\n"
        "    use_sitemaps: false\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == [
        "active.ports",
        "active.services",
        "active.http",
        "active.crawl",
    ]
    assert [module["status"] for module in summary["modules"]] == ["ok", "ok", "ok", "ok"]
    assert summary["modules"][3]["assets"] == 1
    assert http.calls == [
        ("HEAD", "https://example.com:443/"),
        ("GET", "https://example.com:443/"),
        ("GET", "https://example.com/"),
    ]


def test_scan_fuzzes_paths_after_http_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    http = RouteAwareHttpClient(
        {"https://example.com/admin": (200, b"<h1>Admin console</h1>")},
        default=(404, b"<h1>Not found</h1>"),
    )
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    words = tmp_path / "paths.txt"
    words.write_text("admin\nlogin\n", encoding="utf-8")
    profile = tmp_path / "fuzz-discovery.yml"
    profile.write_text(
        "version: 1\n"
        "name: fuzz-discovery\n"
        "description: Probe a tiny path wordlist.\n"
        "modules: [fuzz.discovery]\n"
        "options:\n"
        "  fuzz.discovery:\n"
        f"    wordlist: {json.dumps(str(words))}\n"
        "    include_bundled: false\n"
        "    max_candidates: 2\n"
        "    max_seeds: 1\n"
        "    baseline_samples: 2\n"
        "    concurrency: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["fuzz.discovery"]
    assert [module["status"] for module in summary["modules"]] == ["ok"]
    assert summary["modules"][0]["assets"] == 1
    assert ("GET", "https://example.com/admin") in http.calls
    assert sum(1 for call in http.calls if "reconforge-baseline-" in call[1]) == 2


def test_scan_discovers_backup_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    http = RouteAwareHttpClient(
        {"https://example.com/backup.zip": (200, b"PK\x03\x04zipdata")},
        default=(404, b"<h1>Not found</h1>"),
    )
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    words = tmp_path / "backups.txt"
    words.write_text("backup.zip\n", encoding="utf-8")
    profile = tmp_path / "fuzz-backups.yml"
    profile.write_text(
        "version: 1\n"
        "name: fuzz-backups\n"
        "description: Probe a tiny backup wordlist.\n"
        "modules: [fuzz.backups]\n"
        "options:\n"
        "  fuzz.backups:\n"
        f"    wordlist: {json.dumps(str(words))}\n"
        "    include_bundled: false\n"
        "    max_candidates: 5\n"
        "    max_sources: 1\n"
        "    baseline_samples: 2\n"
        "    concurrency: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["fuzz.backups"]
    assert [module["status"] for module in summary["modules"]] == ["ok"]
    assert summary["modules"][0]["assets"] == 1
    assert ("GET", "https://example.com/backup.zip") in http.calls
    assert sum(1 for call in http.calls if "reconforge-baseline-" in call[1]) == 2


def test_scan_discovers_query_parameters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    http = RouteAwareHttpClient(
        {"https://example.com/?q=reconforge": (200, b"<h1>Results for reconforge</h1>")},
        default=(200, b"<h1>Search page</h1>"),
    )
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    words = tmp_path / "params.txt"
    words.write_text("q\n", encoding="utf-8")
    profile = tmp_path / "fuzz-params.yml"
    profile.write_text(
        "version: 1\n"
        "name: fuzz-params\n"
        "description: Probe one parameter name.\n"
        "modules: [fuzz.params]\n"
        "options:\n"
        "  fuzz.params:\n"
        f"    wordlist: {json.dumps(str(words))}\n"
        "    include_bundled: false\n"
        "    max_endpoints: 1\n"
        "    max_params: 1\n"
        "    baseline_samples: 2\n"
        "    concurrency: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["fuzz.params"]
    assert [module["status"] for module in summary["modules"]] == ["ok"]
    assert summary["modules"][0]["assets"] == 1
    assert ("GET", "https://example.com/?q=reconforge") in http.calls
    assert sum(1 for call in http.calls if "reconforge-" in call[1]) == 1


def test_scan_discovers_api_documents(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    schema = {
        "openapi": "3.0.0",
        "info": {"title": "Lab API"},
        "paths": {"/users": {"get": {}}},
    }
    http = RouteAwareHttpClient(
        {"https://example.com/openapi.json": (200, json.dumps(schema).encode())},
        default=(404, b"<h1>Not found</h1>"),
    )
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    words = tmp_path / "api.txt"
    words.write_text("openapi.json\n", encoding="utf-8")
    profile = tmp_path / "fuzz-api.yml"
    profile.write_text(
        "version: 1\n"
        "name: fuzz-api\n"
        "description: Probe one API document path.\n"
        "modules: [fuzz.api]\n"
        "options:\n"
        "  fuzz.api:\n"
        f"    wordlist: {json.dumps(str(words))}\n"
        "    include_bundled: false\n"
        "    max_candidates: 1\n"
        "    max_seeds: 1\n"
        "    baseline_samples: 2\n"
        "    concurrency: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["fuzz.api"]
    assert [module["status"] for module in summary["modules"]] == ["ok"]
    assert summary["modules"][0]["assets"] == 2
    assert ("GET", "https://example.com/openapi.json") in http.calls
    assert all(url != "https://example.com/users" for _, url in http.calls)


def test_scan_discovers_virtual_hosts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    http = HostAwareHttpClient(
        {"admin.example.com": (200, b"<h1>Admin console</h1>")},
    )
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    words = tmp_path / "vhosts.txt"
    words.write_text("admin\nmissing\n", encoding="utf-8")
    profile = tmp_path / "fuzz-vhosts.yml"
    profile.write_text(
        "version: 1\n"
        "name: fuzz-vhosts\n"
        "description: Probe two Host headers.\n"
        "modules: [fuzz.vhosts]\n"
        "options:\n"
        "  fuzz.vhosts:\n"
        f"    wordlist: {json.dumps(str(words))}\n"
        "    include_bundled: false\n"
        "    schemes: [https]\n"
        "    max_candidates: 2\n"
        "    baseline_samples: 2\n"
        "    concurrency: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["fuzz.vhosts"]
    assert [module["status"] for module in summary["modules"]] == ["ok"]
    assert summary["modules"][0]["assets"] == 1
    assert ("GET", "https://example.com/", "admin.example.com", "93.184.216.34") in http.calls
    assert all(url == "https://example.com/" for _, url, _, _ in http.calls)
    assert all(address == "93.184.216.34" for _, _, _, address in http.calls)
    assert any(host.startswith("reconforge-") for _, _, host, _ in http.calls)


def test_scan_discovers_graphql_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = _create_workspace(tmp_path, methods="GET, HEAD, POST")
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    schema = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": None,
                "subscriptionType": None,
                "types": [
                    {"name": "Query", "kind": "OBJECT"},
                    {"name": "String", "kind": "SCALAR"},
                ],
                "directives": [],
            }
        }
    }
    http = GraphqlHttpClient(
        {
            "https://example.com/graphql": (
                200,
                b'{"data":{"__typename":"Query"}}',
            )
        },
        schema=json.dumps(schema).encode(),
    )
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    words = tmp_path / "graphql.txt"
    words.write_text("graphql\n", encoding="utf-8")
    profile = tmp_path / "fuzz-graphql.yml"
    profile.write_text(
        "version: 1\n"
        "name: fuzz-graphql\n"
        "description: Probe one GraphQL path and introspect it.\n"
        "modules: [fuzz.graphql]\n"
        "options:\n"
        "  fuzz.graphql:\n"
        f"    wordlist: {json.dumps(str(words))}\n"
        "    include_bundled: false\n"
        "    max_candidates: 1\n"
        "    max_seeds: 1\n"
        "    baseline_samples: 2\n"
        "    concurrency: 1\n"
        "    introspect: true\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["fuzz.graphql"]
    assert [module["status"] for module in summary["modules"]] == ["ok"]
    assert summary["modules"][0]["assets"] == 1
    assert all(method == "POST" for method, _, _ in http.calls)
    assert any(url == "https://example.com/graphql" for _, url, _ in http.calls)
    assert any(b"__typename" in body for _, _, body in http.calls)
    assert any(b"__schema" in body for _, _, body in http.calls)
    assert any("reconforge-baseline-" in url for _, url, _ in http.calls)


def test_scan_extracts_javascript_endpoints(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    page = (
        b"<html><script src='/app.js'></script>"
        b"<script>const users = '/api/v1/users';</script></html>"
    )
    http = ContentTypeHttpClient(
        {
            "https://example.com/": (200, page, "text/html"),
            "https://example.com/app.js": (
                200,
                b"const orders = '/api/v1/orders';",
                "application/javascript",
            ),
        }
    )
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    profile = tmp_path / "fuzz-js.yml"
    profile.write_text(
        "version: 1\n"
        "name: fuzz-js\n"
        "description: Extract endpoint references from one page and script.\n"
        "modules: [fuzz.js]\n"
        "options:\n"
        "  fuzz.js:\n"
        "    max_pages: 1\n"
        "    max_scripts: 3\n"
        "    concurrency: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["fuzz.js"]
    assert [module["status"] for module in summary["modules"]] == ["ok"]
    assert summary["modules"][0]["assets"] == 2
    assert ("GET", "https://example.com/app.js") in http.calls
    assert ("GET", "https://example.com/api/v1/users") not in http.calls


def test_scan_recurses_into_discovered_directories(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    http = RouteAwareHttpClient(
        {
            "https://example.com/admin": (200, b"<h1>Admin</h1>"),
            "https://example.com/admin/login": (200, b"<h1>Login</h1>"),
        },
        default=(404, b"<h1>Not found</h1>"),
    )
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    words = tmp_path / "paths.txt"
    words.write_text("admin\nlogin\n", encoding="utf-8")
    profile = tmp_path / "fuzz-recursive.yml"
    profile.write_text(
        "version: 1\n"
        "name: fuzz-recursive\n"
        "description: Recurse one level into a discovered directory.\n"
        "modules: [fuzz.recursive]\n"
        "options:\n"
        "  fuzz.recursive:\n"
        f"    wordlist: {json.dumps(str(words))}\n"
        "    include_bundled: false\n"
        "    max_depth: 1\n"
        "    max_directories: 3\n"
        "    max_candidates: 10\n"
        "    baseline_samples: 2\n"
        "    concurrency: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == ["fuzz.recursive"]
    assert [module["status"] for module in summary["modules"]] == ["ok"]
    assert summary["modules"][0]["assets"] == 2
    assert ("GET", "https://example.com/admin") in http.calls
    assert ("GET", "https://example.com/admin/login") in http.calls


def test_scan_captures_screenshots_after_http_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    tcp = FakeTcpClient({443})
    tls = FakeTlsClient()
    http = FakeHttpClient(headers={"content-type": "text/html"})
    browser = FakeBrowserClient()
    monkeypatch.setattr(scan_commands, "TcpConnector", lambda: tcp)
    monkeypatch.setattr(scan_commands, "TlsInspector", lambda: tls)
    monkeypatch.setattr(scan_commands, "build_scoped_client", lambda *args, **kwargs: http)
    monkeypatch.setattr(scan_commands, "build_browser", lambda *args, **kwargs: browser)
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    profile = tmp_path / "active-screenshots.yml"
    profile.write_text(
        "version: 1\n"
        "name: active-screenshots\n"
        "description: Probe the web service, then capture a screenshot.\n"
        "modules: [active.http, active.ports, active.screenshots, active.services]\n"
        "options:\n"
        "  active.ports:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.services:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.http:\n"
        "    max_hosts: 1\n"
        "  active.screenshots:\n"
        "    max_urls: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == [
        "active.ports",
        "active.services",
        "active.http",
        "active.screenshots",
    ]
    assert [module["status"] for module in summary["modules"]] == ["ok", "ok", "ok", "ok"]
    assert summary["modules"][3]["assets"] == 1
    assert browser.calls == ["https://example.com/"]
    assert browser.closed is True


def test_scan_analyzes_tls_after_service_identification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    tcp = FakeTcpClient({443})
    tls = FakeTlsClient()
    monkeypatch.setattr(scan_commands, "TcpConnector", lambda: tcp)
    monkeypatch.setattr(scan_commands, "TlsInspector", lambda: tls)
    monkeypatch.setattr(
        scan_commands, "build_scoped_client", lambda *args, **kwargs: FakeHttpClient()
    )
    monkeypatch.setattr(
        scan_commands,
        "DnsAddressResolver",
        lambda **kwargs: FakeResolver({"example.com": ["93.184.216.34"]}),
    )
    profile = tmp_path / "active-tls.yml"
    profile.write_text(
        "version: 1\n"
        "name: active-tls\n"
        "description: Scan, identify, then analyse the TLS endpoint.\n"
        "modules: [active.tls, active.ports, active.services]\n"
        "options:\n"
        "  active.ports:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.services:\n"
        "    ports: [443]\n"
        "    max_hosts: 1\n"
        "  active.tls:\n"
        "    max_hosts: 1\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == [
        "active.ports",
        "active.services",
        "active.tls",
    ]
    assert [module["status"] for module in summary["modules"]] == ["ok", "ok", "ok"]
    assert summary["modules"][2]["assets"] == 1
    assert tcp.calls == [("93.184.216.34", 443)]
    assert tls.calls == [
        ("93.184.216.34", 443, "example.com"),
        ("93.184.216.34", 443, "example.com"),
    ]


def test_scan_runs_subdomain_merge_after_discovery(
    tmp_path: Path,
    fake_dns: None,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    words = tmp_path / "merge-words.txt"
    words.write_text("www\napi\n", encoding="utf-8")
    profile = tmp_path / "subdomain-merge.yml"
    profile.write_text(
        "version: 1\n"
        "name: subdomain-merge\n"
        "description: Discover names, then score the merged inventory.\n"
        "modules: [subdomain.bruteforce, subdomain.merge]\n"
        "options:\n"
        "  subdomain.bruteforce:\n"
        f"    wordlist: {json.dumps(str(words))}\n"
        "    include_bundled: false\n"
        "    wildcard_filter: false\n"
        "    permute: false\n"
        "requires_authorization: false\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile)],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == [
        "subdomain.bruteforce",
        "subdomain.merge",
    ]
    assert [module["status"] for module in summary["modules"]] == ["ok", "ok"]
    assert summary["modules"][1]["assets"] >= 2
    assert summary["modules"][1]["findings"] >= 1


def test_scan_runs_subdomain_discovery_then_alive_check(
    tmp_path: Path,
    fake_dns: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    env.update(
        {
            "RECONFORGE_GLOBAL_RPS": "100",
            "RECONFORGE_PER_HOST_RPS": "100",
            "RECONFORGE_BURST": "100",
        }
    )
    http = FakeHttpClient()
    monkeypatch.setattr(
        scan_commands,
        "build_scoped_client",
        lambda *args, **kwargs: http,
    )
    words = tmp_path / "words.txt"
    words.write_text("www\napi\n", encoding="utf-8")
    profile = tmp_path / "subdomain-pipeline.yml"
    profile.write_text(
        "version: 1\n"
        "name: subdomain-pipeline\n"
        "description: Brute force, then check which names answer over HTTP.\n"
        "modules: [subdomain.bruteforce, subdomain.alive]\n"
        "options:\n"
        "  subdomain.bruteforce:\n"
        f"    wordlist: {json.dumps(str(words))}\n"
        "    include_bundled: false\n"
        "    wildcard_filter: false\n"
        "    permute: false\n"
        "requires_authorization: true\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--profile", str(profile), "--authorized"],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    summary = json.loads(result.stdout)["scan"]
    assert summary["status"] == "completed"
    assert [module["module"] for module in summary["modules"]] == [
        "subdomain.bruteforce",
        "subdomain.alive",
    ]
    assert [module["status"] for module in summary["modules"]] == ["ok", "ok"]
    assert summary["modules"][1]["assets"] >= 2
    assert summary["assets"] >= 4
    assert {method for method, _ in http.calls} == {"HEAD"}


def test_scan_denies_a_target_outside_the_workspace_scope(
    tmp_path: Path,
    fake_dns: None,
) -> None:
    env = _create_workspace(tmp_path)

    result = runner.invoke(
        app,
        ["--json", "scan", "other.example", "--module", "passive.dns"],
        env=env,
    )

    assert result.exit_code == 3
    payload = json.loads(result.stderr)
    assert payload["error"]["code"] == "scope.denied"


def test_scan_rejects_an_unknown_module(tmp_path: Path) -> None:
    env = _create_workspace(tmp_path)

    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--module", "passive.nope"],
        env=env,
    )

    assert result.exit_code == 2
    payload = json.loads(result.stderr)
    assert payload["error"]["code"] == "input.invalid"


def test_scan_requires_a_target(tmp_path: Path) -> None:
    result = runner.invoke(app, ["--json", "scan"], env=_env(tmp_path))

    assert result.exit_code == 2
    payload = json.loads(result.stderr)
    assert payload["error"]["code"] == "input.invalid"
    assert "target" in payload["error"]["message"]


def test_scan_rejects_a_target_and_resume_together(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["--json", "scan", "example.com", "--resume", "scan_missing"],
        env=_env(tmp_path),
    )

    assert result.exit_code == 2
    payload = json.loads(result.stderr)
    assert payload["error"]["code"] == "input.invalid"


def test_resume_reports_a_missing_scan(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["--json", "scan", "--resume", "scan_missing"],
        env=_env(tmp_path),
    )

    assert result.exit_code == 1
    payload = json.loads(result.stderr)
    assert payload["error"]["code"] == "scan.not_found"
