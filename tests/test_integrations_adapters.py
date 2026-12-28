"""Unit tests for optional external-tool adapters and their parsers."""

from __future__ import annotations

import asyncio

import pytest

from reconforge.core.cancellation import CancellationToken
from reconforge.core.errors import ToolNotFound, ValidationError
from reconforge.integrations import tools as tools_module
from reconforge.integrations.adapters import (
    ADAPTERS,
    FfufAdapter,
    HttpxAdapter,
    NaabuAdapter,
    NmapAdapter,
    NucleiAdapter,
    SubfinderAdapter,
    default_tool_runner,
    get_adapter,
    tool_specs,
)
from reconforge.integrations.tools import clear_detection_cache


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    clear_detection_cache()
    yield
    clear_detection_cache()


class FakeProcess:
    def __init__(
        self,
        *,
        stdout: bytes = b"",
        stderr: bytes = b"",
        returncode: int | None = 0,
    ) -> None:
        self._stdout = stdout
        self._stderr = stderr
        self.returncode = returncode
        self.killed = False

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._stdout, self._stderr

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    async def wait(self) -> int:
        return self.returncode if self.returncode is not None else 0


class HangingProcess:
    def __init__(self) -> None:
        self._done = asyncio.Event()
        self.returncode: int | None = None

    async def communicate(self) -> tuple[bytes, bytes]:
        await self._done.wait()
        return b"", b""

    def kill(self) -> None:
        self.returncode = -9
        self._done.set()

    async def wait(self) -> int:
        await self._done.wait()
        return self.returncode if self.returncode is not None else 0


def _version_for(binary: str) -> bytes:
    versions = {
        "subfinder": b"subfinder version 2.6.6\n",
        "amass": b"amass version 4.2.0\n",
        "httpx": b"httpx version 1.6.0\n",
        "nmap": b"Nmap version 7.94\n",
        "naabu": b"naabu version 2.3.1\n",
        "ffuf": b"ffuf version 2.1.0-dev\n",
        "nuclei": b"nuclei version 3.2.9\n",
    }
    return versions[binary]


def _fake_binary(
    monkeypatch: pytest.MonkeyPatch,
    *,
    output: bytes,
) -> tuple[list[tuple[object, ...]], list[dict[str, object]]]:
    calls: list[tuple[object, ...]] = []
    kwargs_calls: list[dict[str, object]] = []

    def which(name: str) -> str:
        return f"/opt/reconforge/bin/{name}"

    async def fake_exec(*args: object, **kwargs: object) -> FakeProcess:
        calls.append(args)
        kwargs_calls.append(kwargs)
        binary = str(args[0]).rsplit("/", 1)[-1]
        if any(flag in args for flag in ("--version", "-version", "-V")):
            return FakeProcess(stdout=_version_for(binary))
        return FakeProcess(stdout=output)

    monkeypatch.setattr(tools_module.shutil, "which", which)
    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fake_exec)
    return calls, kwargs_calls


def test_adapter_registry_has_every_documented_tool() -> None:
    assert [adapter.name for adapter in ADAPTERS] == [
        "subfinder",
        "amass",
        "httpx",
        "nmap",
        "naabu",
        "ffuf",
        "nuclei",
    ]
    assert len(tool_specs()) == 7
    assert get_adapter("nmap").title == "Nmap"
    with pytest.raises(ValidationError, match="unknown external tool adapter"):
        get_adapter("missing")
    runner = default_tool_runner()
    assert len(runner.specs) == 7


def test_adapter_commands_are_rejected_when_targets_are_unsafe() -> None:
    for adapter in ADAPTERS:
        with pytest.raises(ValidationError):
            adapter.build_args("-rf /tmp/evil")
        with pytest.raises(ValidationError):
            adapter.build_args("bad\ntarget")
        with pytest.raises(ValidationError):
            adapter.build_args("")


def test_adapter_build_args() -> None:
    assert SubfinderAdapter().build_args("example.com") == (
        "-d",
        "example.com",
        "-json",
        "-silent",
    )
    assert get_adapter("amass").build_args("example.com") == (
        "enum",
        "-passive",
        "-d",
        "example.com",
        "-json",
        "/dev/stdout",
    )
    assert HttpxAdapter().build_args("https://example.com") == (
        "-u",
        "https://example.com",
        "-json",
        "-silent",
        "-no-color",
    )
    assert NmapAdapter().build_args(
        "example.com", {"ports": (443, 80, 443), "service_detection": True}
    ) == ("-Pn", "-sT", "-oX", "-", "-sV", "-p", "443,80", "example.com")
    assert NaabuAdapter().build_args("example.com", {"ports": [22, 443]}) == (
        "-host",
        "example.com",
        "-json",
        "-silent",
        "-p",
        "22,443",
    )
    assert FfufAdapter().build_args(
        "https://example.com/FUZZ", {"wordlist": "/opt/reconforge/list.txt"}
    ) == (
        "-u",
        "https://example.com/FUZZ",
        "-w",
        "/opt/reconforge/list.txt",
        "-of",
        "json",
        "-o",
        "/dev/stdout",
        "-noninteractive",
        "-s",
    )
    nuclei = NucleiAdapter().build_args(
        "https://example.com",
        {"templates": ("/opt/reconforge/a.yaml",), "severity": ("high", "critical")},
    )
    assert nuclei[:2] == ("-u", "https://example.com")
    assert "-jsonl" in nuclei
    assert "-no-interactsh" in nuclei
    assert nuclei[-4:] == ("-t", "/opt/reconforge/a.yaml", "-severity", "high,critical")


def test_adapter_option_validation() -> None:
    with pytest.raises(ValidationError, match="FUZZ"):
        FfufAdapter().build_args("https://example.com/", {"wordlist": "list.txt"})
    with pytest.raises(ValidationError, match="wordlist"):
        FfufAdapter().build_args("https://example.com/FUZZ", {})
    with pytest.raises(ValidationError, match="templates"):
        NucleiAdapter().build_args("https://example.com", {})
    with pytest.raises(ValidationError, match="ports"):
        NmapAdapter().build_args("example.com", {"ports": (0,)})
    with pytest.raises(ValidationError, match="ports"):
        NmapAdapter().build_args("example.com", {"ports": "80,443"})
    with pytest.raises(ValidationError, match="service_detection"):
        NmapAdapter().build_args("example.com", {"service_detection": "yes"})


async def test_missing_adapter_skips_gracefully_and_require_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: None)
    runner = default_tool_runner()
    adapter = SubfinderAdapter()
    result = await adapter.run(runner, "example.com")
    assert result.executed is False
    assert result.records == ()
    assert result.note is not None and "not found on PATH" in result.note
    with pytest.raises(ToolNotFound):
        await adapter.run(runner, "example.com", require_tool=True)


async def test_unsupported_tool_skips_unless_required(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: f"/opt/{name}")

    async def old_exec(*args: object, **kwargs: object) -> FakeProcess:
        return FakeProcess(stdout=b"subfinder version 1.0.0\n")

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", old_exec)
    runner = default_tool_runner()
    result = await SubfinderAdapter().run(runner, "example.com")
    assert result.executed is False
    assert "older than required" in (result.note or "")
    with pytest.raises(ToolNotFound):
        await SubfinderAdapter().run(runner, "example.com", require_tool=True)


async def test_adapter_runs_parses_and_rechecks_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = (
        b'{"host":"api.example.com","source":"crtsh","ip":"93.184.216.34"}\n'
        b"malformed line\n"
        b'{"host":"evil.invalid","source":"crtsh"}\n'
    )
    calls, kwargs_calls = _fake_binary(monkeypatch, output=output)
    runner = default_tool_runner()
    result = await SubfinderAdapter().run(
        runner,
        "example.com",
        scope_check=lambda host: host.endswith("example.com"),
    )

    assert result.executed is True
    assert result.ok is True
    assert result.malformed == 1
    assert result.out_of_scope == 1
    assert result.records == (
        {"host": "api.example.com", "source": "crtsh", "ip": "93.184.216.34"},
    )
    assert calls[-1] == (
        "/opt/reconforge/bin/subfinder",
        "-d",
        "example.com",
        "-json",
        "-silent",
    )
    assert kwargs_calls[-1]["env"] is not None
    detail = result.run.audit_detail() if result.run is not None else {}
    assert detail["records"] == 2


async def test_adapter_scope_check_fails_closed_on_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_binary(monkeypatch, output=b'{"host":"api.example.com"}\n')
    runner = default_tool_runner()

    def broken_scope(host: str) -> bool:
        raise RuntimeError(f"cannot check {host}")

    result = await SubfinderAdapter().run(
        runner,
        "example.com",
        scope_check=broken_scope,
    )
    assert result.executed is True
    assert result.records == ()
    assert result.out_of_scope == 1


async def test_adapter_timeout_is_reported_without_raising(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: f"/opt/{name}")
    process = HangingProcess()

    async def fake_exec(*args: object, **kwargs: object) -> HangingProcess | FakeProcess:
        if "-version" in args:
            return FakeProcess(stdout=b"subfinder version 2.6.6\n")
        return process

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fake_exec)
    runner = default_tool_runner()
    result = await SubfinderAdapter().run(runner, "example.com", timeout_s=0.05)
    assert result.executed is True
    assert result.timed_out is True
    assert result.records == ()
    assert result.note is not None and "timed out" in result.note


async def test_adapter_cancellation_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reconforge.core.errors import ScanCancelled

    monkeypatch.setattr(tools_module.shutil, "which", lambda name: f"/opt/{name}")
    process = HangingProcess()
    started = asyncio.Event()
    token = CancellationToken("stop plugin")

    async def fake_exec(*args: object, **kwargs: object) -> HangingProcess | FakeProcess:
        if "-version" in args:
            return FakeProcess(stdout=b"subfinder version 2.6.6\n")
        started.set()
        return process

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fake_exec)
    runner = default_tool_runner()
    task = asyncio.create_task(
        SubfinderAdapter().run(
            runner,
            "example.com",
            timeout_s=10,
            cancel=token,
        )
    )
    await asyncio.wait_for(started.wait(), timeout=2)
    token.cancel("stop plugin")
    with pytest.raises(ScanCancelled, match="stop plugin"):
        await task


def test_subfinder_and_amass_parsers_validate_records() -> None:
    subfinder = SubfinderAdapter().parse_output(
        "\n".join(
            [
                '{"host":"A.Example.COM.","source":"crtsh"}',
                '{"host":"bad host"}',
                '{"host":123}',
                "[]",
                "oops",
            ]
        )
    )
    assert subfinder.records == ({"host": "a.example.com", "source": "crtsh"},)
    assert subfinder.malformed == 4

    amass = get_adapter("amass").parse_output(
        "\n".join(
            [
                '{"name":"www.example.com","domain":"example.com",'
                '"addresses":[{"ip":"93.184.216.34"}],"sources":["dns"]}',
                '{"name":"-bad"}',
                '{"addresses":[]}',
            ]
        )
    )
    assert len(amass.records) == 1
    assert amass.records[0]["name"] == "www.example.com"
    assert amass.records[0]["addresses"] == ["93.184.216.34"]
    assert amass.records[0]["sources"] == ["dns"]
    assert amass.malformed == 2


def test_httpx_naabu_and_nuclei_parsers() -> None:
    httpx = HttpxAdapter().parse_output(
        "\n".join(
            [
                '{"url":"https://example.com/","status_code":200,"title":"Home",'
                '"tech":["nginx","React"]}',
                '{"url":"not a url","status_code":200}',
                '{"url":"https://example.com/","status_code":"200"}',
            ]
        )
    )
    assert httpx.records == (
        {
            "url": "https://example.com/",
            "host": "example.com",
            "status_code": 200,
            "title": "Home",
            "tech": ["nginx", "React"],
        },
        {"url": "https://example.com/", "host": "example.com"},
    )
    assert httpx.malformed == 1

    naabu = NaabuAdapter().parse_output(
        "\n".join(
            [
                '{"host":"example.com","ip":"93.184.216.34","port":443}',
                '{"host":"example.com","port":70000}',
                '{"host":"example.com","port":"443"}',
            ]
        )
    )
    assert naabu.records == (
        {
            "host": "example.com",
            "port": 443,
            "protocol": "tcp",
            "ip": "93.184.216.34",
        },
    )
    assert naabu.malformed == 2

    nuclei = NucleiAdapter().parse_output(
        "\n".join(
            [
                '{"template-id":"cve-test","matched-at":"https://example.com/x",'
                '"info":{"name":"Test","severity":"HIGH","tags":["cve","test"]}}',
                '{"info":{"severity":"weird"}}',
                '{"template-id":"x","matched-at":"https://example.com","info":{"severity":"bogus"}}',
            ]
        )
    )
    assert len(nuclei.records) == 2
    assert nuclei.records[0]["severity"] == "high"
    assert nuclei.records[0]["host"] == "example.com"
    assert nuclei.records[1]["severity"] == "unknown"
    assert nuclei.malformed == 1


def test_ffuf_parser_handles_document_and_malformed_shapes() -> None:
    good = (
        '{"results":[{"url":"https://example.com/admin","status":200,'
        '"length":123,"words":10,"lines":5,"input":"admin"},'
        '{"url":"bad","status":200}],"config":{}}'
    )
    parsed = FfufAdapter().parse_output(good)
    assert parsed.records == (
        {
            "url": "https://example.com/admin",
            "host": "example.com",
            "status": 200,
            "length": 123,
            "words": 10,
            "lines": 5,
            "input": "admin",
        },
    )
    assert parsed.malformed == 1

    for text in ("not json", "[]", '{"results": {}}', '{"config": {}}'):
        bad = FfufAdapter().parse_output(text)
        assert bad.records == ()
        assert bad.malformed >= 1


def test_nmap_parser_extracts_open_ports_and_rejects_dtd() -> None:
    xml = b"""<?xml version="1.0"?>
    <nmaprun><host><address addr="93.184.216.34" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/>
        <service name="https" product="nginx" version="1.25.0"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/></port>
    </ports></host></nmaprun>
    """
    parsed = NmapAdapter().parse_output(xml.decode())
    assert parsed.records == (
        {
            "host": "93.184.216.34",
            "port": 443,
            "protocol": "tcp",
            "state": "open",
            "name": "https",
            "product": "nginx",
            "version": "1.25.0",
        },
    )
    assert parsed.malformed == 0

    dtd = '<!DOCTYPE nmaprun [<!ENTITY x "boom">]><nmaprun/>'
    assert NmapAdapter().parse_output(dtd).records == ()
    assert NmapAdapter().parse_output(dtd).malformed == 1
    assert NmapAdapter().parse_output("<nmaprun>").malformed == 1


def test_nmap_parser_handles_oversized_numeric_and_unicode_port_ids() -> None:
    oversized = (
        '<nmaprun><host><address addr="93.184.216.34"/><ports>'
        f'<port protocol="tcp" portid="{"9" * 5000}"><state state="open"/></port>'
        '<port protocol="tcp" portid="²"><state state="open"/></port>'
        "</ports></host></nmaprun>"
    )
    parsed = NmapAdapter().parse_output(oversized)
    assert parsed.records == ()
    assert parsed.malformed == 2
