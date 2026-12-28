"""Adversarial parser and scope-matching corpus tests.

Every parser and scope entry point treats its input as untrusted. These tests
feed malformed, hostile, and boundary values to prove the code denies or skips
bad input instead of raising uncaught exceptions.
"""

from __future__ import annotations

import pytest

from reconforge.core.errors import ValidationError
from reconforge.integrations.adapters import ADAPTERS, get_adapter
from reconforge.scope.matcher import ScopeMatcher
from tests.support import make_scope


def test_jsonl_adapters_survive_hostile_corpus() -> None:
    corpus = (
        "",
        "\n\n\r\n",
        "null",
        "[]",
        "{}",
        '"just a string"',
        "123",
        '{"host": null}',
        '{"host": ["example.com"]}',
        '{"host": {"nested": true}}',
        '{"host": "example.com", "extra": ' + "[" * 2000 + "]" * 2000 + "}",
        "not json at all",
        '{"host": "bad\\u0000host"}',
        '{"host": "' + "a" * 5000 + '"}',
        '{"url": "javascript:alert(1)"}',
        '{"url": "http://user:pass@example.com/"}',
        '{"port": 99999}',
        '{"port": true}',
        '{"host":"ok.example.com"}\nextra\n',
    )
    for adapter in ADAPTERS:
        if adapter.name in {"nmap", "ffuf"}:
            continue
        text = "\n".join(corpus)
        parsed = adapter.parse_output(text)
        assert isinstance(parsed.records, tuple)
        assert parsed.malformed >= 0
        assert parsed.truncated >= 0
        for record in parsed.records:
            assert isinstance(record, dict)


def test_xml_and_document_adapters_survive_hostile_corpus() -> None:
    xml_corpus = (
        "",
        "<nmaprun>",
        "<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><nmaprun/>",
        '<nmaprun><host><address addr="bad host"/></host></nmaprun>',
        '<nmaprun><host><address addr="93.184.216.34"/>'
        '<ports><port portid="70000"><state state="open"/></port></ports>'
        "</host></nmaprun>",
        '<nmaprun><host><address addr="93.184.216.34"/>'
        '<ports><port portid="abc"><state state="open"/></port></ports>'
        "</host></nmaprun>",
        '<?xml version="1.0"?><nmaprun><host><address addr="93.184.216.34"/>'
        '<ports><port protocol="tcp" portid="443"><state state="filtered"/>'
        "</port></ports></host></nmaprun>",
    )
    for text in xml_corpus:
        parsed = get_adapter("nmap").parse_output(text)
        assert isinstance(parsed.records, tuple)
        assert parsed.malformed >= 0

    ffuf_corpus = (
        "",
        "not json",
        "[]",
        "null",
        '{"results": "nope"}',
        '{"results": [null, 1, "x", {"url": "bad"}, {"url": "https://example.com/a"}]}',
        '{"results": [{"url": "https://example.com/", "status": "200"}]}',
        '{"results": [{"url": "https://example.com/", "status": 200, "length": -1}]}',
    )
    for text in ffuf_corpus:
        parsed = get_adapter("ffuf").parse_output(text)
        assert isinstance(parsed.records, tuple)


@pytest.mark.parametrize(
    "url",
    [
        "http://user:pass@example.com/",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://example.com/",
        "http://example.com:99999/",
        "http:///no-host",
        "http://example.com/\r\nX-Injected: yes",
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1/",
        "http://[::1]/",
        "http://example.com\\@evil.com/",
        "",
        "http://" + "a" * 300 + ".com/",
        "http://example.com/\x00",
    ],
)
def test_scope_matcher_denies_hostile_urls(url: str) -> None:
    scope = ScopeMatcher(make_scope(domains=("example.com",)))
    decision = scope.check_url(url)
    assert decision.allowed is False, url
    assert not isinstance(decision.detail, Exception)


@pytest.mark.parametrize(
    "host",
    [
        "",
        " ",
        "example.com\r\n.evil.com",
        "exam ple.com",
        "example.com:80",
        "a..example.com",
        "-bad.example.com",
        "bad-.example.com",
        "a" * 64 + ".example.com",
        "a." * 130 + "com",
        "bad\x00.example.com",
        "http://example.com",
        "example.com/path",
        "*.example.com",
    ],
)
def test_scope_matcher_denies_hostile_domains(host: str) -> None:
    scope = ScopeMatcher(make_scope(domains=("example.com",)))
    decision = scope.check_domain(host)
    assert decision.allowed is False, host


def test_scope_matcher_handles_boundary_hosts() -> None:
    scope = ScopeMatcher(make_scope(domains=("example.com",)))
    assert scope.check_domain("EXAMPLE.COM.").allowed
    assert scope.check_domain("xn--exmple-cua.com").allowed is False
    assert scope.check_domain("exämple.com").allowed is False
    assert scope.check_host("[::1]").allowed is False
    assert scope.check_host("::ffff:127.0.0.1").allowed is False
    assert scope.check_url("HTTP://EXAMPLE.COM./path").allowed
    assert scope.check_url("https://example.com:443/").allowed
    assert scope.check_url("http://example.com:8080/").allowed
    port_limited = ScopeMatcher(make_scope(domains=("example.com",), ports=(80, 443)))
    assert port_limited.check_url("http://example.com:8080/").allowed is False
    assert port_limited.check_url("https://example.com:443/").allowed


@pytest.mark.parametrize(
    "target",
    [
        "",
        " ",
        "-rf",
        "--help",
        "bad\x00target",
        "bad\ntarget",
        "a" * 3000,
    ],
)
def test_adapters_reject_hostile_targets_and_options(target: str) -> None:
    for adapter in ADAPTERS:
        with pytest.raises(ValidationError):
            adapter.build_args(target)


def test_adapters_reject_malformed_option_containers() -> None:
    with pytest.raises(ValidationError):
        get_adapter("nmap").build_args("example.com", {"ports": [65536]})
    with pytest.raises(ValidationError):
        get_adapter("nmap").build_args("example.com", {"ports": list(range(1, 1026))})
    with pytest.raises(ValidationError):
        get_adapter("nmap").build_args("example.com", {"ports": [True]})
    with pytest.raises(ValidationError):
        get_adapter("naabu").build_args("example.com", {"ports": "80"})
    with pytest.raises(ValidationError):
        get_adapter("nuclei").build_args(
            "https://example.com", {"templates": (["not", "a", "string"],)}
        )
    with pytest.raises(ValidationError):
        get_adapter("nuclei").build_args("https://example.com", {"templates": (None,)})
    with pytest.raises(ValidationError):
        get_adapter("ffuf").build_args("https://example.com/FUZZ", {"wordlist": "bad\x00list"})
    with pytest.raises(ValidationError):
        get_adapter("nuclei").build_args(
            "https://example.com",
            {"templates": ("ok.yaml",), "severity": "high"},
        )
