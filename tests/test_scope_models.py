"""Scope parsing, decisions, and file loading."""

from __future__ import annotations

from pathlib import Path

import pytest

from reconforge.core.errors import AuthorizationRequired, ConfigError, ValidationError
from reconforge.models.enums import DenialReason
from reconforge.scope.models import (
    DomainRule,
    ScopeDecision,
    ScopeLimits,
    ScopeSpec,
    ip_literal,
    load_scope_file,
)


def test_domain_rule_matching() -> None:
    rule = DomainRule(domain="example.com")
    assert rule.matches("example.com") is True
    assert rule.matches("sub.example.com") is True
    assert rule.matches("notexample.com") is False

    exact = DomainRule(domain="example.com", include_subdomains=False)
    assert exact.matches("example.com") is True
    assert exact.matches("sub.example.com") is False


def test_scope_spec_parses_and_is_immutable() -> None:
    spec = ScopeSpec.from_mapping(
        {
            "version": 1,
            "authorization": {"confirmed": True, "reference": "TICKET-123"},
            "allow": {
                "domains": [
                    "*.Example.COM",
                    {"domain": "internal.example", "include_subdomains": False},
                ],
                "ips": ["192.0.2.0/24", "2001:db8::/32"],
                "ports": [80, 443, 443],
                "schemes": ["HTTPS", "http"],
                "methods": ["get", "HEAD"],
            },
            "deny": {"domains": ["secret.example.com"], "ips": ["192.0.2.128/25"]},
            "limits": {"global_rps": 5, "max_redirects": 0, "allow_private_addresses": True},
        }
    )

    assert spec.authorization_confirmed is True
    assert spec.authorization_reference == "TICKET-123"
    assert spec.allow_domains[0].domain == "example.com"
    assert spec.allow_domains[1].include_subdomains is False
    assert spec.allow_ports == frozenset({80, 443})
    assert spec.allow_schemes == frozenset({"http", "https"})
    assert spec.allow_methods == frozenset({"GET", "HEAD"})
    assert spec.deny_domains[0].domain == "secret.example.com"
    assert spec.limits.global_rps == 5.0
    assert spec.limits.max_redirects == 0
    assert spec.limits.allow_private_addresses is True
    assert len(spec.digest) == 64
    assert len(spec.to_dict()["allow"]["domains"]) == 2  # type: ignore[index]
    assert spec.digest == ScopeSpec.from_mapping(spec.to_dict()).digest


def test_scope_spec_defaults() -> None:
    spec = ScopeSpec.from_mapping({"allow": {"domains": ["example.com"]}})
    assert spec.version == 1
    assert spec.authorization_confirmed is False
    assert spec.allow_schemes == frozenset({"http", "https"})
    assert spec.allow_methods == frozenset({"GET", "HEAD"})
    assert spec.limits == ScopeLimits()
    assert spec.to_dict()["allow"]["ports"] is None  # type: ignore[index]


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"allow": {}},
        {"allow": {"domains": ["com"]}},
        {"allow": {"domains": ["*"]}},
        {"allow": {"domains": ["*.com"]}},
        {"allow": {"domains": [{}]}},
        {"allow": {"domains": [{"domain": "example.com", "unknown": True}]}},
        {"allow": {"domains": ["example.com"], "ports": []}},
        {"allow": {"domains": ["example.com"], "ports": [0]}},
        {"allow": {"domains": ["example.com"], "ports": [70000]}},
        {"allow": {"domains": ["example.com"], "schemes": []}},
        {"allow": {"domains": ["example.com"], "schemes": ["ftp"]}},
        {"allow": {"domains": ["example.com"], "methods": []}},
        {"allow": {"domains": ["example.com"], "methods": ["BAD METHOD"]}},
        {"allow": {"domains": ["example.com"]}, "deny": {"unknown": []}},
        {"allow": {"domains": ["example.com"]}, "limits": {"global_rps": 0}},
        {"allow": {"domains": ["example.com"]}, "limits": {"max_concurrency": 100}},
        {"allow": {"domains": ["example.com"]}, "limits": {"allow_private_addresses": "yes"}},
        {"allow": {"domains": ["example.com"]}, "version": 2},
        {"allow": {"domains": ["example.com"]}, "unknown": True},
        "not a mapping",
    ],
)
def test_invalid_scope_is_rejected(payload: object) -> None:
    with pytest.raises(ValidationError):
        ScopeSpec.from_mapping(payload)


def test_scope_authorization_gate_requires_both_confirmations() -> None:
    unconfirmed = ScopeSpec.from_mapping({"allow": {"domains": ["example.com"]}})
    with pytest.raises(AuthorizationRequired, match=r"authorization\.confirmed"):
        unconfirmed.require_authorization(cli_confirmed=True)

    confirmed = ScopeSpec.from_mapping(
        {
            "authorization": {"confirmed": True, "reference": "TICKET"},
            "allow": {"domains": ["example.com"]},
        }
    )
    with pytest.raises(AuthorizationRequired, match="--authorized"):
        confirmed.require_authorization(cli_confirmed=False)
    confirmed.require_authorization(cli_confirmed=True)


def test_scope_decision_invariants() -> None:
    allowed = ScopeDecision.allow("fine")
    denied = ScopeDecision.deny(DenialReason.EXCLUDED, "no")
    assert bool(allowed) is True
    assert bool(denied) is False
    assert denied.reason is DenialReason.EXCLUDED
    assert denied.detail == "no"

    with pytest.raises(ValueError):
        ScopeDecision(allowed=True, reason=DenialReason.EXCLUDED)
    with pytest.raises(ValueError):
        ScopeDecision(allowed=False)
    # An empty detail is allowed; only the reason invariant is enforced.
    assert ScopeDecision(allowed=False, reason=DenialReason.EXCLUDED).detail == ""


def test_ip_literal() -> None:
    assert str(ip_literal("192.0.2.1")) == "192.0.2.1"
    assert str(ip_literal("[::1]")) == "::1"
    assert ip_literal("example.com") is None
    assert ip_literal("999.1.1.1") is None


def test_load_scope_file(tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.yml"
    scope_file.write_text(
        "authorization:\n  confirmed: true\nallow:\n  domains:\n    - example.com\n",
        encoding="utf-8",
    )
    spec = load_scope_file(scope_file)
    assert spec.authorization_confirmed is True
    assert spec.allow_domains[0].domain == "example.com"


def test_load_scope_file_reports_errors(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read scope file"):
        load_scope_file(tmp_path / "missing.yml")

    invalid_yaml = tmp_path / "invalid.yml"
    invalid_yaml.write_text("allow: [unclosed\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_scope_file(invalid_yaml)

    empty = tmp_path / "empty.yml"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(ValidationError):
        load_scope_file(empty)
