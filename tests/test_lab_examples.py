"""Checks for the bundled loopback lab walkthrough assets."""

from __future__ import annotations

import importlib.util
import threading
from http.client import HTTPConnection
from pathlib import Path
from types import ModuleType

from reconforge.core.profiles import build_plan, load_profile_file
from reconforge.core.registry import default_registry
from reconforge.scope.models import load_scope_file

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / "examples" / "lab"


def _load_lab_server() -> ModuleType:
    spec = importlib.util.spec_from_file_location("rf_lab_server", LAB / "server.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_lab_example_scope_profile_and_config_are_valid() -> None:
    scope = load_scope_file(LAB / "scope.yml")
    assert scope.authorization_confirmed is True
    assert scope.limits.allow_private_addresses is True
    assert [str(network) for network in scope.allow_ips] == ["127.0.0.1/32"]
    assert scope.allow_ports == frozenset({8080})

    profile = load_profile_file(LAB / "profile.yml")
    assert profile.name == "lab-walkthrough"
    assert profile.requires_authorization is True
    plan = build_plan(default_registry(), profile)
    planned = [module.slug for module in plan.modules]
    assert set(planned) == {
        "active.ports",
        "active.services",
        "active.http",
        "active.headers",
        "active.tech",
        "active.methods",
        "active.crawl",
        "fuzz.discovery",
    }
    assert "active.crawl" in planned and "fuzz.discovery" in planned


def test_lab_server_serves_walkthrough_routes() -> None:
    lab_server = _load_lab_server()
    server = lab_server.LabHTTPServer(("127.0.0.1", 0), lab_server.LabRequestHandler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    port = server.server_address[1]
    try:
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request("GET", "/")
            response = connection.getresponse()
            body = response.read().decode("utf-8")
            assert response.status == 200
            assert "<title>ReconForge Lab</title>" in body
            assert response.getheader("Server") == "nginx/1.24.0"
            assert response.getheader("X-Powered-By") == "PHP/8.2.1"

            connection.request("GET", "/about")
            response = connection.getresponse()
            assert response.status == 200
            assert "<title>About the lab</title>" in response.read().decode("utf-8")

            connection.request("GET", "/robots.txt")
            response = connection.getresponse()
            assert response.status == 200
            assert "Sitemap: http://127.0.0.1:" in response.read().decode("utf-8")
            connection.close()

            connection = HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("GET", "/admin")
            response = connection.getresponse()
            assert response.status == 404
            response.read()

            server.admin_enabled = True
            connection.request("GET", "/admin")
            response = connection.getresponse()
            assert response.status == 200
            assert "<title>Lab Admin</title>" in response.read().decode("utf-8")

            connection.request("OPTIONS", "/about")
            response = connection.getresponse()
            assert response.status == 204
            assert response.getheader("Allow") == "GET, HEAD, OPTIONS"
            response.read()
        finally:
            connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
