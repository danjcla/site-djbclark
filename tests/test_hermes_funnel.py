from copy import deepcopy
from pathlib import Path
import runpy

import pytest


MODULE = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "nixos" / "vps-hub" / "hermes-funnel.py")
)


def test_reconcile_restores_only_the_dedicated_https_path(monkeypatch):
    endpoint = "vps-hub.example.ts.net"
    address = f"{endpoint}:8443"
    before = {
        "TCP": {"443": {"HTTPS": True}, "7263": {"HTTPS": True}},
        "Web": {
            f"{endpoint}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8642"}}},
            f"{endpoint}:7263": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:7263"}}},
        },
    }
    after = deepcopy(before)
    after["TCP"]["8443"] = {"HTTPS": True}
    after["Web"][address] = {"Handlers": {"/hermes-mcp": {"Proxy": "http://127.0.0.1:18791"}}}
    after["AllowFunnel"] = {address: True}
    config = iter([before, after])
    calls = []
    scope = MODULE["reconcile"].__globals__
    monkeypatch.setitem(scope, "verify_auth_listener", lambda: None)
    monkeypatch.setitem(
        scope, "tailscale_json",
        lambda _cli, *args: {"Self": {"DNSName": f"{endpoint}."}} if args == ("status",) else next(config),
    )
    monkeypatch.setattr(scope["subprocess"], "run", lambda args, **_: calls.append(args))

    MODULE["reconcile"]("tailscale")
    assert calls == [[
        "tailscale", "funnel", "--bg", "--yes", "--https=8443",
        "--set-path=/hermes-mcp", "http://127.0.0.1:18791",
    ]]


def test_different_handler_is_reported_as_occupied():
    address = "vps-hub.example.ts.net:8443"
    config = {
        "TCP": {"8443": {"HTTPS": True}},
        "Web": {address: {"Handlers": {"/separate": {"Proxy": "http://127.0.0.1:9000"}}}},
    }
    with pytest.raises(ValueError, match="different handler"):
        MODULE["state"](config, address)
