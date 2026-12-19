#!/usr/bin/env python3
"""Verify and restore the dedicated Hermes Funnel route."""

import http.client
import json
import re
import subprocess
import sys
from copy import deepcopy


PORT = "8443"
PATH = "/hermes-mcp"
BACKEND = "http://127.0.0.1:18791"


def tailscale_json(cli, *args):
    output = subprocess.check_output([cli, *args, "--json"], text=True, timeout=15)
    parsed = json.loads(output)
    if not isinstance(parsed, dict):
        raise ValueError("Tailscale configuration must be a JSON object")
    return parsed


def without_hermes(config, address):
    unchanged = deepcopy(config)
    for section, key in (("Web", address), ("AllowFunnel", address), ("TCP", PORT)):
        if section in unchanged:
            unchanged[section].pop(key, None)
            if not unchanged[section]:
                del unchanged[section]
    return unchanged


def state(config, address):
    """Return whether the owned route is healthy. Refuse an occupied 8443."""
    for key in ("Web", "TCP", "AllowFunnel"):
        if not isinstance(config.get(key, {}), dict):
            raise ValueError(f"Tailscale {key} configuration is not an object")

    web = config.get("Web", {})
    funnels = config.get("AllowFunnel", {})
    if any(key.endswith(f":{PORT}") and key != address for key in (*web, *funnels)):
        raise ValueError("Tailscale port 8443 is assigned to another host")
    tcp = config.get("TCP", {}).get(PORT)
    if tcp is not None and tcp != {"HTTPS": True}:
        raise ValueError("Tailscale port 8443 has a different listener")
    route = web.get(address)
    if route is None:
        if tcp is not None or address in funnels:
            raise ValueError("Tailscale port 8443 is allocated without a verified Hermes handler")
        return False
    expected = {"Handlers": {PATH: {"Proxy": BACKEND}}}
    if route != expected:
        raise ValueError("Tailscale port 8443 has a different handler")
    return tcp == {"HTTPS": True} and funnels.get(address) is True


def verify_auth_listener():
    connection = http.client.HTTPConnection("127.0.0.1", 18791, timeout=5)
    try:
        connection.request("GET", PATH)
        if connection.getresponse().status != 401:
            raise ValueError("Hermes MCP frontend did not refuse unauthenticated access")
    finally:
        connection.close()


def reconcile(cli):
    status = tailscale_json(cli, "status")
    hostname = (status.get("Self") or {}).get("DNSName", "").rstrip(".")
    if not re.fullmatch(r"vps-hub\.[a-z0-9-]+\.ts\.net", hostname):
        raise ValueError("Tailscale is not reporting the vps-hub DNS identity")
    address = f"{hostname}:{PORT}"
    before = tailscale_json(cli, "serve", "status")
    healthy = state(before, address)
    for port, expected in (("443", "http://127.0.0.1:8642"), ("7263", "http://127.0.0.1:7263")):
        key = f"{hostname}:{port}"
        handler = before.get("Web", {}).get(key, {}).get("Handlers", {}).get("/", {})
        if handler.get("Proxy") != expected or before.get("AllowFunnel", {}).get(key) is True:
            raise ValueError(f"Tailscale Serve route on {port} differs from its reviewed tailnet configuration")
    verify_auth_listener()
    if healthy:
        print("Hermes Funnel route verified")
        return
    subprocess.run(
        [cli, "funnel", "--bg", "--yes", f"--https={PORT}", f"--set-path={PATH}", BACKEND],
        check=True,
        timeout=30,
    )
    after = tailscale_json(cli, "serve", "status")
    if not state(after, address):
        raise ValueError("Hermes Funnel route failed readback")
    if without_hermes(before, address) != without_hermes(after, address):
        raise ValueError("an unrelated Tailscale route changed during Hermes repair")
    print("Hermes Funnel route restored and other Tailscale routes preserved")


if __name__ == "__main__":
    try:
        reconcile(sys.argv[1])
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"hermes-funnel: {error}")
