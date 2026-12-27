#!/usr/bin/env python3
"""Watchdog for the basic-memory-mcp launchd service (port 18796).

SUPERSEDED (2026-10-06) by bin/watchdogd.py, entry watchdogd.d/basic-memory-mcp.toml
(roles/watchdogd), which keeps these thresholds. Delete this file and its test
once com.djbclark.basic-memory-watchdog is booted out (roles/watchdogd/README.md).

Runs periodically (via launchd StartInterval). Each run:
  1. Health-checks the MCP endpoint with a real POST (not a bare GET -- the
     streamable-http transport only replies to a session-initiated POST).
  2. On failure: restarts the launchd job (`launchctl kickstart -k`).
  3. Tracks failure state in a small JSON file so that a restart only
     happens if the state actually changed from healthy, and a repeated
     string of failures (crash-loop) past a threshold stops auto-restarting
     and instead escalates once via Telegram, backing off further checks.

This gives three Telegram outcomes, not an endless stream:
  - "went down, restarting" (first failure after being healthy)
  - "restart worked" (recovered after a failure)
  - "still down after N attempts, giving up -- needs manual look" (escalation,
    sent once, then watchdog goes quiet on this incident until it recovers
    or state file is cleared)
"""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

STATE_FILE = "/Users/djbclark/.hermes/cache/basic_memory_watchdog_state.json"
LOG_FILE = "/Users/djbclark/Library/Logs/basic-memory-mcp/watchdog.log"
LABEL = "com.djbclark.basic-memory-mcp"
URL = "http://127.0.0.1:18796/mcp"
HERMES_BIN = "/Users/djbclark/.local/bin/hermes"


def _inbox_route(key, default):
    """INBOX_ROUTE_<key> from the generated registry/telegram-inbox.env
    (bin/inbox-target export); default if the file is missing or the key
    isn't in it."""
    env_path = Path(__file__).resolve().parent.parent / "registry" / "telegram-inbox.env"
    try:
        for line in env_path.read_text().splitlines():
            if line.startswith(f"INBOX_ROUTE_{key}="):
                return line.split("=", 1)[1]
    except OSError:
        pass
    return default


NOTIFY_TARGET = os.environ.get("NOTIFY_TARGET") or _inbox_route(
    "BASIC_MEMORY_WATCHDOG", "telegram:838808636:44132"  # Watch topic
)

MAX_RESTART_ATTEMPTS = 3  # consecutive failed-then-restarted cycles before giving up
# Don't re-escalate more than once per 6h while still down.
ESCALATION_COOLDOWN_S = 3600 * 6
# Basic Memory can take several minutes to load its embedding model.
STARTUP_GRACE_S = 300
# Under heavy machine load (load average 100-300) a live server can take tens of
# seconds to answer. A timeout means "slow", not "dead": restarting then makes it
# worse (a cold start under load takes minutes, and every client loses its session),
# so only a run of consecutive slow checks (~10 min at StartInterval 120) restarts it.
HEALTH_TIMEOUT_S = 30
SLOW_CHECKS_BEFORE_RESTART = 5


def log(msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}\n"
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line)
    except OSError as exc:
        print(f"watchdog log write failed: {exc}", file=sys.stderr)
    print(line, end="")


def load_state() -> dict:
    try:
        with open(STATE_FILE) as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {
            "status": "healthy",
            "consecutive_failures": 0,
            "last_escalation": 0,
            "attempts_since_healthy": 0,
        }
    return {
        "status": "healthy",
        "consecutive_failures": 0,
        "last_escalation": 0,
        "attempts_since_healthy": 0,
    }


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f)


def health_check():
    """Real MCP initialize handshake, not a bare GET.

    Returns "ok", "slow" (timed out waiting for a reply) or "down".
    """
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "watchdog", "version": "1.0"},
            },
        }
    ).encode()
    req = urllib.request.Request(
        URL,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=HEALTH_TIMEOUT_S) as resp:
            return "ok" if 200 <= resp.status < 300 else "down"
    except urllib.error.HTTPError as e:
        # Some MCP servers return 4xx for a handshake without a session but
        # still prove the ASGI stack is alive and responsive.
        return "ok" if e.code < 500 else "down"
    except (TimeoutError, socket.timeout) as e:
        log(f"health_check slow: {e!r}")
        return "slow"
    except urllib.error.URLError as e:
        if isinstance(e.reason, (TimeoutError, socket.timeout)) or "ConnectionRefusedError" in str(e.reason):
            if "Connection refused" in str(e.reason):
                log(f"health_check failed: {e!r} (Connection refused — process likely dead)")
                return "down"
            log(f"health_check slow: {e!r}")
            return "slow"
        log(f"health_check failed: {e!r}")
        return "down"
    except OSError as e:
        if e.errno in (61, 111):  # Connection refused
            log(f"health_check failed: {e!r} (Connection refused — process likely dead)")
            return "down"
        log(f"health_check failed: {e!r}")
        return "down"


def notify(text):
    try:
        subprocess.run(
            [HERMES_BIN, "send", "--to", NOTIFY_TARGET, text],
            timeout=30,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as e:
        log(f"notify failed: {e!r}")


def restart_service() -> bool:
    try:
        result = subprocess.run(
            ["launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{LABEL}"],
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        log(f"restart_service failed: {e!r}")
        return False
    if result.returncode != 0:
        log(f"restart_service failed: launchctl exited {result.returncode}")
        return False
    return True


def main():
    state = load_state()
    result = health_check()
    now = time.time()

    if result == "ok":
        if state["status"] != "healthy":
            log("recovered")
            # MCP clients connect once at session start and do not retry, so a session that
            # started during the outage stays without basic-memory until it reconnects.
            notify(
                "✅ Basic Memory MCP recovered and is responding again. Agent sessions "
                "started while it was down need /mcp -> reconnect basic-memory."
            )
        state["status"] = "healthy"
        state["consecutive_failures"] = 0
        state["consecutive_slow"] = 0
        state["attempts_since_healthy"] = 0
        save_state(state)
        return

    if result == "slow":
        state["consecutive_slow"] = state.get("consecutive_slow", 0) + 1
        if state["consecutive_slow"] < SLOW_CHECKS_BEFORE_RESTART:
            log(
                f"slow, not restarting ({state['consecutive_slow']}/{SLOW_CHECKS_BEFORE_RESTART})"
            )
            save_state(state)
            return

    last_restart_at = state.get("last_restart_at")
    if state.get("status") == "down" and isinstance(last_restart_at, (int, float)):
        elapsed = now - last_restart_at
        if 0 <= elapsed < STARTUP_GRACE_S:
            log(
                f"startup grace active ({STARTUP_GRACE_S - elapsed:.0f}s remaining); not restarting"
            )
            return

    # unhealthy
    state["consecutive_failures"] = state.get("consecutive_failures", 0) + 1
    log(f"unhealthy (consecutive_failures={state['consecutive_failures']})")

    if state.get("status") == "escalated":
        # already gave up this incident; only re-notify on a cooldown, no restarts
        if now - state.get("last_escalation", 0) > ESCALATION_COOLDOWN_S:
            notify(
                "⚠️ Basic Memory MCP is still down. Watchdog has stopped auto-restarting "
                "this incident (hit the retry limit) -- needs a manual look."
            )
            state["last_escalation"] = now
        save_state(state)
        return

    attempts = state.get("attempts_since_healthy", 0)
    if attempts >= MAX_RESTART_ATTEMPTS:
        log("giving up -- escalating, will not auto-restart further")
        notify(
            f"🛑 Basic Memory MCP failed to come back after {attempts} restart attempts. "
            "Giving up auto-restart to avoid a crash loop -- needs manual investigation. "
            f"(label: {LABEL}, port 18796)"
        )
        state["status"] = "escalated"
        state["last_escalation"] = now
        save_state(state)
        return

    if state["status"] == "healthy":
        notify(
            "🔻 Basic Memory MCP went down (health check failed). Restarting it now..."
        )

    log(f"restarting (attempt {attempts + 1}/{MAX_RESTART_ATTEMPTS})")
    restart_service()
    state["status"] = "down"
    state["consecutive_slow"] = 0
    state["attempts_since_healthy"] = attempts + 1
    state["last_restart_at"] = time.time()
    save_state(state)


if __name__ == "__main__":
    sys.exit(main())
