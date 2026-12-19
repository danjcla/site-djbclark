"""Tests for the Hermes migration rollout hook (.ade/rollout.toml) and bin/ helpers."""
from __future__ import annotations

import http.server
import importlib.machinery
import importlib.util
import json
import os
import socket
import sqlite3
import subprocess
import threading
import time
import tomllib
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BIN_DIR = REPO_ROOT / "bin"


def _load_script(name: str):
    path = BIN_DIR / name
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_rollout_toml_schema_and_all_helpers_exist():
    hook = REPO_ROOT / ".ade" / "rollout.toml"
    assert hook.is_file()
    data = tomllib.loads(hook.read_text(encoding="utf-8"))
    assert data["schema"] == 1
    assert data["repo"] == "frdminc/site-djbclark"
    assert (REPO_ROOT / data["runbook"]).is_file()
    assert (REPO_ROOT / data["lessons"]).is_file()

    expected_helpers = (
        "hermes-wait-ready",
        "hermes-migrate-baseline",
        "hermes-migrate-drain",
        "hermes-migrate-parity",
        "hermes-migrate-endpoints",
        "litellm-gate-check",
        "xai-oauth-refresher-owner",
    )
    for helper in expected_helpers:
        p = BIN_DIR / helper
        assert p.is_file(), f"missing helper {p}"
        assert os.access(p, os.X_OK), f"helper not executable: {p}"

    check_ids = {c["id"] for c in data["checks"]}
    assert {"baseline", "refresher-owner", "drain", "deploy-vps-hub", "parity", "endpoints",
            "out-of-scope-stay", "bigmac-untouched", "cutover", "litellm-gate",
            "disable-bigmac", "rollback-vps-hub", "rollback-bigmac"}.issubset(check_ids)

    validator = Path.home() / "src" / "djbclark-ade" / "bin" / "ade-rollout-check"
    if validator.is_file() and os.access(validator, os.X_OK):
        proc = subprocess.run(
            [str(validator), "--repo", str(REPO_ROOT), "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, f"ade-rollout-check failed: {proc.stdout}\n{proc.stderr}"
        report = json.loads(proc.stdout)
        assert report["ok"] is True
        assert report["errors"] == []
        assert report["warnings"] == []
        assert report["order"] == ["vps-hub", "bigmac"]


def _start_loop_tick_server(sock_path: Path, reply: bytes = b"1") -> tuple[socket.socket, threading.Event]:
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(5)
    srv.settimeout(0.2)
    stop = threading.Event()

    def _serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.sendall(reply)

    threading.Thread(target=_serve, daemon=True).start()
    return srv, stop


def test_hermes_wait_ready_two_phase_systemd_and_rejects_old_pid(tmp_path: Path):
    mod = _load_script("hermes-wait-ready")
    hermes_home = tmp_path / "hermes"
    hold_file = tmp_path / "gateway.hold"
    before_file = tmp_path / "before.json"

    sock100 = hermes_home / "state" / "gateway.loop-tick.100.sock"
    srv100, stop100 = _start_loop_tick_server(sock100)
    try:
        old_info = {
            "load_state": "loaded", "active_state": "active", "sub_state": "running",
            "result": "success", "running": True, "pid": 100, "start_token": "mono:1000", "restarts": 0,
        }
        with mock.patch.object(mod, "inspect_systemd_unit", return_value=old_info):
            snap = mod.capture_snapshot("systemd", "hermes-gateway.service", hermes_home, hold_file)
            assert snap["running"] is True and snap["loop_tick_ready"] is True
            before_file.write_text(json.dumps(snap), encoding="utf-8")

            rc, res = mod.wait_gateway_ready(
                snap, "systemd", "hermes-gateway.service", hermes_home, hold_file, [], 1, 1, 120
            )
            assert rc == 1 and "never restarted" in res["reason"]
    finally:
        stop100.set()
        srv100.close()

    sock200 = hermes_home / "state" / "gateway.loop-tick.200.sock"
    srv200, stop200 = _start_loop_tick_server(sock200)
    try:
        new_info = {
            "load_state": "loaded", "active_state": "active", "sub_state": "running",
            "result": "success", "running": True, "pid": 200, "start_token": "mono:2000", "restarts": 0,
            "tz": "America/New_York",
        }
        before = json.loads(before_file.read_text(encoding="utf-8"))
        with mock.patch.object(mod, "inspect_systemd_unit", return_value=new_info):
            rc, res = mod.wait_gateway_ready(
                before, "systemd", "hermes-gateway.service", hermes_home, hold_file, [], 5, 1, 120,
                expect_tz="America/New_York",
            )
            assert rc == 0 and res["ok"] is True and res["after"]["pid"] == 200

        # Missing or wrong TZ must fail readiness when --expect-tz is set
        wrong_tz = {**new_info, "tz": "UTC"}
        with mock.patch.object(mod, "inspect_systemd_unit", return_value=wrong_tz):
            rc, res = mod.wait_gateway_ready(
                before, "systemd", "hermes-gateway.service", hermes_home, hold_file, [], 5, 1, 120,
                expect_tz="America/New_York",
            )
            assert rc == 1 and "TZ mismatch" in res["reason"]

        restarted_info = {**new_info, "restarts": 1}
        with mock.patch.object(mod, "inspect_systemd_unit", return_value=restarted_info):
            rc, res = mod.wait_gateway_ready(
                before, "systemd", "hermes-gateway.service", hermes_home, hold_file, [], 5, 1, 120
            )
            assert rc == 1 and "NRestarts=1" in res["reason"]
    finally:
        stop200.set()
        srv200.close()


def test_hermes_wait_ready_launchd_rejects_runs_jump(tmp_path: Path):
    mod = _load_script("hermes-wait-ready")
    hermes_home = tmp_path / "hermes"
    hold_file = tmp_path / "gateway.hold"
    before = {
        "schema": 1, "platform": "launchd", "target": "com.stayturgid.hermes-gateway",
        "running": True, "pid": 100, "start_token": "lstart:old", "runs": 1,
    }
    jumped = {
        "loaded": True, "state": "running", "running": True, "pid": 300,
        "start_token": "lstart:new", "restarts": 0, "runs": 3,
    }
    with mock.patch.object(mod, "inspect_launchd_job", return_value=jumped):
        rc, res = mod.wait_gateway_ready(
            before, "launchd", "com.stayturgid.hermes-gateway", hermes_home, hold_file, [], 5, 1, 120
        )
        assert rc == 1
        assert "runs jumped 1 -> 3" in res["reason"]


def test_hermes_wait_ready_held_staged_mode(tmp_path: Path):
    mod = _load_script("hermes-wait-ready")
    hermes_home = tmp_path / "hermes"
    hold_file = tmp_path / "gateway.hold"
    hold_file.write_text("held\n", encoding="utf-8")

    stopped = {
        "load_state": "loaded", "active_state": "inactive", "sub_state": "dead",
        "result": "success", "running": False, "pid": None, "start_token": None, "restarts": 0,
    }
    dash_ok = {
        "load_state": "loaded", "active_state": "active", "sub_state": "running",
        "result": "success", "running": True, "pid": 300, "start_token": "mono:3000", "restarts": 0,
    }

    with mock.patch.object(mod, "inspect_systemd_unit", side_effect=lambda n: dash_ok if n == "hermes-dashboard.service" else stopped):
        before = mod.capture_snapshot("systemd", "hermes-gateway.service", hermes_home, hold_file)
        rc, res = mod.wait_held_staged(
            before, "systemd", "hermes-gateway.service", hermes_home, hold_file,
            ["hermes-dashboard.service"], None, 5, 1, 120,
        )
        assert rc == 0 and res["ok"] is True

    with mock.patch.object(mod, "inspect_systemd_unit", return_value={**dash_ok, "pid": 400}):
        rc, res = mod.wait_held_staged(
            before, "systemd", "hermes-gateway.service", hermes_home, hold_file, [], None, 5, 1, 120,
        )
        assert rc == 1 and "running while hold" in res["reason"]


def _make_fake_hermes_home(root: Path, secret_canary: str = "SUPER_SECRET_CANARY_987654321") -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".env").write_text(
        f"TELEGRAM_BOT_TOKEN={secret_canary}\nHERMES_MCP_TOKEN={secret_canary}\nHERMES_CLINE_API_KEY={secret_canary}\n",
        encoding="utf-8",
    )
    (root / "auth.json").write_text(
        json.dumps({"providers": {"xai": {"access_token": secret_canary, "refresh_token": secret_canary}}}),
        encoding="utf-8",
    )
    (root / "config.yaml").write_text(
        "model:\n  default: deepseek-v4\n  provider: openrouter\nmcp_servers:\n  basic-memory:\n    url: http://127.0.0.1:18796\n",
        encoding="utf-8",
    )
    (root / "SOUL.md").write_text("Hermes soul\n", encoding="utf-8")
    (root / "memories").mkdir()
    (root / "memories" / "MEMORY.md").write_text("mem\n", encoding="utf-8")
    (root / "cron").mkdir()
    (root / "cron" / "jobs.json").write_text(
        json.dumps({"jobs": [{"id": "job-1", "cmd": "/Users/djbclark/bin/x"}]}),
        encoding="utf-8",
    )
    conn = sqlite3.connect(root / "state.db")
    conn.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, status TEXT)")
    conn.execute("INSERT INTO sessions VALUES ('s1', 'idle')")
    conn.commit()
    conn.close()
    old = time.time() - 300
    os.utime(root / "state.db", (old, old))


def test_baseline_never_leaks_secrets_only_compare_and_parity(tmp_path: Path):
    base_mod = _load_script("hermes-migrate-baseline")
    parity_mod = _load_script("hermes-migrate-parity")

    canary = "SUPER_SECRET_CANARY_987654321"
    src_home = tmp_path / "bigmac-hermes"
    tgt_home = tmp_path / "vps-hermes"
    _make_fake_hermes_home(src_home, canary)
    _make_fake_hermes_home(tgt_home, canary)
    # Remove HERMES_CLINE_API_KEY from target .env to prove CLINE_API_KEY alias in manifest covers it.
    (tgt_home / ".env").write_text(f"TELEGRAM_BOT_TOKEN={canary}\nHERMES_MCP_TOKEN={canary}\n", encoding="utf-8")
    (tgt_home / "cron" / "jobs.json").write_text(
        json.dumps({"jobs": [{"id": "job-1", "cmd": "/home/djbclark/bin/x"}]}),
        encoding="utf-8",
    )

    mac_svcs = {
        "com.djbclark.saner-mcp-bridge": {"running": True, "pid": 50, "plist_sha256": "aaa"},
        "com.djbclark.saner-mcp-auth": {"running": True, "pid": 51, "plist_sha256": "bbb"},
        "com.djbclark.claude-mcp-bridge": {"running": True, "pid": 52, "plist_sha256": "ccc"},
        "com.djbclark.claude-mcp-auth": {"running": True, "pid": 53, "plist_sha256": "ddd"},
    }
    with mock.patch.object(base_mod, "inspect_services", return_value=(mac_svcs, {"active": True, "mechanism": "launchd", "pid": 11})):
        src_snap = base_mod.collect_baseline("macos", src_home, REPO_ROOT, tmp_path)
    assert canary not in json.dumps(src_snap)
    assert base_mod.compare_baselines(src_snap, src_snap, only_groups=["saner-mcp", "claude-mcp"]) == []

    # Stopping saner-mcp must trigger diff under --only saner-mcp,claude-mcp
    changed = json.loads(json.dumps(src_snap))
    changed["services"]["com.djbclark.saner-mcp-bridge"]["running"] = False
    diffs = base_mod.compare_baselines(src_snap, changed, only_groups=["saner-mcp", "claude-mcp"])
    assert any("saner-mcp-bridge" in d for d in diffs)

    with mock.patch.object(base_mod, "inspect_services", return_value=({"hermes-gateway.service": {"tz": "America/New_York"}}, {"active": False, "mechanism": None, "pid": None})):
        with mock.patch.object(base_mod, "inspect_listeners_linux", return_value={"9119": ["100.82.208.87"], "14012": ["100.82.208.87"], "18790": ["127.0.0.1"], "14011": ["127.0.0.1"]}):
            tgt_snap = base_mod.collect_baseline("nixos", tgt_home, REPO_ROOT, tmp_path)

    report = parity_mod.check_parity(src_snap, tgt_snap, {"CLINE_API_KEY"}, set(), set(), allow_home_remap=True)
    assert report["ok"] is True, report

    # Wrong TZ on vps-hub must fail parity
    utc_snap = json.loads(json.dumps(tgt_snap))
    utc_snap["gateway_tz"] = "UTC"
    utc_report = parity_mod.check_parity(src_snap, utc_snap, {"CLINE_API_KEY"}, set(), set(), allow_home_remap=True)
    assert utc_report["ok"] is False and any("TZ=" in g for g in utc_report["gaps"])

    # Disallowed listener binds (0.0.0.0 on 9119, tailnet IP on loopback-only 18790) must fail parity
    bad_bind = json.loads(json.dumps(tgt_snap))
    bad_bind["listeners"]["9119"] = ["0.0.0.0"]
    bad_bind["listeners"]["18790"] = ["100.82.208.87"]
    bind_report = parity_mod.check_parity(src_snap, bad_bind, {"CLINE_API_KEY"}, set(), set(), allow_home_remap=True)
    assert bind_report["ok"] is False
    assert any("port 9119" in g for g in bind_report["gaps"])
    assert any("port 18790" in g for g in bind_report["gaps"])

    tgt_snap["user_files"].pop("memories/MEMORY.md")
    bad_report = parity_mod.check_parity(src_snap, tgt_snap, {"CLINE_API_KEY"}, set(), set(), allow_home_remap=True)
    assert bad_report["ok"] is False
    assert any("memories/MEMORY.md" in g for g in bad_report["gaps"])


def test_drain_check_idle_and_active(tmp_path: Path):
    drain_mod = _load_script("hermes-migrate-drain")
    h = tmp_path / "hermes"
    _make_fake_hermes_home(h)
    assert drain_mod.main(["--hermes-home", str(h), "--skip-process-check"]) == 0

    conn = sqlite3.connect(h / "state.db")
    conn.execute("INSERT INTO sessions VALUES ('s2', 'running')")
    conn.commit()
    conn.close()
    old = time.time() - 300
    os.utime(h / "state.db", (old, old))
    assert drain_mod.main(["--hermes-home", str(h), "--skip-process-check"]) == 1


def test_xai_oauth_refresher_owner_matrix():
    mod = _load_script("xai-oauth-refresher-owner")
    b_on, b_off = {"host": "bigmac", "active": True}, {"host": "bigmac", "active": False}
    v_on, v_off = {"host": "vps-hub", "active": True}, {"host": "vps-hub", "active": False}

    assert mod.evaluate_ownership(b_on, v_off, expect="bigmac")[0] == 0
    assert mod.evaluate_ownership(b_off, v_on, expect="vps-hub")[0] == 0
    assert mod.evaluate_ownership(b_on, v_on)[0] == 1
    assert mod.evaluate_ownership(b_off, v_off)[0] == 1
    assert mod.evaluate_ownership(b_on, None)[0] == 2


def test_endpoints_and_litellm_gate_checks_with_local_mock_http(tmp_path: Path):
    ep_mod = _load_script("hermes-migrate-endpoints")
    gate_mod = _load_script("litellm-gate-check")
    mcp_tok = "TEST_MCP_TOKEN_NEVER_PRINT_123"
    gate_tok = "TEST_GATE_TOKEN_NEVER_PRINT_456"

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            if self.path == "/api/status":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')
            elif self.path == "/v1/models":
                if self.headers.get("Authorization") == f"Bearer {gate_tok}":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"data":[]}')
                else:
                    self.send_response(401)
                    self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            if self.path == "/hermes-mcp/mcp":
                if self.headers.get("Authorization") != f"Bearer {mcp_tok}":
                    self.send_response(401)
                    self.end_headers()
                    return
                req = json.loads(raw.decode("utf-8"))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if req["method"] == "initialize":
                    self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {}}}).encode())
                else:
                    self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "ask_hermes"}]}}).encode())

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        mcp_res = ep_mod.check_mcp_endpoint(f"http://127.0.0.1:{port}/hermes-mcp/mcp", mcp_tok)
        assert mcp_res["ok"] is True and mcp_res["tools_count"] == 1
        assert mcp_tok not in json.dumps(mcp_res)

        dash_res = ep_mod.check_dashboard_endpoint(f"http://127.0.0.1:{port}/api/status")
        assert dash_res["ok"] is True

        # LiteLLM gate check: pass when config points to gate and auth works
        cfg = tmp_path / "litellm.yaml"
        cfg.write_text(f"model_list:\n  - model_name: grok-sub\n    litellm_params:\n      api_base: http://127.0.0.1:{port}/v1\n", encoding="utf-8")
        cfg_res = gate_mod.check_litellm_config(cfg, f"http://127.0.0.1:{port}/v1")
        assert cfg_res["ok"] is True
        gate_res = gate_mod.check_gate_auth(f"http://127.0.0.1:{port}/v1", gate_tok)
        assert gate_res["ok"] is True
        assert gate_tok not in json.dumps(gate_res)

        # Fail if LiteLLM config still references local 127.0.0.1:14011
        cfg.write_text(f"api_base: http://127.0.0.1:{port}/v1\nlegacy: http://127.0.0.1:14011/v1\n", encoding="utf-8")
        assert gate_mod.check_litellm_config(cfg, f"http://127.0.0.1:{port}/v1")["ok"] is False
    finally:
        server.shutdown()
        server.server_close()
