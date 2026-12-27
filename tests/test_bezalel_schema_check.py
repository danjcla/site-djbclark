"""Focused regression tests for bin/bezalel-schema-check (mutable default & subprocess guards)."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import inspect
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[1]


def _load_bezalel():
    path = str(REPO / "bin" / "bezalel-schema-check")
    loader = importlib.machinery.SourceFileLoader("bezalel_schema_check", path)
    spec = importlib.util.spec_from_loader("bezalel_schema_check", loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_import_has_no_side_effects_and_no_mutable_default():
    mod = _load_bezalel()
    sig = inspect.signature(mod.call)
    assert sig.parameters["extra"].default is None


def test_call_does_not_leak_extra_args_and_sets_check_and_timeout(monkeypatch):
    mod = _load_bezalel()
    calls: list[tuple[list[str], dict]] = []

    def fake_run(cmd, **kwargs):
        calls.append((list(cmd), dict(kwargs)))
        return SimpleNamespace(stdout=b'{"jsonrpc":"2.0","result":{}}')

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    server = {
        "url": "http://192.0.2.1:8080/mcp",
        "headers": {"X-Test-Auth": "aaaa1111"},
    }

    extra_in = ["-H", "Mcp-Session-Id: bbbb2222"]
    extra_snapshot = list(extra_in)

    out1 = mod.call({"id": 1}, server=server)
    out2 = mod.call({"id": 2}, extra_in, server=server)
    out3 = mod.call({"id": 3}, server=server)

    assert out1 == '{"jsonrpc":"2.0","result":{}}'
    assert out2 == '{"jsonrpc":"2.0","result":{}}'
    assert out3 == '{"jsonrpc":"2.0","result":{}}'
    assert extra_in == extra_snapshot
    assert len(calls) == 3

    cmd1, kw1 = calls[0]
    cmd2, kw2 = calls[1]
    cmd3, kw3 = calls[2]

    assert "Mcp-Session-Id: bbbb2222" not in cmd1
    assert "Mcp-Session-Id: bbbb2222" in cmd2
    assert "Mcp-Session-Id: bbbb2222" not in cmd3

    for kw in (kw1, kw2, kw3):
        assert kw["check"] is False
        assert kw["timeout"] == 30
        assert kw["capture_output"] is True


def test_find_locates_nested_bezalel_config():
    mod = _load_bezalel()
    nested = {
        "projects": {
            "sample": {
                "mcpServers": {
                    "bezalel": {"url": "http://192.0.2.10/mcp", "headers": {}},
                }
            }
        }
    }
    assert mod.find(nested) == {"url": "http://192.0.2.10/mcp", "headers": {}}
    assert mod.find({"other": {"nested": 1}}) is None
