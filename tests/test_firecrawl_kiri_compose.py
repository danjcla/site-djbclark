"""Offline validation tests for config/firecrawl-kiri/compose.yml."""

import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
COMPOSE_DIR = REPO / "config" / "firecrawl-kiri"
COMPOSE_PATH = COMPOSE_DIR / "compose.yml"
CADDYFILE_PATH = COMPOSE_DIR / "Caddyfile"

EXPECTED_SERVICES = {
    "gate",
    "api",
    "searxng",
    "playwright",
    "redis",
    "rabbitmq",
    "postgres",
}
HEALTHCHECK_SERVICES = {"gate", "api", "searxng", "redis", "rabbitmq", "postgres"}
SECRET_ENV_VARS = {
    ("gate", "FIRECRAWL_SELFHOST_API_KEY"),
    ("api", "POSTGRES_PASSWORD"),
    ("api", "NUQ_RABBITMQ_URL"),
    ("searxng", "DEVSEARCH_GITHUB_TOKEN"),
    ("rabbitmq", "RABBITMQ_DEFAULT_PASS"),
    ("postgres", "POSTGRES_PASSWORD"),
}


def load_compose() -> dict:
    data = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_firecrawl_kiri_compose_parses_and_declares_expected_services():
    data = load_compose()
    assert data["name"] == "firecrawl-kiri"
    services = data["services"]
    assert set(services) == EXPECTED_SERVICES

    assert services["gate"]["ports"] == ["127.0.0.1:18814:8080"]
    for name, svc in services.items():
        if name != "gate":
            assert "ports" not in svc, f"unexpected published host ports on {name}"

    assert services["gate"]["depends_on"] == {"api": {"condition": "service_healthy"}}


def test_firecrawl_kiri_required_healthchecks_exist():
    services = load_compose()["services"]
    for name in HEALTHCHECK_SERVICES:
        hc = services[name].get("healthcheck")
        assert isinstance(hc, dict), f"service {name} missing healthcheck"
        test = hc.get("test")
        assert isinstance(test, list) and len(test) >= 2
        assert test[0] == "CMD"
        assert hc.get("interval")
        assert hc.get("timeout")
        assert isinstance(hc.get("retries"), int) and hc["retries"] > 0

    api_test = " ".join(str(part) for part in services["api"]["healthcheck"]["test"])
    assert "node" in api_test
    assert "http://127.0.0.1:3002/health/readiness" in api_test

    gate_test = " ".join(str(part) for part in services["gate"]["healthcheck"]["test"])
    assert "wget" in gate_test
    assert "http://127.0.0.1:8080/healthz" in gate_test

    caddyfile = CADDYFILE_PATH.read_text(encoding="utf-8")
    assert "handle /healthz" in caddyfile


def test_firecrawl_kiri_no_hardcoded_secrets_or_local_paths():
    compose_raw = COMPOSE_PATH.read_text(encoding="utf-8")
    caddy_raw = CADDYFILE_PATH.read_text(encoding="utf-8")
    for text in (compose_raw, caddy_raw):
        assert not re.search(r"/(?:Users|home)/", text)

    services = load_compose()["services"]
    for svc_name, env_key in SECRET_ENV_VARS:
        val = str(services[svc_name]["environment"][env_key])
        assert re.search(r"\$\{[A-Z0-9_]+:\?[^}]+\}", val), (
            f"{svc_name}.environment.{env_key} must use required env substitution"
        )

    assert "{$FIRECRAWL_SELFHOST_API_KEY}" in caddy_raw
