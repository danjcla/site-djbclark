#!/usr/bin/env python3
"""Report pool setup and quota visibility gaps on a Paseo host.

Run as a fleet-watch checks.d drop-in. Compare the local Paseo provider catalog
and cached aiuse routing report. Expected and previously measured pools remain
visible when they disappear. Alert once per incident, including on the first run,
and re-arm on recovery. A published quota reset and a low advisory floor are
normal consumption states. Catalog readiness alone does not prove account login.

Use --expect-provider ID and --expect-pool PROVIDER[/ACCOUNT[/POOL_ID]] for
required providers or accounts that might never have appeared. Options repeat.
Use --check-only to read and report without writing state or sending alerts.
With --ssh-host ALIAS, read the target's sources over an existing SSH setup and
keep the target's state and notification delivery on the monitoring host.

Exit 0 means the sources were read and any notification was sent. Exit 2 lets
fleet-watch report repeated source failures or retry failed alerts.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
from pathlib import Path

# Every provider aiuse reports is watched (widened 2026-12-01 at djbclark's word). Pools whose account
# is not a card at all are still watched — a vanished pool is worth knowing about either way.
IGNORE_PROVIDERS: tuple[str, ...] = ()
AIUSE_TIMEOUT = 45
STATE_DEFAULT = os.path.expanduser("~/.local/state/fleet-watch/pool-health.json")

AUTH_HINTS = (
    "auth",
    "unauthor",
    "forbidden",
    "payment",
    "credit",
    "billing",
    "card",
    "subscription",
    "invalid",
    "revoked",
    "expired",
)


def source_command(argv: list[str], ssh_host: str | None) -> list[str]:
    if ssh_host is None:
        return argv
    remote_path = 'PATH="$HOME/.local/bin:/run/current-system/sw/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"'
    return [
        "ssh",
        "-n",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ConnectTimeout=5",
        "--",
        ssh_host,
        f"{remote_path} exec {shlex.join(argv)}",
    ]


def read_aiuse(ssh_host: str | None = None) -> dict:
    """Run aiuse once. Raises RuntimeError with a short reason on any failure."""
    try:
        proc = subprocess.run(
            source_command(["aiuse", "--available", "--json"], ssh_host),
            capture_output=True,
            text=True,
            timeout=AIUSE_TIMEOUT,
            check=False,
        )
    except OSError as exc:
        message = "cannot run SSH for aiuse" if ssh_host else "cannot run local aiuse"
        if isinstance(exc, FileNotFoundError) and ssh_host is None:
            message = "aiuse not on PATH"
        raise RuntimeError(message) from None
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"aiuse timed out after {AIUSE_TIMEOUT}s") from None
    if ssh_host and proc.returncode == 255:
        raise RuntimeError("SSH could not read aiuse")
    if proc.returncode not in (0, 3):
        raise RuntimeError(f"aiuse exit {proc.returncode}")
    try:
        report = json.loads(proc.stdout)
    except ValueError:
        raise RuntimeError("aiuse output is not JSON") from None
    if not isinstance(report, dict) or not all(
        isinstance(report.get(k), list) for k in ("available", "unavailable")
    ):
        raise RuntimeError("aiuse output has no routing lists")
    return report


def read_paseo(ssh_host: str | None = None) -> list[dict]:
    try:
        proc = subprocess.run(
            source_command(["paseo", "provider", "ls", "--json"], ssh_host),
            capture_output=True,
            text=True,
            timeout=12,
            check=True,
        )
        catalog = json.loads(proc.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        location = "remote" if ssh_host else "local"
        raise RuntimeError(
            f"cannot read the {location} Paseo provider catalog"
        ) from None
    if not isinstance(catalog, list) or not all(
        isinstance(row, dict) and isinstance(row.get("provider"), str)
        for row in catalog
    ):
        raise RuntimeError("invalid Paseo provider catalog")
    return catalog


def provider_gaps(catalog: list[dict], expected: set[str]) -> dict[str, str]:
    """Report required or enabled providers whose catalogs are not ready."""
    by_id = {row["provider"]: row for row in catalog}
    enabled = {
        key for key, row in by_id.items() if row.get("enabled") in ("Enabled", True)
    }
    gaps = {}
    for key in sorted(expected | enabled):
        if key not in by_id:
            gaps[key] = "missing from Paseo"
        elif key not in enabled:
            gaps[key] = "disabled in Paseo"
        elif by_id[key].get("status") not in ("available", "ready"):
            status = by_id[key].get("status")
            gaps[key] = "Paseo reports " + {
                "error": "an error",
                "unavailable": "unavailable",
                "loading": "loading",
            }.get(status, "unknown status")
    return gaps


def pool_key(pool: dict) -> str:
    return f"{pool.get('provider')}/{pool.get('account')}/{pool.get('pool_id')}"


def verdict(pool: dict, section: str) -> str:
    headroom = pool.get("headroom_percent")
    floor = pool.get("floor_percent")
    if section == "excluded":
        return "excluded"
    if section == "available":
        if pool.get("fresh") is False:
            return "unknown"
        return (
            "low"
            if headroom is not None and floor is not None and headroom <= floor
            else "usable"
        )
    # aiuse 5.9.0 / schema 1.9 publishes the publisher's own recovery class, which is better
    # than anything we can infer: reset = a published reset, top_up = money, operator = a
    # human decision, unknown = the collector could not tell. Prefer it when present.
    recovery = str(pool.get("recovery") or "").lower()
    if recovery == "reset":
        return "quota"
    if recovery in ("top_up", "operator"):
        return "broken"
    if recovery == "unknown":
        return "unknown"
    reason = str(pool.get("reason") or "").lower()
    if any(hint in reason for hint in AUTH_HINTS):
        return "broken"
    if pool.get("available_at"):
        return "quota"
    return "quota" if pool.get("available_at") else "unknown"


def survey(report: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for section in ("available", "unavailable", "excluded"):
        for pool in report.get(section) or []:
            if not isinstance(pool, dict):
                continue
            out[pool_key(pool)] = {
                "pool_id": pool.get("pool_id"),
                "provider": pool.get("provider"),
                "account": pool.get("account"),
                "usable": verdict(pool, section),
                "reason": pool.get("reason"),
                "available_at": pool.get("available_at"),
                "recovery": pool.get("recovery"),
                "headroom": pool.get("headroom_percent"),
                "window": pool.get("binding_window"),
            }
    return out


def retain_missing(current: dict, previous: dict, expected: list[str]) -> None:
    for key, row in previous.items():
        if (
            key not in current
            and row["usable"] != "excluded"
            and not row.get("expected_only")
        ):
            current[key] = {
                **row,
                "usable": "missing",
                "headroom": None,
                "available_at": None,
                "reason": None,
            }
    for identity in expected:
        parts = identity.split("/", 2)
        if any(key.split("/", 2)[: len(parts)] == parts for key in current):
            continue
        provider, account, pool_id = (parts + [None] * 3)[:3]
        current[identity] = {
            "provider": provider,
            "account": account,
            "pool_id": pool_id,
            "usable": "missing",
            "headroom": None,
            "available_at": None,
            "reason": None,
            "expected_only": True,
        }


def degradations(current: dict, previous: dict) -> list[tuple[str, str]]:
    """Alert on unhealthy transitions, including the first observation."""
    found: list[tuple[str, str]] = []
    watched = providers(current)
    for key, now in current.items():
        if now["provider"] not in watched:
            continue
        was = (previous.get(key) or {}).get("usable")
        if now["usable"] == "broken" and was != "broken":
            detail = f"{now['reason'] or 'no reason'}"
            if not now["available_at"]:
                detail += ", no reset time"
            found.append((key, f"stopped working ({detail})"))
        elif now["usable"] == "missing" and was != "missing":
            found.append((key, "missing from the aiuse report"))
        elif now["usable"] == "unknown" and was != "unknown":
            found.append((key, "no verified quota reading"))
    return found


def providers(current: dict) -> list[str]:
    """Every provider in the report, minus the ignore list, sorted for stable output."""
    return sorted(
        {v["provider"] for v in current.values() if v["provider"]}
        - set(IGNORE_PROVIDERS)
    )


def summary(current: dict) -> str:
    """One line: overall counts, the lowest usable headroom, then only the pools that are broken."""
    every = [
        v
        for v in current.values()
        if v["provider"] in providers(current) and v["usable"] != "excluded"
    ]
    usable = [p for p in every if p["usable"] == "usable"]
    lowest = min(
        (p["headroom"] for p in usable if p["headroom"] is not None), default=None
    )
    line = f"{len(usable)}/{len(every)} pools usable"
    if lowest is not None:
        line += f" (lowest {lowest:.0f}%)"
    # Name the POOL, not just the account: one account can hold several pools (codex has a
    # weekly quota that resets and an API-credit pool that does not), and calling the account
    # "broken" sent a reader looking for a payment problem that did not exist.
    broken = sorted(
        f"{p['provider']}/{p['account']}:{(p.get('pool_id') or '?').split(':')[-1]}"
        f"({p.get('reason') or 'no reason'}"
        f"{', ' + str(p['recovery']) if p.get('recovery') else ('' if p.get('available_at') else ', no reset')})"
        for p in every
        if p["usable"] == "broken"
    )
    unknown = sorted(
        f"{p['provider']}/{p['account']}:{(p.get('pool_id') or '?').split(':')[-1]}"
        for p in every
        if p["usable"] in ("unknown", "missing")
    )
    waiting = sorted(
        f"{p['provider']}/{p['account']}:{(p.get('pool_id') or '?').split(':')[-1]}"
        f"(resets {str(p.get('available_at'))[:10]})"
        for p in every
        if p["usable"] == "quota"
    )
    if waiting:
        line += "; waiting on a reset: " + ", ".join(waiting[:4])
    if unknown:
        line += "; cannot judge: " + ", ".join(unknown[:4])
    if broken:
        shown = broken[:6]
        line += "; broken: " + ", ".join(shown)
        if len(broken) > len(shown):
            line += f" (+{len(broken) - len(shown)} more)"
    return line


def summary_by_provider(current: dict) -> str:
    parts = []
    for provider in providers(current):
        pools = [v for v in current.values() if v["provider"] == provider]
        if not pools:
            parts.append(f"{provider}: none reported")
            continue
        usable = [p for p in pools if p["usable"] == "usable"]
        lowest = min(
            (p["headroom"] for p in usable if p["headroom"] is not None), default=None
        )
        note = f"{provider} {len(usable)}/{len(pools)} usable"
        if lowest is not None:
            note += f" (lowest {lowest:.0f}%)"
        broken = [f"{p['account']}" for p in pools if p["usable"] == "broken"]
        if broken:
            note += f"; broken: {', '.join(broken)}"
        parts.append(note)
    return "; ".join(parts)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(add_help=True, description=__doc__.splitlines()[0])
    ap.add_argument("--state")
    ap.add_argument(
        "--ssh-host",
        metavar="ALIAS",
        help="read a known SSH host and send alerts locally",
    )
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--check-only", action="store_true")
    ap.add_argument("--expect-provider", action="append", default=[], metavar="ID")
    ap.add_argument(
        "--expect-pool",
        action="append",
        default=[],
        metavar="PROVIDER[/ACCOUNT[/POOL_ID]]",
    )
    ap.add_argument(
        "--reset-state", action="store_true", help="forget what was seen before"
    )
    args = ap.parse_args(argv)
    if args.ssh_host is not None and not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.ssh_host
    ):
        ap.error("--ssh-host must be an SSH host alias")
    state_path = Path(args.state or STATE_DEFAULT)
    if args.ssh_host and args.state is None:
        state_path = state_path.with_name(f"pool-health-ssh-{args.ssh_host}.json")

    state: dict = {}
    if not args.reset_state:
        try:
            with state_path.open(encoding="utf-8") as fh:
                loaded = json.load(fh)
                state = loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            pass

    previous = state.get("pools") or {}
    prior_provider_gaps = state.get("provider_gaps") or {}
    seen_providers = set(state.get("seen_providers") or [])
    errors = []
    current = previous
    report = {}
    found = []
    quota_read = False
    gaps = prior_provider_gaps
    try:
        report = read_aiuse(args.ssh_host)
        if (
            args.ssh_host
            and report.get("fresh") is False
            and not report.get("stale_pools")
        ):
            raise RuntimeError("remote aiuse quota snapshot is stale")
        current = survey(report)
        retain_missing(current, previous, args.expect_pool)
        found = degradations(current, previous)
        quota_read = True
    except RuntimeError as exc:
        errors.append(str(exc))
    try:
        catalog = read_paseo(args.ssh_host)
        seen_providers.update(
            row["provider"]
            for row in catalog
            if row.get("enabled") in ("Enabled", True)
        )
        gaps = provider_gaps(catalog, seen_providers | set(args.expect_provider))
        found.extend(
            (f"paseo/{key}", why)
            for key, why in gaps.items()
            if prior_provider_gaps.get(key) != why
        )
    except RuntimeError as exc:
        errors.append(str(exc))
    if args.ssh_host:
        # A standalone SSH timer has no fleet-watch failure supervisor.
        previous_errors = state.get("source_errors") or []
        found.extend(
            ("source", error) for error in errors if error not in previous_errors
        )
    line = (
        "quota readiness unknown"
        if args.ssh_host and not quota_read
        else summary(current)
    )

    payload = {
        **({"ssh_host": args.ssh_host} if args.ssh_host else {}),
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "aiuse_age_seconds": report.get("age_seconds"),
        "summary": line,
        "pool_gaps": {
            key: row["usable"]
            for key, row in current.items()
            if row["usable"] in ("broken", "missing", "unknown")
        },
        "provider_gaps": gaps,
        "errors": errors,
        "degradations": [{"pool": k, "why": w} for k, w in found],
    }
    if args.json:
        print(json.dumps(payload, indent=1))
    else:
        print(f"pool-health: {line}")
        for key, why in found:
            print(f"pool-health: DEGRADED {key}: {why}")
        for error in errors:
            print(f"pool-health: {error}", file=sys.stderr)

    if args.check_only:
        return 2 if errors else 0

    # A degradation is a transition, so it is reported exactly once, here: fleet-watch's own
    # "failed N times in a row" rule would never fire for something that fails a single pass.
    # Re-arm by recovering and breaking again, which is the semantics wanted for "has this
    # account stopped working".
    host = args.ssh_host or socket.gethostname()
    try:
        for offset in range(0, len(found), 10):
            line_one = "; ".join(
                f"{key}: {why}" for key, why in found[offset : offset + 10]
            )
            subprocess.run(
                ["hermes-ping", f"pool-health on {host}: {line_one}"],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
    except (OSError, subprocess.SubprocessError):
        print("pool-health: notification failed and will be retried", file=sys.stderr)
        return 2

    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = state_path.with_name(f"{state_path.name}.tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(
                {
                    "updated_at": payload["checked_at"],
                    "pools": current,
                    "provider_gaps": gaps,
                    "seen_providers": sorted(seen_providers),
                    **({"source_errors": errors} if args.ssh_host else {}),
                },
                fh,
                indent=1,
            )
        os.replace(tmp, state_path)
    except OSError as exc:
        print(
            f"pool-health: cannot write state {state_path}: {exc.strerror}",
            file=sys.stderr,
        )
        return 2

    # Source failures still need the runner's persistent-failure notification.
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
