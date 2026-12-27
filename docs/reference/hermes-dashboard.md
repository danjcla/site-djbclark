# Hermes web dashboard (`vps-hub`)

> **Hermes runs on `vps-hub` (`100.82.208.87`, moved from `bigmac` on 2026-12-24).**
> `mac` retired all Hermes services on 2026-12-04; `bigmac` stopped and disabled its
> Hermes LaunchAgents on 2026-12-24 (kept parked on disk as the rollback copy until Phase 6
> post-soak retirement). The switch is `site_hermes_host: vps-hub` in
> `inventory/group_vars/all.yml`. Clients reach the MCP at
> `https://vps-hub.greyhound-sidemirror.ts.net:8443/hermes-mcp/mcp` with bearer
> `HERMES_MCP_TOKEN` (`sudo-secretspec`). `hermes-ping` (plus `hibernate-disk-check` and
> `jobber-notify`) falls back to outbound-only Telegram Bot API `sendMessage` via
> `sudo-secretspec` when no local `hermes` binary is installed.

NixOS system service so the Android Hermes app and browsers can reach `vps-hub` over
Tailscale. Not the stayturgid fleet dashboard (`com.stayturgid.dashboard` on loopback :4097).

## Live process

| Item | Value |
| ---- | ----- |
| Systemd unit | `hermes-dashboard.service` (NixOS, `User=djbclark`, `TZ=America/New_York`) |
| Bind | Tailscale `100.82.208.87:9119` (not LAN, not loopback) |
| URL | `http://100.82.208.87:9119` |
| Auth | Nous OAuth and/or `dashboard.basic_auth` in `~/.hermes/config.yaml` (never git) |
| Funnel MCP | `https://vps-hub.greyhound-sidemirror.ts.net:8443/hermes-mcp/mcp` |
| Rollback copy | `bigmac` `com.djbclark.hermes-dashboard` LaunchAgent (disabled, kept until Phase 6) |

### Operator commands

```bash
ssh vps-hub 'systemctl status hermes-dashboard.service'
ssh vps-hub 'curl -sS http://100.82.208.87:9119/api/status'
```

Restart only via `ssh vps-hub-root 'systemctl restart hermes-dashboard.service'` (never
`hermes dashboard --stop` while systemd manages it).

## Do not start a second gateway (or Paseo `hermes/*` provider) on `mac`

Both Macs were clones, so `mac` originally carried the same bot tokens in `~/.hermes` and
the same 37-job cron table in `~/.hermes/cron/jobs.json`. A second gateway breaks things
at once: on 2026-12-04 mac's gateway took the Telegram `getUpdates` poll and bigmac's
Telegram adapter died with a polling conflict, and every cron job that delivers to
Telegram would also fire twice.

**2026-12-13 regression:** keeping disabled LaunchAgents alone was not sufficient — live
Paseo `hermes/*` agents on `mac` auto-spawned an unmanaged launchd job
(`com.nousresearch.hermes.runtime.<hash>`) via `ensure_gateway_runtime(idle_exit=True)`,
which again knocked `bigmac`'s Telegram adapter into fatal `token_in_use_elsewhere`.
Following that regression, djbclark ruled that Hermes (including Paseo's `hermes/*`
provider, local binaries, plists, and `~/.hermes` runtime state) is retired completely on
`mac` and runs **only on `bigmac`**. A stayturgid deploy to `mac` must not bootstrap
`com.stayturgid.hermes-gateway`: check `launchctl print-disabled gui/$(id -u) | grep hermes`
and `launchctl list | grep -i hermes` there first.

## Moving Hermes to another Mac

1. Change `site_hermes_host` in `inventory/group_vars/all.yml`; commit and push.
2. On both Macs: `just site-agents-apply --tags hermes-dashboard` and
   `ansible-playbook playbooks/watchdogd.yml --limit mac`.
3. Stop and `launchctl disable` the gateway on the old host before enabling it on the new one.
4. Move the Funnel path `/hermes-mcp` (`tailscale serve --https=8443 --set-path=/hermes-mcp`)
   and keep `header_up Host {upstream_hostport}` in the `reverse_proxy` block of
   `~/.local/libexec/hermes-mcp-bridge/Caddyfile` on the new host. Without it mcp-proxy
   answers 421 "Invalid Host header" (2026-11-05 to 2026-12-04). The bridge files are live
   state, not in Ansible.
5. Re-point clients (Codex `[mcp_servers.hermes]` on the other Mac) at the new Funnel URL.
6. Verify with an authenticated MCP `initialize`, not just the 401: the watchdog's
   `bin/funnel_probe.sh` checks only the 401 and did not catch the 421.

## Registry

**Ports (`registry/ports.yml`):** `bigmac` host, port `9119`, bind `100.97.8.124`,
owner `site`, service `hermes-dashboard`.

Claim the port here before binding anything else to 9119. Hermes' own default
dashboard port is 9119; this row is why that default is allowed on this host.
