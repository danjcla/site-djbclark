# Hermes Migration Runbook (`bigmac` → `vps-hub`)

Wrapped by [`.ade/rollout.toml`](../.ade/rollout.toml) and the generic `rollout` skill (`~/src/djbclark-ade/skills/rollout/SKILL.md`).
Validate the hook before every run:

```sh
~/src/djbclark-ade/bin/ade-rollout-check --repo /home/djbclark/ops/site-public-djbclark --json
```

## Target Contract & Topology Decisions

1. **Single-writer & NixOS deployment path**: `site-djbclark` lead (`bbc83c3f`) owns `nixos/vps-hub/` and `origin/deploy-vps-hub`. All NixOS changes land on `master`, pass CI (`Gitleaks` + `tendcf consent gate`), promote via `git push origin master:deploy-vps-hub`, and apply only via `ssh vps-hub-root systemctl start nixos-upgrade` (never `nixos-rebuild` by hand on `vps-hub`; see [docs/nixos-in-git.md](nixos-in-git.md)).
2. **NixOS system services (not user services) & exact stable unit names**: Always-on `vps-hub` Hermes services run as NixOS systemd system units with `User=djbclark`, `Group=users`, `HOME=/home/djbclark`, `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/agent-session-bus/bus` where needed, `TZ=America/New_York` on gateway/cron/helper units (leaving `vps-hub`'s system timezone at UTC so other host timers stay UTC), explicit `After=`/`Wants=`, `Restart=on-failure`, and hold conditions until cutover:
   - `hermes-gateway.service`
   - `hermes-dashboard.service`
   - `hermes-mcp-bridge.service` (ADE MCP owner contract: `systemd:hermes-mcp-bridge.service`)
   - `hermes-mcp-auth.service`
   - `xai-oauth-bridge.service`
   - `xai-oauth-auth.service`
   - `signal-cli-hermes.service`
3. **Hard flip only (no dual-run)**: Keep `site_hermes_host: bigmac` through staging and verification. Never run two gateways on the same bot token or two xAI OAuth refreshers concurrently.
4. **Endpoints, ports & firewall bind gate on `vps-hub`**:
   - **Tailnet-only ports (`100.82.208.87` / `tailscale0` ONLY — never `0.0.0.0`, `::`, or public interface)**:
     - **Dashboard**: `http://100.82.208.87:9119` (`HERMES_DASHBOARD_BASIC_AUTH_SECRET` in `sudo-secretspec`; set non-secret `HERMES_DASHBOARD_PUBLIC_URL=http://100.82.208.87:9119` explicitly — **do NOT copy `bigmac`'s stale old tailnet IP** — and verify **both** basic-auth and Nous OAuth/callback parity).
     - **xAI OAuth authenticated tailnet gate**: `http://100.82.208.87:14012` (`xai-oauth-auth.service`, `Bearer XAI_OAUTH_BRIDGE_TOKEN`). Both `bigmac` and `mac` LiteLLM `grok-sub` point to `http://100.82.208.87:14012/v1` with that bearer. **Disable both Mac bridge refreshers before `vps-hub`'s first xAI request.**
   - **Loopback-only ports (`127.0.0.1` / `::1` ONLY — asserted in `bin/hermes-migrate-parity`)**:
     - `18790` (`hermes-mcp-bridge.service`), `18791` (`hermes-mcp-auth.service`, consumes `sudo-secretspec`, never macOS `security`; exposed publicly via Funnel `https://vps-hub.greyhound-sidemirror.ts.net:8443/hermes-mcp/mcp` with `Bearer HERMES_MCP_TOKEN`; `/saner-mcp` and `/claude-mcp` remain untouched on `bigmac`).
     - `14011` (`xai-oauth-bridge.service` raw sole refresher).
     - `18765` (`signal-cli-hermes.service`; linked-device state moves to `vps-hub`, remains disabled if copied Hermes config says disabled).
     - Host-local dependencies: LiteLLM `:4000`, `sipb-llms-proxy :8890`, `basic-memory :18796`, `arxiv :18800`, `paper-search :18802`, `firecrawl-router-open :18805`. (`goose-scout :4012` is baseline-down on `bigmac` and explicitly non-gating.)
   - **`change-hermes`**: owner and SSH forced-command gate (`bin/change-hermes-ssh-gate`) move to `vps-hub` (invoked through `sudo-secretspec`).
   - **Mac-bound integrations preserved via bridge**: SiYuan `:6806` and Chrome/OpenCLI `:19825` remain on `bigmac` and are reached from `vps-hub` through an authenticated tailnet/SSH bridge (not dropped).
5. **Existing `/home/djbclark/.hermes` preservation**: Stage incoming production data/config/auth (`0600`) in a separate mode-0700 staging directory. At cutover, preserve any pre-existing `/home/djbclark/.hermes` by atomic rename to a timestamped backup directory — never wipe or delete it. Install the `frdminc/hermes-agent` fork at the exact `bigmac` commit or a newer reviewed descendant.
6. **Cron handling & `America/New_York` timezone parity (all 36 records)**: Copy all 36 records from `bigmac` (which have no explicit timezone field and run in EST/EDT on `bigmac`). Set `TZ=America/New_York` on `hermes-gateway.service` and Hermes cron/helper services (do NOT change `vps-hub`'s system UTC timezone) and assert effective `TZ` + next-run times in readiness/parity. Before starting the `vps-hub` scheduler, disable or port the three Mac-only jobs (`d57379d219a6` launchd crash-loop, `32b6ee6385da` TCC, `55e1cc2744a4` macOS daemon disables), retain equivalent Mac monitoring outside the retired `bigmac` gateway, port Gateway Fork Invariants to systemd semantics, and rewrite only validated `/Users/djbclark` paths (never blind-replace Mac-specific commands).
7. **Credential parity, broker-first runtime & zero secret exposure**:
   - Do **not** use the copied `bigmac` `.env` as the long-term secret store on `vps-hub`. Render only non-secret `.env` settings; run `hermes-gateway`, `hermes-dashboard`, `hermes-mcp-*`, `change-hermes`, and an interactive `~/.local/bin/hermes` broker wrapper via `sudo-secretspec` (preferring a Hermes scope if supported). Keep `auth.json` (`0600`) as the OAuth account store.
   - **Both SecretSpec steps are required** (the pinned broker Nix module `96f8c3a421f9` uses the tracked file for `template-check` and seeds only a missing runtime manifest):
     1. Land matching tracked declarations in `nixos/vps-hub/secretspec-manifest.toml` for `HERMES_MCP_TOKEN`, `HERMES_DASHBOARD_BASIC_AUTH_SECRET`, and `XAI_OAUTH_BRIDGE_TOKEN` (`HERMES_CLINE_API_KEY` maps to existing `CLINE_API_KEY`; do not duplicate).
     2. Run approved `sudo-secretspec` broker `add` into the adopted `vps-hub` vault for each new key name — seeding `HERMES_MCP_TOKEN` from `bigmac` Keychain `hermes-mcp-bearer` and `HERMES_DASHBOARD_BASIC_AUTH_SECRET` from `.env` through a non-printing pipe with in-child equality proof; never print secret values to stdout, logs, or transcripts.

## Hold Conditions (All Must Be True Before Lifting Hold)

`[hold].auto_lift = false` — operator release required after all five conditions are recorded true:

1. `reviewed`: `.ade/rollout.toml`, this runbook, and all seven `bin/` helpers pass `ade-rollout-check` (exit 0) and have an independent adversary `APPROVE` bound to the exact commit SHA.
2. `pushed-head`: preparatory NixOS staging config (gateway + xAI refresher HELD) is merged on `master`, green in CI, and promoted to `origin/deploy-vps-hub`.
3. `fork15-sequenced`: confirmed non-overlapping window with the Paseo Fork 15 rollout lead.
4. `djbclark-ade-pins`: `djbclark-ade` PR flipping `[lead_launch].hosts` and `mcp-registry` Hermes hosts to `vps-hub` is ready to merge at cutover.
5. `xai-single-refresher-ready`: Mac LiteLLM `grok-sub` routing to `http://100.82.208.87:14012/v1` (`Bearer XAI_OAUTH_BRIDGE_TOKEN`) is reviewed and staged, and broker declarations are ready for non-printing seeding.

## Step 0: Private Run Directory & Console Confirmation

Create a fresh mode-0700 sibling run directory directly under `~/.local/state/hermes-migration-rollout` on each host (never nest runs; never reuse a prior run's receipts):

```sh
umask 077
RUN="$HOME/.local/state/hermes-migration-rollout/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -m 700 -p "$RUN"
```

Confirm console access on both `vps-hub` and `bigmac` (physical Terminal / `tmux` outside Paseo on `bigmac`, plus independent reporting channel). State the 15-minute quiet receipt budget (`quiet.max_age_minutes = 15`) before starting quiescence.

## Phase 1: Baseline & Refresher-Owner Gate (Read-Only)

Run on `bigmac` first, then `vps-hub` (saving `bigmac`'s `baseline.json` as `$BIGMAC_BASELINE` and `vps-hub`'s as `$VPS_BASELINE` in `$RUN`):

```sh
bin/hermes-migrate-baseline --json > "$RUN/baseline.json"
bin/xai-oauth-refresher-owner \
  --bigmac-baseline "$BIGMAC_BASELINE" \
  --vps-hub-baseline "$VPS_BASELINE" \
  --expect bigmac
```

Record on `vps-hub`:
- Current `nixos-version --configuration-revision` and `readlink -f /run/current-system` (known-good rollback target).
- Confirm pre-existing `/home/djbclark/.hermes` is preserved for atomic rename at cutover (never deleted).

## Phase 2: Quiesce & Drain

1. Notify `djbclark-ade` lead and standing load watcher; send `hermes-ping "hermes-migration: vps-hub staging starting"`.
2. Quiesce agents via `ade-tell-all-local` from a clean ADE checkout (never the shared checkout) with `PASEO_HOST`/`PASEO_AGENT_ID` unset.
3. Run the drain check on both hosts:

```sh
bin/hermes-migrate-drain
```

Exit `0` = idle; exit `1` or `2` = hold.

## Phase 3: Apply on `vps-hub` (Order 1 — Gateway & xAI Refresher HELD)

`bigmac` is **not touched** during this phase.

1. Populate the separate staging directory on `vps-hub` with production `frdminc/hermes-agent`, config, user data, and adapted cron records (Mac-only IDs `d57379d219a6`, `32b6ee6385da`, `55e1cc2744a4` disabled for `vps-hub`).
2. Seed `HERMES_MCP_TOKEN` (from `bigmac` Keychain `hermes-mcp-bearer`), `HERMES_DASHBOARD_BASIC_AUTH_SECRET`, and `XAI_OAUTH_BRIDGE_TOKEN` into `sudo-secretspec` via non-printing pipe and verify equality in-child.
3. Confirm `/var/lib/hermes-migration/gateway.hold` and `/var/lib/hermes-migration/xai-refresher.hold` are present so neither service can start.
4. Capture pre-activation readiness state on `vps-hub`:

```sh
bin/hermes-wait-ready --platform systemd --unit hermes-gateway.service --capture --allow-stopped > "$RUN/ready-before.json"
```

5. Obtain fresh approval, confirm `origin/deploy-vps-hub` matches the reviewed pushed head, and run from the Mac/operator host:

```sh
ssh vps-hub-root systemctl start nixos-upgrade
```

6. Confirm `nixos-upgrade` succeeded (`Result=success`) and verify held-staged readiness (proves hold file present, gateway NOT polling, and staged non-gateway units active):

```sh
bin/hermes-wait-ready --platform systemd --unit hermes-gateway.service --mode held-staged \
  --require-unit hermes-dashboard.service \
  --require-unit hermes-mcp-bridge.service \
  --require-unit hermes-mcp-auth.service \
  --before "$RUN/ready-before.json" > "$RUN/ready-held-after.json"
```

## Phase 4: Verify Parity, Endpoints & Unchanged `bigmac` (Read-Only)

1. On `vps-hub`, capture post-apply baseline and verify full parity against `$BIGMAC_BASELINE`:

```sh
bin/hermes-migrate-baseline --json > "$RUN/vps-post-apply-baseline.json"
bin/hermes-migrate-parity \
  --baseline "$BIGMAC_BASELINE" \
  --target "$RUN/vps-post-apply-baseline.json"
```

2. On `vps-hub`, verify MCP Funnel (`https://vps-hub.greyhound-sidemirror.ts.net:8443/hermes-mcp/mcp`), tailnet dashboard (`http://100.82.208.87:9119`), and `change-hermes`:

```sh
bin/hermes-migrate-endpoints --skip-host-match
```

3. On `bigmac`, verify out-of-scope services and full runtime are untouched:

```sh
bin/hermes-migrate-baseline --json --only saner-mcp,claude-mcp --compare "$RUN/baseline.json"
bin/hermes-migrate-baseline --json --compare "$RUN/baseline.json"
```

4. Re-verify single-refresher ownership is still `bigmac` only (`--expect bigmac`). Any gap triggers `rollback-vps-hub` before touching `bigmac`.

## Phase 5: Cutover Hard Flip (`post`, Fresh Approval Required)

Never run two gateways on the same bot token or two xAI OAuth refreshers concurrently.

1. Re-run `bin/hermes-migrate-drain` on `bigmac` (must exit `0`).
2. Capture pre-cutover readiness on `vps-hub` (`--allow-stopped`) into a fresh sibling `$CUTOVER_RUN/ready-before.json`.
3. Stop `com.stayturgid.hermes-gateway` on `bigmac` AND stop xAI OAuth bridge refreshers on **both** `bigmac` and `mac`; confirm zero running PIDs. Leave `saner-mcp` and `claude-mcp` running untouched.
4. Atomically rename pre-existing `/home/djbclark/.hermes` on `vps-hub` to `/home/djbclark/.hermes.pre-cutover-<UTC>` and move the staged directory into `/home/djbclark/.hermes`, applying the final delta sync of `state.db`, `auth.json`, `memories/`, and `cron/jobs.json` (with Mac-only crons disabled).
5. On `vps-hub`, remove `gateway.hold` and `xai-refresher.hold` and start `hermes-gateway.service`, `xai-oauth-bridge.service`, and `xai-oauth-auth.service`.
6. Wait for `vps-hub` gateway readiness (new PID, `NRestarts=0`, `TZ=America/New_York`, loop-tick UNIX socket returns `1`):

```sh
bin/hermes-wait-ready --platform systemd --unit hermes-gateway.service \
  --expect-tz America/New_York \
  --require-unit hermes-dashboard.service \
  --require-unit hermes-mcp-bridge.service \
  --require-unit hermes-mcp-auth.service \
  --require-unit xai-oauth-bridge.service \
  --require-unit xai-oauth-auth.service \
  --before "$CUTOVER_RUN/ready-before.json" > "$CUTOVER_RUN/ready-after.json"
```

7. Point `bigmac` and `mac` LiteLLM `grok-sub` to `http://100.82.208.87:14012/v1` (`Bearer XAI_OAUTH_BRIDGE_TOKEN`), re-capture baselines on both hosts, verify cron next-run times in `America/New_York` and dashboard basic-auth + Nous OAuth/callback against `http://100.82.208.87:9119`, and verify the tailnet gate and single-refresher ownership:

```sh
bin/litellm-gate-check \
  --bigmac-baseline "$CUTOVER_RUN/bigmac-after.json" \
  --vps-hub-baseline "$CUTOVER_RUN/vps-after.json"
```

8. Verify SiYuan (`:6806`) and OpenCLI (`:19825`) bridges from `vps-hub`, confirm `saner-mcp` and `claude-mcp` remain live on `bigmac`, and merge the `djbclark-ade` host-pin PR.

## Phase 6: Disable `bigmac` Post-Soak (`post`, Fresh Approval Required)

Only after cutover, `litellm-gate`, and agreed soak pass:

1. Flip `site_hermes_host: vps-hub` in `inventory/group_vars/all.yml`, commit, and push.
2. Coordinate with Mac ops lead (`3a6a4b8e`) to apply `roles/site_agents` and `roles/watchdogd` on `bigmac` (and `mac`), booting out, disabling, and parking `bigmac`'s Hermes launchd jobs as `*.plist.disabled` (never deleting `~/.hermes`, never touching `saner-mcp` or `claude-mcp`).
3. Re-run `bin/hermes-migrate-endpoints` (without `--skip-host-match`) to verify `site_hermes_host == vps-hub`.
4. Send `hermes-ping "hermes-migration: rollout done, 2 hosts verified"`.

## Rollback

### `rollback-vps-hub`

1. Re-create `gateway.hold` and `xai-refresher.hold` on `vps-hub` and stop `hermes-gateway.service` and `xai-oauth-bridge.service`.
2. Capture rollback readiness state into its own file:

```sh
bin/hermes-wait-ready --platform systemd --unit hermes-gateway.service --capture --allow-stopped > "$RUN/ready-rollback-before.json"
```

3. Promote the recorded previous `deploy-vps-hub` SHA (or switch directly to the recorded `/nix/var/nix/profiles/system-N-link` store path per `docs/nixos-in-git.md`) and run `ssh vps-hub-root systemctl start nixos-upgrade`.
4. Verify held/stopped state with `rollback_run`:

```sh
bin/hermes-wait-ready --platform systemd --unit hermes-gateway.service --mode held-staged --before "$RUN/ready-rollback-before.json" > "$RUN/ready-rollback-after.json"
```

### `rollback-bigmac`

Run **only after** `rollback-vps-hub` confirms zero Hermes gateway or xAI refresher processes on `vps-hub`:

1. Capture pre-rollback launchd state on `bigmac` into its own file:

```sh
bin/hermes-wait-ready --platform launchd --label com.stayturgid.hermes-gateway --capture --allow-stopped > "$RUN/ready-rollback-before.json"
```

2. Re-enable and bootstrap `bigmac`'s preserved launchd jobs (`com.stayturgid.hermes-gateway`, `com.djbclark.hermes-dashboard`, `com.djbclark.hermes-mcp-bridge`, `com.djbclark.hermes-mcp-auth`, `com.djbclark.hermes-memory-journal`, `ai.hermes.signal-cli`, `com.djbclark.xai-oauth-bridge`) and restore LiteLLM `grok-sub` to the local bridge.
3. Wait for `bigmac` readiness:

```sh
bin/hermes-wait-ready --platform launchd --label com.stayturgid.hermes-gateway --before "$RUN/ready-rollback-before.json" > "$RUN/ready-rollback-after.json"
```

4. Confirm `bin/xai-oauth-refresher-owner --expect bigmac` exits `0`.
