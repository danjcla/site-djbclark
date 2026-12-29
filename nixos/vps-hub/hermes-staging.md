# Held Hermes runtime on vps-hub

The NixOS draft declares the units in the [migration runbook](../../docs/hermes-migration-runbook.md). Its isolated CI VM has no production executables, state, SSH identity, or broker values. The isolated VM exercises the declared Caddy services with synthetic broker values and local stub backends, PostgreSQL 18 tools, a service-local CAS write and readback, and generation restoration. The host already uses UTC and the declaration preserves it. Production staging readiness requires the host checks below.

## Separating the Hermes runtime

The opt-in `services.hermesMigration.isolateRuntime` switch moves the gateway,
dashboard, MCP bridge, fork checks, journal writer, bot desktop and the xAI
refresher that imports the fork to `hermes-runtime`. The user has no operator
group, sudo grant or shared session bus. The staged launcher still imports
from an absolute path under the operator home. Inside these units only,
systemd masks home directories and mounts the runtime's private home there.
The host sees two separate trees. The dashboard receives only its existing
signing secret at start. Root-only systemd sockets supply that input and the
result of the operator-side provider and index checks. Empty inputs fail closed.
Other services such as LiteLLM and PostgreSQL keep their current identities.

1. Run the flake checks `hermes-held` and `hermes-isolation` in CI. Record the
   deployed revision and bootable generation. Check the promotion diff against
   that revision. Preserve existing holds, retain a recovery session outside
   Hermes and confirm no other migration or upgrade is active.
2. Before switching, drain the gateway, bot, dashboard, bridge, timers, proxies
   and xAI refresher. Enforce the gateway and refresher holds. Keep
   `/var/lib/hermes-migration/isolation.ready` absent. Stop the front ends
   before the back ends. Never start a second refresher on a copied auth store.
3. Switch through the reviewed deployment branch with isolation enabled. Check
   the UID and group, the 0700 runtime home, and the inactive units. Stage the
   reviewed fork and only required private Hermes state under
   `/var/lib/hermes-runtime/.hermes` on this host. Exclude the operator's
   keyrings, shell files, Git credentials, SSH identity, sockets and agent
   enrollment. Inspect links and hardlinks before ownership changes, preserve
   SQLite journals and protect the stopped recovery copy. Reject launch hooks
   or jobs that still depend on operator access. Do not copy the operator home.
4. Once ready, install an empty root-owned 0644 regular file at the readiness
   path. Start the bridge and dashboard and check their service UIDs,
   authentication failures and health before restoring ingress. Restore the
   original hold state only when the old writers have stopped. Start the sole
   refresher and gateway, verify their UIDs, cron exclusions and state writes,
   then restore timers and ingress. Repeat the checks after a restart. Report
   exceptions without printing environment variables or private diagnostics.
5. To roll back, first disable GitHub issuance and remove any access to App
   keys before restoring an operator-capable runtime. Drain in the same order,
   restore holds and remove the readiness file. Preserve the newest database
   and rotated auth state. Never execute a runtime-writable fork or its jobs
   as the operator. Restore a trusted fork and review changed data before
   returning to the prior generation. Verify one writer and all original holds.

The switch alone does not isolate Paseo, its individual seats, or other
operator services. Keep GitHub App provisioning separate until those checks pass.

## What authorized staging needs

- The root-owned `/var/lib/hermes-migration` directory holds administrative permits. Ordinary boot with an empty directory loads the units and starts none of the Hermes runtime. Before an authorized staged start, confirm both `gateway.hold` and `xai-refresher.hold` exist. Provision `staging.ready` only after reviewing the root-owned artifacts, private configs and required services. Leave `cutover.ready` and `funnel.ready` absent during staging. Verify MCP on `http://127.0.0.1:18791/mcp` and leave 8443 unallocated. The root-owned permits deliberately survive package rebuilds.
- Supply root-owned, reviewed entrypoints in `/var/lib/hermes-migration/bin` before authorizing services. The target needs the approved Hermes fork as `hermes` and its Linux interpreter as `hermes-python`. Record the original fork revision and target dependency closure. Keep the cloned Hermes configuration and auth store private. The remaining entrypoints are `hermes-mcp-plus`, `mcp-proxy`, `litellm`, `basic-memory`, `arxiv-mcp-server`, `paper-search-mcp`, `firecrawl-router`, `firecrawl-mcp`, `sipb-llms-proxy`, `check-gateway-fork-invariants`, and `cua-driver`. Match their exact versions and command lines to the approved source inventory. Capture validation tools with that directory on PATH so availability reflects real executables.
- Provide the reviewed private LiteLLM config at `~/.litellm/config.yaml`. The LiteLLM system unit reads its database DSN and existing master/salt keys from the broker at startup. The declarations reserve key names. A staged restore uses the separate `litellm-postgres.service` on loopback 5433 and its private socket, with data under `/var/lib/litellm-postgres`. Initialize or supply that PostgreSQL 18 cluster only during separately approved staging. The unit requires the existing cluster's `PG_VERSION` to equal 18. Verify `pg_restore --version` using the restore account and executable from the held generation before restoring the PostgreSQL 18 custom archive. Prisma cannot download `linux-nixos` engines on NixOS: unpack the CI `prisma-cache.tar.gz` from the litellm artifact into `/var/lib/hermes-migration/prisma-engines/` and install executable symlinks `query-engine` and `schema-engine` pointing at the staged `debian-openssl-3.0.x` (or equivalent linux-gnu) binaries from that cache before starting `litellm.service`.
- Supply root-owned `xai_oauth_bridge.py` and `s1_evidence.py` in the same artifact directory, each from its reviewed site revision. Verify `systemctl start hermes-s1-cas-proof.service` under the authorized staging window. The oneshot uses the service's packaged Python and zstd library closure to write a synthetic event with that S1 module, reopen the store, and read back the bytes in an isolated runtime directory. A successful `zstd --version` alone does not establish Python availability. The proof is opt-in and does not add a production S1 scheduler. `bigmac` remains the sole production S1 writer.
- Check the Bot Screen dependencies using the same service PATH. It uses a local X display without a TCP VNC or X11 listener. Populate and verify the host-local plocate index before the gateway's cron scheduler can start. Provision the existing Signal linked-device state only through its separate data approval. Verify the Hermes Signal platform is disabled before ever releasing the daemon.
- The target's 8443 monitor owns only the authenticated-front-end route at `/hermes-mcp`. The monitor checks that the loopback frontend refuses an unauthenticated request before creating a missing route and compares unrelated Serve/Funnel state afterward. It refuses to modify a foreign 8443 configuration. The separately authorized `funnel.ready` permit and local Tailscale operator access are required. Ports 443 and 7263 belong to their existing operators.

The approved cutover transition provisions `cutover.ready` only after the staging and source-stop gates pass and removes the two hold files. Supporting units retain their staging permit. Gateway, xAI, Signal, writer jobs and timers additionally require the cutover permit and absent holds. Keep the target Paseo Hermes provider explicitly disabled.

## Required rollback rehearsal before source shutdown

The pre-Hermes generation is a staging rollback for the infrastructure change itself. Its missing Hermes units make it ineligible for a production cutover rollback. For cutover, use a separately authorized held generation with all reviewed service and timer definitions loaded. The gateway, xAI, Signal, journal and invariants units must be inactive.

1. In the approved staging window, record the full protected deployment commit and resolved system closure of the selected held generation. Verify both the profile and running generation resolve to that path and run held-staged readiness. Pin the closure using the root-owned, dedicated GC root. Review and retain any previous pin before replacing it.

   ```sh
   held=$(readlink -f /run/current-system)
   sudo nix-store --add-root /nix/var/nix/gcroots/hermes-held-staging --realise "$held"
   ```

2. Do not create `/var/lib/hermes-migration/upgrade.hold` or stop `nixos-upgrade.timer` for a rehearsal: that blocks every update to the host, not only Hermes. Only a live rollback does so. If an upgrade lands during the rehearsal, repeat it. Use the pinned-profile procedure in [NixOS in Git](../../docs/nixos-in-git.md#rules). Verify `/nix/var/nix/profiles/system`, `/run/current-system`, and `nixos-version --configuration-revision` after the restore. Re-run held-staged readiness against the recorded revision. Run `hermes-funnel check-held` to verify 8443 is unallocated and the tailnet-only 443 and 7263 routes are intact. Preserve evidence and approvals in the private run directory.
3. After the rehearsal passes, write `$RUN/held-rollback-generation.json` as a mode-0600 file owned by the account running the verifier. Its five fields are `schema_version` (1), `run_id`, `held_generation` (the resolved `/nix/store` system path), `deploy_revision` (the full commit SHA), and `rehearsed_at_utc`. Keep the GC root until the operator releases it; ordinary deploys must not repoint it. The pre-source-shutdown rollout check verifies the run-bound record, pin, revision, unit states, permits and Serve routes.
4. On an approved production rollback, follow [steps A–C and the post-restore gate](../../docs/hermes-migration-runbook.md#rollback). Clear the permits, restore the writer holds, stop and drain the VPS runtime, and remove the owned 8443 handler. Create the root-owned `upgrade.hold` and stop the upgrade service and timer before switching. Restore the exact recorded generation and pass `rollback-verify-held-generation` before restarting Mac writers. Reconcile `deploy-vps-hub` with the approved revision then remove `upgrade.hold` and restart the timer. Both units honor the hold, including after boot, so never leave it behind.

The VM rehearsal exercises authorized frontend startup and rejection with synthetic credentials, removal of an isolated fixture route, closure pinning, and restoration from a generation with Hermes absent. The production record must come from the authorized target rehearsal.
