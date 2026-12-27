# NixOS configuration in git (vps-hub)

The live VPS pulls configuration from the Git promotion branch. The former
Hetzner host, vps-primary, is retired from active service.

## Stage the private Actions overflow runner pilot

For eligible private `frdminc` Linux x64 CI, use the free cloud pools in this
order: Groundbox (3,000), Ubicloud (1,250), then Blacksmith (3,000). Reserve
`ade-ci-slot-1` for overflow after those pools, and for trusted same-repository
private jobs that need secrets. Select the self-hosted runner only for those
eligible jobs. Keep the existing private runner-group access review and require
separate activation approval.

The [pilot module](../nixos/vps-hub/ade-ci-slot-1.nix) defines `ade-ci-slot-1`
with UID and GID 5181 and subordinate IDs 240000–305535. The manual-start unit
caps the runner and its processes at one CPU, 1536 MiB RAM, zero swap and 512
tasks. Its dependency atomically loads a separate UID-scoped nftables table
alongside the host's existing iptables firewall. The slot can reach public
services and uses the host's existing public resolver `1.1.1.1`. Host, tailnet,
private and link-local destinations, including Gradle cache, are denied.

Stage and review the module independently of deployment. Wait for operator
approval and confirmation of the private `frdminc-self-hosted` runner group or
the repo-level fallback before promoting the configuration or registering a
runner. The initial private candidates are `techno-euphora`,
`ci-image-plektra-ghcr-staging`, `peer-link` and `site-private-dann`.
[Registration and workflow prerequisites](https://github.com/frdminc/djbclark-ade/blob/master/docs/ci-self-hosted.md#github-access)

### Preload a reviewed runner image

On an approved builder, prepare an Ubuntu 24.04 Linux amd64 image with Git,
runner dependencies and a reviewed Actions runner release. Verify the runner
archive against its upstream SHA-256. Install the runner in `/opt/actions-runner`
and set an unprivileged image user that owns that directory. Save the built
image as a Podman-compatible archive under a unique release tag. Record its
archive SHA-256 and full Podman image ID from the trusted build receipt.
[Podman image load](https://docs.podman.io/en/latest/markdown/podman-load.1.html)

After the approved NixOS deployment, use an authorized root session to preload
the inactive slot's rootless store. Substitute the absolute archive path, its
recorded SHA-256, the exact release tag in the archive and the recorded image
ID. Run the block with Bash. The archive is opened by the operator's root shell
and streamed into the slot process since the slot need not be allowed to read
the operator's files.

```bash
set -euo pipefail
archive=/absolute/path/runner-image.tar
archive_sha256='<archive SHA-256>'
release_tag='<exact release tag>'
image_id='<64 hexadecimal characters from podman image inspect .Id>'
slot=ade-ci-slot-1

test "$(id -u "$slot")" = 5181
test "$(id -g "$slot")" = 5181
test "$(stat -c '%u:%g:%a' "/run/$slot")" = 5181:5181:700
test "$(systemctl show -p ActiveState --value "$slot.service")" = inactive
printf '%s  %s\n' "$archive_sha256" "$archive" | sha256sum --check --status

slot_podman() {
  runuser -u "$slot" -- env -i HOME="/var/lib/$slot" USER="$slot" LOGNAME="$slot" \
    XDG_RUNTIME_DIR="/run/$slot" \
    PATH=/run/wrappers/bin:/run/current-system/sw/bin podman --cgroup-manager=cgroupfs "$@"
}

slot_podman load < "$archive"
test "$(slot_podman image inspect --format '{{.Id}}' "$release_tag")" = "$image_id"
test "$(slot_podman image inspect --format '{{.Os}}/{{.Architecture}}' "$image_id")" = linux/amd64
runner_uid=$(slot_podman run --rm --pull=never --network=none --cgroups=disabled \
  --cap-drop=ALL --security-opt=no-new-privileges --entrypoint=/usr/bin/id "$image_id" -u)
test "$runner_uid" -gt 0
slot_podman tag "$image_id" localhost/ade-actions-ubuntu-2404:validated
```

For pilot admission, start the egress unit and read back `inet ade_ci_egress`
before the first credential-free probe using the preloaded image. As the slot
user and with the same rootless store, compare `--dns=127.0.0.53` (host stub,
expected lookup failure) with `--dns=1.1.1.1` (expected public lookup success).
Use the runner's `pasta` network and verify its processes use the slot UID and
service cgroup. Confirm no host or tailnet destination is reachable. Pass the
verified image and a fresh root-only, newline-terminated JIT credential to the
manual slot only after those checks pass. The JIT input is
`/run/ade-ci-control/slot-1.jit`. Remove the input after systemd copies it.
[Podman DNS and pasta options](https://docs.podman.io/en/stable/markdown/podman-run.1.html)

## How it works

1. `nixos/flake.nix` + `nixos/flake.lock` define `nixosConfigurations.vps-hub`
   (modules: `nixos/vps-hub/configuration.nix`, `disko.nix`).
2. The host's `system.autoUpgrade` pulls
   `github:djbclark/site-djbclark/deploy-vps-hub?dir=nixos#vps-hub` (this repo is
   public, so no credentials) every night at 04:00 UTC (plus a random delay of up to 45 min).
3. **`deploy-vps-hub` is a promotion branch**, not `master`. Many agents commit to
   `master`, and an unattended host that also reboots itself must not run whatever landed
   there. A config change reaches the host only when someone moves the branch:

   ```bash
   git push origin master:deploy-vps-hub     # promote
   ssh vps-hub-root systemctl start nixos-upgrade # apply now (else the 04:00 run applies it); root only for this step
   ```

   It is a fast-forward as long as nobody commits to the branch directly; do not.
   `/var/lib/hermes-migration/upgrade.hold` exists only during a live Hermes rollback
   (operator ruling 2026-12-25: never block a host's unrelated updates to protect one
   project). Do not create it, or stop `nixos-upgrade.timer`, for anything else. While it
   exists, the nightly timer and manual upgrade are skipped, and a manual start can return
   success with nothing applied (`systemctl show -p ConditionResult nixos-upgrade.service`).
   The rollback owner removes it and restarts the timer after reconciling the deployment branch.
4. `nixos-version --configuration-revision` on the host prints the deployed git commit.
5. nixpkgs is **exactly `flake.lock`** (textbook: the lock names what is deployed). A weekly
   workflow, `.github/workflows/nixos-lock-update.yml` (Mondays 02:23 UTC, also runnable with
   `gh workflow run nixos-lock-update.yml`), does: `nix flake update` of every input except `sudo-secretspec`
   and `nixpkgs-broker`, the rev-pinned nixpkgs the broker builds with (the credential privilege boundary's
   binary moves only by its own reviewed pin PR, operator ruling 2026-12-17; the job also refuses if the
   broker's out path changes), then **builds the whole
   vps-hub system on the runner as the gate**, commits the lock to `master`, and
   fast-forwards `deploy-vps-hub` to it **only if nothing else under `nixos/` is waiting
   there** (a pending config change is never promoted for you). The host's 04:00 run then
   applies it. Until the first scheduled run the lock is the revision the host already had.
6. **It does not fail quietly.** Any failed run, and any bump that is built but not promoted
   (`blocked`: other changes under `nixos/` are pending; `diverged`: someone committed to the
   deploy branch), opens or comments on one GitHub issue labelled `nixos-lock` and sends a
   Telegram message to the standing Hermes topic (the repo's existing `TELEGRAM_BOT_TOKEN`
   secret, same chat and topic as `hermes-ping`). GitHub also emails the failed run. A later run
   that finds `master` and the branch agreeing comments, closes the issue and says so. The
   host side is covered separately by `fleet-watch vps` (upgrade failed, unreachable).
   Both alarms were exercised on 2026-10-13: a simulated failure (issue + Telegram), then a real
   bump against a throwaway deploy branch (update, runner build, bot commit, fast-forward
   promotion, issue closed + Telegram), using the workflow's `deploy_branch` input.

## Rules

1. **Never run `nixos-rebuild` by hand on the host.** Use `systemctl start nixos-upgrade`.
   The same trap hit on 2026-10-13 with the channel-based setup (`autoUpgrade.channel` left
   root's channel stale; a manual rebuild went 11767 -> 4364). `/etc/nixos` now holds only a
   README, so a bare `nixos-rebuild switch` fails instead of deploying stale config (checked:
   "file 'nixos-config' was not found"). The pre-flake files are in `/root/etc-nixos-pre-flake/`.
2. Edit `nixos/` in the repo, commit, push `master`, then promote. Rollback of a config:
   `git push -f origin <good-commit>:deploy-vps-hub` and `systemctl start nixos-upgrade`,
   or switch the host back to a known generation (below), or pick an older generation in GRUB
   from the Contabo console.

   **Host rollback: do not use `nixos-rebuild switch --rollback`.** It re-execs through
   `<nixpkgs/nixos>`, and these flake hosts have no channel; in a systemd unit there is no
   `NIX_PATH` at all, so it fails before doing anything (seen 2026-10-22 on vps-primary:
   "file 'nixpkgs/nixos' was not found in the Nix search path"). What works anywhere:

   ```sh
   G=$(readlink -f /nix/var/nix/profiles/system-39-link)   # the known-good generation
   nix-env -p /nix/var/nix/profiles/system --set "$G"
   "$G"/bin/switch-to-configuration switch
   ```

   `nix-env --list-generations -p /nix/var/nix/profiles/system` lists generations. Resolve the
   generation to its store path when you arm anything, so later profile changes cannot move it.
   In a systemd unit (`systemd-run`) `PATH` is minimal: use full store paths for every command,
   and call the `nix-env` symlink in the Nix package (`/nix/store/...-nix-X/bin/nix-env`), not
   `readlink -f` of it, which resolves to the multi-call `nix` binary and changes its meaning
   (coreutils is multi-call too: use `.../bin/readlink`, `.../bin/sleep`).

   **Network note (2026-10-23):** GlobalProtect (gpclient, `gp-mit`) was removed everywhere
   (6875819). vps-primary cannot reach MIT 18.0.0.0/8 at all and is only a Tailscale exit
   node; the tailnet reaches MITnet through the subnet route advertised by
   pastebin.xvm.mit.edu (100.104.212.89). On pastebin, restarting nftables drops Tailscale's
   rules: restart tailscaled right after it.

   **Dead-man switch for a risky deploy** (used for gpclient 3.1.0, 2026-10-22; gpclient is
   gone since 2026-10-23, the recipe still applies). A timer that
   rolls back unless cancelled. `nixos-upgrade` can spend most of its time compiling (26 minutes
   for gpclient on the VPS), so a timer armed before `systemctl start nixos-upgrade` can fire
   before the switch: arm it **at the profile switch, not before the build**:
   - `/root/gp-deadman-rollback.sh`: the three lines above with full store paths and the old
     generation's store path written in.
   - A watcher, started with `systemd-run --unit=deadman-arm /bin/sh <script>`, loops on
     `.../readlink /nix/var/nix/profiles/system` once a second while it still names the old
     `system-N-link`. It exits without arming if `systemctl is-active nixos-upgrade` is no longer
     `activating`/`active` (note `is-active -q` is non-zero for `activating`). When the profile
     moves, it runs `systemd-run --unit=deadman --on-active=10min /bin/sh /root/...rollback.sh`.
   - Verify, then `systemctl stop deadman.timer`; remove the scripts and
     `systemctl reset-failed` the transient units.
   - Restarting a client in tmux: if the program is the window's only process (no shell), C-c
     ends the window, the tmux server and, without linger, `user@UID`. Start tmux sessions with a
     shell and type the command into it.
3. A change that evaluates and builds but is wrong (locks out SSH, breaks the firewall) is not
   caught by the build. The unit applies it live. Check a risky change with a dry build first:
   on the host, `nixos-rebuild build --flake path:<copy>#vps-hub` (the lock decides nixpkgs), then `nix store diff-closures /run/current-system ./result`
   (what was done for the migration; the Mac has no Nix). The weekly workflow does this build
   for lock bumps automatically.
4. Secrets never go in `nixos/` as plain text: the Nix store is world-readable and this repo is
   public. The Gradle cache node's `config.yaml` (a password hash) is therefore kept out of git
   (see gradle-remote-cache.md). The standard way to bring such files into the repo is encrypted:
   **sops-nix** (age or GPG, templates for secrets inside plain config files) or **agenix**
   (age/SSH keys only, simpler). Not adopted yet; adopt one before putting any secret in the
   configuration.
5. **Lock and build on Forgejo CI, not on the host** (djbclark, 2026-10-18: faster): hyades-nix-build's `nix-build`
   workflow with `repo=https://github.com/djbclark/site-djbclark.git`, `dir=nixos`, `update='<input> ...'`
   (runs `nix flake update` and prints the new `flake.lock` as base64 between `LOCK-BEGIN`/`LOCK-END`) and
   `attrs=nixosConfigurations.vps-hub.config.system.build.toplevel`. One run locks and proves the
   build; commit the printed lock to `master`.
6. **Rebuilds are shared** (`~/CLAUDE.md` 36): several agents change `nixos/`. Fold other agents' pending
   input bumps into yours (for example `update='paseo-nix <other-input>'`),
   promote `master`'s head only, tell the agents waiting on it, and check
   `nixos-version --configuration-revision` afterwards.

## Historical migration on vps-primary

1. `system.copySystemConfiguration` removed (unsupported with flakes); `nix.settings.
   experimental-features` now enables `nix-command flakes`.
2. `autoUpgrade`: `channel` replaced by `flake` (the deploy branch), `upgrade = false`. For the first
   day it also overrode nixpkgs to the stable branch head; that override was dropped the same day
   when the lock-bump workflow went in.
3. Closure diff against the running system before switching: `command-not-found` and its perl
   database packages gone (flake systems have no channel database), the `/etc/nixos` copy gone,
   the nixpkgs source added to the store (+197 MiB), version label
   `26.05.11767.7993f34ee47e` -> `26.05.20261012.7993f34`. No service or package changes.
4. Root's `nixos` channel is now unused (still listed; harmless).

## Alternatives considered

1. **comin** (pull-based GitOps: polls a git branch and deploys each commit, with a Prometheus
   exporter and CLI): more moving parts than `autoUpgrade` for one host; revisit if there are
   several.
2. **deploy-rs / colmena / `nixos-rebuild --target-host`** (push from a workstation, deploy-rs has a
   rollback if the host stops answering): needs Nix on the Mac, which is not installed, and pushes
   from a laptop that is often off. The pull model fits; its weakness (no automatic rollback if a
   switch cuts off access) is the same as before, and `fleet-watch vps` alerts on an outage.
