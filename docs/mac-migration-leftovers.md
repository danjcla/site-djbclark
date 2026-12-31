# Post-Migration-Assistant Leftovers Checklist (site-djbclark)

Repeatable site-specific sweep for back-to-back macOS moves using Apple Migration Assistant. This document pairs with the generic, public-safe companion skills [`$mac-migration-assistant`](https://github.com/frdminc/djbclark-ade/blob/master/skills/mac-migration-assistant/SKILL.md) (`~/src/djbclark-ade/skills/mac-migration-assistant/SKILL.md`, including [`references/leftovers-sweep.md`](https://github.com/frdminc/djbclark-ade/blob/master/skills/mac-migration-assistant/references/leftovers-sweep.md)) and [`$mac-migration-leftovers`](https://github.com/frdminc/djbclark-ade/blob/master/skills/mac-migration-leftovers/SKILL.md) (`~/src/djbclark-ade/skills/mac-migration-leftovers/SKILL.md`, merged in [PR #1681](https://github.com/frdminc/djbclark-ade/pull/1681)).

Lessons below come from the `bigmac` Tailscale cutover (2026-11-26), replacement `bigmac` post-move fixups (2026-12-03 through 2026-12-25), and `mac` Tailscale/Hermes/ADE follow-ups (2026-12-04 through 2026-12-05). Never commit credentials, private keys, or vault item identifiers here.

## 1. Per-Move Fixups Ledger

Create `~/.local/state/new-<host>-fixups.md` on the destination Mac right after Migration Assistant finishes (keep historical moves readable rather than overwriting past decisions).

- Record every row with one status: `verified`, `open`, `deferred`, or `closed`, plus the command evidence and date.
- Reconcile both source and destination copies before a subsequent move. Migration Assistant carries `~/.local/state/` forward, so a stale source note propagates superseded instructions to the next Mac.
- Verify which host you are actually running on (`hostname`, `id -u`, `sysctl -n kern.boottime`) before recording results, especially when a Paseo session moves across Macs.

## 2. Account, UID & Launchd Domain Cascade

A replacement Mac can reuse the same hostname and short name while assigning a different UID (for example, `501` → `502` on the replacement `bigmac`).

```sh
hostname
scutil --get ComputerName
scutil --get LocalHostName
scutil --get HostName
id -un; id -u
```

- Always use `gui/$(id -u)/...` for `launchctl print`, `bootout`, and `bootstrap` — never hardcode `gui/501`.
- Verify launchd user PATH matches the login-shell PATH:

```sh
just -f ~/ops/site-public-djbclark/justfile launchd-path-status
just -f ~/ops/site-public-djbclark/justfile launchd-path-check
```

If drifted, run `launchd-path-setup` (root applier; takes effect after reboot) or `deploy-mac`.

## 3. System Extensions, Karabiner-Elements & Input Fallbacks

Inspect every registered extension first:

```sh
systemextensionsctl list
```

- Confirm stale `[terminated waiting to uninstall on reboot]` entries clear after a reboot (for example, old Tailscale `1.104.7` and `1.106.3` cleared on `bigmac`'s 2026-12-18 boot).
- **`[activated waiting for user]` (`nonRemovableOnlyFromUI`):** Approval and removal must happen locally in System Settings → General → Login Items & Extensions → Driver Extensions (Touch ID), then reboot.
- **`[activated enabled]` with dead virtual keyboard ([pqrs-org/Karabiner-Elements#4587](https://github.com/pqrs-org/Karabiner-Elements/issues/4587)):** A stale DriverKit CDHash mismatch can show `activated enabled` while remapping is dead. Verify both the log and `ioreg`:

```sh
tail -20 /var/log/karabiner/virtual_hid_device_service.log   # want no repeating "virtual_hid_keyboard is not ready"
ioreg -l | rg -i 'Karabiner'                                # want a virtual HID keyboard node, not just IOUserClientCreator
```

If wedged, deactivate, reboot, and re-approve:

```sh
sudo "/Applications/.Karabiner-VirtualHIDDevice-Manager.app/Contents/MacOS/Karabiner-VirtualHIDDevice-Manager" deactivate
```

- **Pre-migration uninstall cleanup (when reinstalling fresh on destination):**
  1. Back up the entire `~/.config/karabiner` directory (verify `karabiner.json` sha256, `assets/complex_modifications/`, `automatic_backups/`, and check for any `shell_command` references). Keep the backup off-host as well as in place if Migration Assistant should carry the config.
  2. Uninstall the app and hidden Manager app, remove the driver extension in System Settings → Driver Extensions (UI-only), and reboot.
  3. After verifying `systemextensionsctl list` no longer lists Karabiner, remove root leftovers:

```sh
sudo rm -rf "/Library/Application Support/org.pqrs" /var/log/karabiner
```

  4. Remaining disabled/enabled `org.pqrs.*` launchd overrides with no plists are harmless.
- **Post-migration hardware/config parity (when reinstalling Karabiner):**
  - Check internal keyboard and trackpad `ProductID` (for example, `641` vs `835` under VendorID `1452`) and update `Rescue passthrough` and any device-scoped rules in `~/.config/karabiner/karabiner.json`:

```sh
ioreg -l -r -c IOHIDDevice | rg -i '"Product" = |"ProductID" = |"VendorID" = |"PrimaryUsage'
```

  - Check per-host macOS modifier mappings for stale `ByHost/.GlobalPreferences.<UUID>.plist` overrides conflicting with Karabiner:

```sh
defaults -currentHost read -g | rg -i modifiermapping
```

  - Verify `corner-rescue` is running in the destination UID domain and resolves `/Applications/Karabiner-Elements.app/Contents/Helpers/karabiner_cli`:

```sh
launchctl print "gui/$(id -u)/com.djbclark.corner-rescue" | rg 'state =|pid ='
```

  If needed, rebuild and reload with `just -f ~/ops/site-public-djbclark/macos/justfile corner-rescue`.

## 4. Tailscale Identity, Serve/Funnel Routes, Collie & Reverse Proxies

Check the active Tailscale installation and identity:

```sh
/usr/local/bin/tailscale status
/usr/local/bin/tailscale serve status --json
```

- Remove the legacy Homebrew `tailscale` formula if using the `tailscale-app` cask.
- **Cask uninstall trap:** `brew uninstall --cask --zap tailscale-app` can leave `/Applications/Tailscale.app` and `/Library/Tailscale` behind after an in-app self-update; verify they are gone (remove with `sudo rm -rf` if stale) and reboot to clear terminated network extensions.
- **Serve/Funnel snapshot & diff:** Save `tailscale serve status --json` before and after any identity change. Reconcile against `registry/ports.yml` with `bin/registry_lint.py --reconcile` (or `just -f ~/ops/site-public-djbclark/justfile lint`). Test TLS and HTTP from both a tailnet peer and off-tailnet for Funnel routes.
- **Single-owner routes & reverse-proxy ports:** Confirm only the intended host publishes single-owner Funnel endpoints (Hermes `/hermes-mcp`, Beeper `:10000`, SuperBrain `/api/youtube/webhook`). Check Kiri (`8180`/`4432`) versus `com.djbclark.caddy` (`80`/`443`) so disabled proxies do not fight live listeners.
- **Stale hostnames and IPs:**
  - Collie caches addresses in `~/Library/LaunchAgents/herdr.collie.plist` (`COLLIE_TAILSCALE_HOSTS`). Regenerate it with `herdr plugin action invoke restart --plugin herdr.collie` (or `~/.collie/current/bin/collie restart`).
  - Update `registry/ports.yml`, `~/.config/stayturgid/state/...`, and remote NixOS `authorized_keys` (`from="..."` IP filters) whenever a Mac receives a new Tailscale IP.
- Check tailnet DNS plumbing:

```sh
just -f ~/ops/site-public-djbclark/justfile mac-dns-status
```

## 5. SSH Host Keys, `known_hosts` & `BatchMode` Fleet Access

- Verify the destination Mac has a unique SSH host key (not cloned from the source Mac), then update `known_hosts` on peers.
- Test non-interactive SSH across every reachable peer:

```sh
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes <host> true
```

- If the 1Password SSH agent breaks `BatchMode` SSH (for example, holding only deprecated or passphrase-locked keys), pin the authorized passphrase-free key in `~/.ssh/config` for the affected host blocks.
- Remove temporary `~/.ssh/config.bak-*` and `~/.ssh/known_hosts.bak-*` files once verified.

## 6. TCC / Privacy Grants (Consumer Proof vs Audit False Alarms)

Run the audit:

```sh
~/ops/site-public-djbclark/bin/tcc_audit.py --all
~/ops/site-public-djbclark/bin/tcc_audit.py --json
```

- **Known false alarm:** When `tcc_audit.py` cannot open the system TCC database (its own `health` failure), it emits `missing` for binaries such as `~/.local/bin/plocate-updatedb`. Do not ask for a System Settings click on that basis alone — prove the real consumer instead:
  - Check `launchctl print "gui/$(id -u)/<label>"` for recent runs and exit code `0`.
  - Check `/opt/homebrew/var/lib/plocate/plocate.db` mtime.
  - Run `plocate` and confirm hits under TCC-protected paths (`~/Library/Mail`, `~/Library/Safari`, `~/Library/Messages`).
- For `corner-rescue`, confirm its log reports `inputMonitoring=true accessibility=true screenRecording=true`.
- Triage orphan rows from the retired Mac with `tcc_audit.py --ack` or `tcc_audit.py --cleanup-script` (always inspect the generated script before running `sudo bash`). Never copy or edit the TCC database directly.

## 7. Secrets, Services, `quiet-mac`, ADE Toolchain & Homebrew

- **`sudo-secretspec` & `sudo-ask-grant`:**
  - Run value-free `sudo-secretspec doctor` and backup status checks, plus a non-printing consumer smoke test. Never copy `/private/var` or hand-edit the broker vault DB.
  - Check the grant window helper:

```sh
just -f ~/ops/site-public-djbclark/justfile sudo-ask-grant-check
just -f ~/ops/site-public-djbclark/justfile sudo-ask-grant-verify
```

- **`site_agents` & `watchdogd`:** Diff before applying, and use `--tags ...` if unrelated pending changes appear:

```sh
just -f ~/ops/site-public-djbclark/justfile site-agents-check --diff
just -f ~/ops/site-public-djbclark/justfile watchdogd-check
```

- **`quiet-mac`:** Check daemon policy, Spotlight state, and optional helpers:

```sh
just -f ~/ops/site-public-djbclark/macos/justfile doctor
just -f ~/ops/site-public-djbclark/macos/justfile status
just -f ~/ops/site-public-djbclark/macos/justfile neofinder-status
```

  Re-apply `install`, `system-flags`, or optional helpers as needed.
- **`djbclark-ade` & TUI hooks/skills:**
  - Check `git -C ~/src/djbclark-ade status -sb` so the checkout is not silently hundreds of commits behind.
  - Run `~/src/djbclark-ade/bin/ade-update --check` and `~/src/djbclark-ade/bin/skill-everywhere --check`.
  - **Known `ade-update` gap:** Link any missing `~/.claude/hooks/*` scripts reported by `ade-update --check`, AND inspect `~/.claude/settings.json` plus `~/.claude/hooks/` for deleted upstream hook entries (for example, `cswap_quota_context.sh`) and dangling symlinks. Confirm every hook script referenced in `~/.claude/settings.json` exists on disk, then smoke-test a fresh TUI session.
- **Homebrew:** Confirm architecture and prefix match the destination Mac (`arch`, `command -v brew`, `brew --prefix`), then run:

```sh
just -f ~/ops/site-public-djbclark/justfile brew-diff
brew doctor
```

## 8. Backups & Pre-Retirement Gate

Do not retire or wipe the source Mac until the destination passes a real backup and sample restore.

- Check Time Machine (Migration Assistant leaves it unconfigured on the destination) and attached disks:

```sh
tmutil destinationinfo
ls -la /Volumes
```

- Verify Carbon Copy Cloner destinations, SSH keys, and schedules (migrated prefs alone do not mean a destination exists or runs).
- Verify `sudo-secretspec` backup status using the value-free check above.
- Check `~/ops/*` and `~/src/*` for unpushed commits, dirty trees, and leftover worktrees.
- Audit temporary `*-backup-*` directories under `~` and `~/.local/state/` and remove only verified obsolete copies after acceptance.
