# vps-hub reboot resilience (COD-109, Daniel approved Phase 1 + Phase 2 on 2026-12-30).
#
# Why: on 2026-12-30 vps-hub stopped uncleanly at 15:41 UTC and came back by itself. After that boot
# outbound internet was down until ~15:46:30 and tailscaled only reached Running at 15:47:45, so the
# four *-tailscale-serve units (ExecStartPre waits at most 120 s for tailscale status, oneshot,
# no Restart=) failed with exit 124 and stayed failed. Nothing on the host noticed or reported the
# unclean stop, and the 200M journal cap had rotated away the previous boot's kernel messages.
#
# What this module does:
#  1. Makes the four serve units wait up to 10 min for tailscaled BackendState=Running and retry
#     every 15 s on failure, without a start limit.
#  2. Records a clean-shutdown marker at shutdown and, once per boot, detects an unclean previous
#     shutdown, saves a small diagnostic bundle, restarts failed units once Tailscale is running,
#     checks the four serve endpoints and sends one hermes-ping.
#  3. Keeps more journal (1G), syncs it every second, reboots on panic/oops/soft lockup, and lets
#     the softdog + systemd runtime watchdog reboot a hung system. Adds a serial console.
#  4. Pings a Healthchecks.io dead-man check every minute when /etc/credstore/healthchecks-vps-hub
#     exists (root 0600, never in git).
{ config, lib, pkgs, ... }:
let
  ts = "${config.services.tailscale.package}/bin/tailscale";
  serveUnits = [
    "briefs-tailscale-serve"
    "maynardchess-dev-tailscale-serve"
    "paseo-tailscale-serve-7263"
    "rustdesk-api-tailscale-serve"
  ];

  # Wait until tailscaled reports BackendState "Running" (logged in and running), up to 10 min.
  waitRunning = pkgs.writeShellScript "tailscale-wait-running" ''
    deadline=$((SECONDS + 600))
    until ${ts} status --json 2>/dev/null | ${pkgs.jq}/bin/jq -e '.BackendState == "Running"' >/dev/null 2>&1; do
      if (( SECONDS >= deadline )); then
        echo "tailscale-wait-running: tailscaled not Running after 600 s" >&2
        exit 124
      fi
      sleep 2
    done
  '';

  serveHardening = lib.genAttrs serveUnits (_: {
    unitConfig.StartLimitIntervalSec = 0;
    serviceConfig = {
      ExecStartPre = lib.mkForce "${waitRunning}";
      Restart = "on-failure";
      RestartSec = "15s";
    };
  });

  stateDir = "/var/lib/vps-hub-boot";

  cleanMarker = pkgs.writeShellScript "vps-hub-clean-shutdown-marker" ''
    # Runs as ExecStop of a RemainAfterExit unit, which also happens on nixos-rebuild switch and
    # on unit restarts. Only record the marker when the system itself is going down.
    state=$(systemctl is-system-running 2>/dev/null || true)
    case "$state" in
      stopping)
        mkdir -p ${stateDir}
        { cat /proc/sys/kernel/random/boot_id; date -u +%FT%TZ; } > ${stateDir}/clean-shutdown
        sync ${stateDir}/clean-shutdown
        ;;
    esac
  '';

  bootCheck = pkgs.writeShellScript "vps-hub-boot-check" ''
    set -u
    export PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.systemd pkgs.gnugrep pkgs.gawk pkgs.jq pkgs.util-linux pkgs.curl pkgs.gnused pkgs.findutils ]}:$PATH
    D=${stateDir}
    mkdir -p "$D" "$D/incidents"
    cur=$(cat /proc/sys/kernel/random/boot_id)
    last=$(cat "$D/last-boot-id" 2>/dev/null || true)
    B=""

    serve_report() {
      local out="" p code
      for p in 443 7263 22443 21443; do
        code=$(curl -s -o /dev/null -m 10 --resolve vps-hub.greyhound-sidemirror.ts.net:$p:100.82.208.87 "https://vps-hub.greyhound-sidemirror.ts.net:$p/" -w '%{http_code}' 2>/dev/null)
        out="$out $p=$code"
      done
      echo "''${out# }"
    }

    wait_tailscale() {
      local deadline=$((SECONDS + 600))
      until ${ts} status --json 2>/dev/null | jq -e '.BackendState == "Running"' >/dev/null 2>&1; do
        (( SECONDS >= deadline )) && return 1
        sleep 3
      done
    }

    self_heal() {
      local before after u
      before=$(systemctl --failed --plain --no-legend | awk '{print $1}' | tr '\n' ' ')
      if [ -n "$before" ]; then
        for u in $before; do
          systemctl reset-failed "$u" 2>/dev/null || true
          systemctl restart "$u" 2>/dev/null || systemctl start "$u" 2>/dev/null || true
        done
      fi
      after=$(systemctl --failed --plain --no-legend | awk '{print $1}' | tr '\n' ' ')
      echo "failed before: ''${before:-none}; failed after: ''${after:-none}"
    }

    if [ -z "$last" ]; then
      echo "$cur" > "$D/last-boot-id"
      echo "vps-hub-boot-check: first run on boot $cur; recorded boot id, no alert"
      exit 0
    fi
    if [ "$last" = "$cur" ]; then
      echo "vps-hub-boot-check: same boot $cur (service or configuration restart), nothing to do"
      exit 0
    fi

    # New boot.
    prev=$(journalctl --list-boots -o json 2>/dev/null | jq -r '.[] | select(.index == -1) | .boot_id' | head -1)
    marker=$(head -1 "$D/clean-shutdown" 2>/dev/null | tr -d '-' || true)
    prevn=$(echo "$prev" | tr -d '-')
    reason=""
    if [ -n "$marker" ] && { [ "$marker" = "$prevn" ] || { [ -z "$prevn" ] && [ "$marker" = "$(echo "$last" | tr -d '-')" ]; }; }; then
      kind=clean
    else
      kind=unclean
      if [ -z "$marker" ]; then reason="no clean-shutdown marker"; else reason="clean-shutdown marker is from an older boot"; fi
    fi
    unclean_journals=$(find /var/log/journal -name '*.journal~' -mmin -1440 2>/dev/null | wc -l)
    rm -f "$D/clean-shutdown"
    echo "$cur" > "$D/last-boot-id"

    ts_ok=yes
    wait_tailscale || ts_ok=no
    heal=$(self_heal)
    serves=$(serve_report)
    failed_now=$(systemctl --failed --plain --no-legend | awk '{print $1}' | tr '\n' ' ')

    echo "vps-hub-boot-check: boot $cur previous ''${prev:-unknown} shutdown=$kind ($reason) tailscale_running=$ts_ok; $heal; serve: $serves"

    if [ "$kind" = unclean ]; then
      stamp=$(date -u +%Y%m%dT%H%M%SZ)
      B="$D/incidents/$stamp"
      mkdir -p "$B"
      {
        echo "detected_at=$(date -u +%FT%TZ)"
        echo "boot_id=$cur"
        echo "previous_boot_id=''${prev:-unknown}"
        echo "reason=$reason"
        echo "recent_unclean_journal_files=$unclean_journals"
        echo "tailscale_running=$ts_ok"
        echo "$heal"
        echo "serve: $serves"
      } > "$B/summary.txt"
      journalctl --list-boots --no-pager > "$B/boots.txt" 2>&1 || true
      journalctl -b -1 --no-pager -o short-iso -n 200 > "$B/previous-boot-tail.txt" 2>&1 || true
      journalctl -b 0 -k --no-pager -o short-iso > "$B/current-boot-kernel.txt" 2>&1 || true
      journalctl -b 0 --no-pager -o short-iso -p warning > "$B/current-boot-warnings.txt" 2>&1 || true
      journalctl -b 0 --no-pager -o short-iso --grep 'recover|dirty|not properly shut down|uncleanly' > "$B/recovery-messages.txt" 2>&1 || true
      systemd-analyze --no-pager > "$B/systemd-analyze.txt" 2>&1 || true
      systemd-analyze blame --no-pager 2>/dev/null | head -40 > "$B/systemd-blame.txt" || true
      systemctl --failed --no-pager > "$B/failed-units.txt" 2>&1 || true
      last -x -F reboot shutdown 2>/dev/null | head -10 > "$B/last.txt" || true
      ls -la /sys/fs/pstore > "$B/pstore.txt" 2>&1 || true
      chmod -R go-rwx "$B"
      # Keep the newest 20 incident bundles.
      ls -1dt "$D"/incidents/*/ 2>/dev/null | tail -n +21 | xargs -r rm -rf
    fi

    if [ "$kind" = unclean ] || [ -n "$failed_now" ]; then
      if [ "$kind" = unclean ]; then
        msg="vps-hub: unclean reboot detected (boot ''${cur:0:8}, $reason). $heal. Serve endpoints: $serves. Tailscale running: $ts_ok. Bundle: $B"
      else
        msg="vps-hub: clean boot (boot ''${cur:0:8}) but units still failed. $heal. Serve endpoints: $serves."
      fi
      runuser -u djbclark -- env HOME=/home/djbclark /home/djbclark/.local/bin/hermes-ping "$msg" || echo "vps-hub-boot-check: hermes-ping failed" >&2
    fi
    exit 0
  '';

  heartbeat = pkgs.writeShellScript "vps-hub-heartbeat" ''
    url_file=/etc/credstore/healthchecks-vps-hub
    [ -s "$url_file" ] || { echo "no Healthchecks.io ping URL configured ($url_file missing); skipping"; exit 0; }
    url=$(tr -d '[:space:]' < "$url_file")
    ${pkgs.curl}/bin/curl -fsS -m 10 --retry 2 -o /dev/null "$url" || true
  '';
in
{
  systemd.services = serveHardening // {
    vps-hub-clean-shutdown = {
      description = "Record a clean-shutdown marker when vps-hub shuts down";
      wantedBy = [ "multi-user.target" ];
      # Do not restart this unit on switch: its ExecStop is only meaningful at shutdown.
      restartIfChanged = false;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${pkgs.coreutils}/bin/true";
        ExecStop = "${cleanMarker}";
      };
    };

    vps-hub-boot-check = {
      description = "Detect an unclean previous shutdown, self-heal failed units, and alert";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [
        "network-online.target"
        "tailscaled.service"
      ];
      # Type=simple: systemd counts it started as soon as it forks, so multi-user.target
      # is not held while it waits for Tailscale.
      serviceConfig = {
        Type = "simple";
        ExecStart = "${bootCheck}";
        TimeoutStartSec = "15min";
      };
    };

    vps-hub-heartbeat = {
      description = "Ping the Healthchecks.io vps-hub dead-man check";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${heartbeat}";
      };
    };
  };

  systemd.timers.vps-hub-heartbeat = {
    description = "Ping the Healthchecks.io vps-hub dead-man check every minute";
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnBootSec = "2min";
      OnUnitActiveSec = "1min";
      AccuracySec = "5s";
    };
  };

  systemd.tmpfiles.rules = [
    "d ${stateDir} 0700 root root -"
    "d ${stateDir}/incidents 0700 root root -"
  ];

  services.journald.extraConfig = lib.mkForce ''
    SystemMaxUse=1G
    SyncIntervalSec=1s
  '';

  boot.kernel.sysctl = {
    "kernel.panic" = 10;
    "kernel.panic_on_oops" = 1;
    "kernel.softlockup_panic" = 1;
  };

  boot.kernelModules = [ "softdog" ];
  systemd.settings.Manager.RuntimeWatchdogSec = "30s";

  boot.kernelParams = [
    "console=tty0"
    "console=ttyS0,115200"
  ];
}
