# Scoped MagicDNS routing on vps-hub (2026-12-24).
#
# vps-hub deliberately runs with Tailscale DNS off (the Macs' 2026-10-02 pattern,
# site-djbclark `roles/mac_dns`: Tailscale issue #20417/#21154 stall avoidance), so
# *.greyhound-sidemirror.ts.net fell through to global DNS, whose public AAAA records
# (2607:f740:f::684/688, published for the Funnel-enabled nodes) blackhole the Paseo
# daemon port 7263. That silently took the Paseo host-directory links to bigmac and mac
# offline from ~2026-12-22 20:16 (lastOnlineAt) — ade-send-registered then fails closed
# with "a registered host is unreachable", and ssh to the ts.net names hung on the same
# addresses.
#
# Fix: a systemd-resolved per-link route on tailscale0 — resolver 100.100.100.100 for the
# route-only domain ~greyhound-sidemirror.ts.net ONLY. Global resolution (1.1.1.1/9.9.9.9
# from networking.nameservers) is untouched; accept-dns stays off.
#
# Runtime equivalent applied by hand 2026-12-24 (restored the fleet links immediately):
#   sudo resolvectl dns tailscale0 100.100.100.100
#   sudo resolvectl domain tailscale0 '~greyhound-sidemirror.ts.net'
# This unit re-applies it at boot and every 10 minutes, so tailscaled or
# systemd-resolved restarts self-heal. resolvectl is idempotent here; re-applying the
# same per-link settings is a no-op that does not disturb existing entries.
{ pkgs, lib, ... }:
let
  applyScript = pkgs.writeShellScript "tailscale-scoped-dns-apply" ''
    set -euo pipefail
    # Wait (bounded) for the tailscale0 link to exist after tailscaled starts.
    for _ in $(seq 1 60); do
      if ${pkgs.iproute2}/bin/ip link show tailscale0 >/dev/null 2>&1; then
        break
      fi
      sleep 2
    done
    ${pkgs.systemd}/bin/resolvectl dns tailscale0 100.100.100.100
    ${pkgs.systemd}/bin/resolvectl domain tailscale0 '~greyhound-sidemirror.ts.net'
  '';
in
{
  systemd.services.tailscale-scoped-dns = {
    description = "Route the tailnet DNS suffix to MagicDNS on tailscale0 (scoped; accept-dns stays off)";
    after = [ "tailscaled.service" "systemd-resolved.service" ];
    wants = [ "tailscaled.service" ];
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      # No RemainAfterExit: an active oneshot would make the timer's start a no-op.
      Type = "oneshot";
      ExecStart = "${applyScript}";
    };
  };

  # Self-healing: re-apply after any resolved/tailscaled restart that drops the
  # per-link route. Idempotent, so the timer is safe to run at any time.
  systemd.timers.tailscale-scoped-dns = {
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnCalendar = "*-*-* *:0/10:00";
      RandomizedDelaySec = "30";
      Unit = "tailscale-scoped-dns.service";
    };
  };
}
