# Give vps-hub's Tailscale Serve units more time at boot and retry on failure.
# maynardchess-dev-tailscale-serve is defined only on deploy-vps-hub, where it is
# already covered by reboot-resilience.nix.
# Matches the serve-unit fix deployed in 0441400 (nixos/vps-hub/reboot-resilience.nix
# on deploy-vps-hub), after the 2026-12-30 boot.
{ config, lib, pkgs, ... }:
let
  ts = "${config.services.tailscale.package}/bin/tailscale";
  serveUnits = [
    "briefs-tailscale-serve"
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
in
{
  systemd.services = serveHardening;
}
