# RustDesk API server (lejianwen/rustdesk-api, MIT, 2026-12-24): login, synced address book and device
# list for the clients of the OSS hub in ./rustdesk.nix. Podman, same pattern as ./gradle-cache.nix.
#
# Listens on 127.0.0.1:21114 only; the tailnet reaches it over HTTPS through `tailscale serve`
# (https://vps-hub.greyhound-sidemirror.ts.net:21443/, admin UI under /_admin/). Never funnel it.
# Not :21114 on HTTPS: RustDesk clients strip ":21114" from an https API URL and use 443 instead
# (get_api_server in rustdesk src/common.rs).
# Data: /var/lib/rustdesk-api (SQLite). The hub's public key is read from hbbs's StateDirectory
# (mounted read-only; the private key is never mounted). Accounts are made after the first start,
# not here; the first-start admin password lands in the journal, so rotate it at once.
{ config, pkgs, ... }:
let
  url = "https://vps-hub.greyhound-sidemirror.ts.net:21443";
  hub = "vps-hub.greyhound-sidemirror.ts.net";
  ts = "${config.services.tailscale.package}/bin/tailscale";
in
{
  users.groups.rustdesk-api.gid = 5114;
  users.users.rustdesk-api = {
    isSystemUser = true;
    uid = 5114;
    group = "rustdesk-api";
  };

  systemd.tmpfiles.rules = [ "d /var/lib/rustdesk-api 0700 rustdesk-api rustdesk-api -" ];

  virtualisation.oci-containers = {
    backend = "podman";
    containers.rustdesk-api = {
      # docker.io/lejianwen/rustdesk-api:v2.7
      image = "docker.io/lejianwen/rustdesk-api@sha256:ed35016339d3bcadf15c7bb3ae8490af1e3950c33f58fd2261ae009b94f5de45";
      user = "5114:5114";
      ports = [ "127.0.0.1:21114:21114" ];
      volumes = [
        "/var/lib/rustdesk-api:/app/data"
        "/var/lib/private/rustdesk/id_ed25519.pub:/rustdesk/id_ed25519.pub:ro"
      ];
      environment = {
        TZ = "UTC";
        RUSTDESK_API_LANG = "en";
        RUSTDESK_API_APP_REGISTER = "false";
        # The web client needs TCP 21118/21119, which the firewall keeps closed.
        RUSTDESK_API_APP_WEB_CLIENT = "0";
        RUSTDESK_API_RUSTDESK_ID_SERVER = "${hub}:21116";
        RUSTDESK_API_RUSTDESK_RELAY_SERVER = "${hub}:21117";
        RUSTDESK_API_RUSTDESK_API_SERVER = url;
        # Used because RUSTDESK_API_RUSTDESK_KEY is unset.
        RUSTDESK_API_RUSTDESK_KEY_FILE = "/rustdesk/id_ed25519.pub";
      };
      extraOptions = [
        "--memory=512m"
        "--read-only"
        "--tmpfs=/app/runtime:mode=1777"
        "--cap-drop=ALL"
        "--security-opt=no-new-privileges"
      ];
    };
  };

  # hbbs creates the key pair on its first start.
  systemd.services.podman-rustdesk-api = {
    after = [ "rustdesk-signal.service" ];
    wants = [ "rustdesk-signal.service" ];
  };

  # Nightly consistent copy of the database, 14 days kept. Same disk: covers corruption and mistakes, not disk loss.
  systemd.services.rustdesk-api-backup = {
    description = "Back up the RustDesk API database";
    serviceConfig = {
      Type = "oneshot";
      User = "rustdesk-api";
      Group = "rustdesk-api";
      StateDirectory = "rustdesk-api-backup";
      StateDirectoryMode = "0700";
      UMask = "0077";
    };
    script = ''
      out=/var/lib/rustdesk-api-backup/rustdeskapi-$(${pkgs.coreutils}/bin/date -u +%F).db
      ${pkgs.sqlite}/bin/sqlite3 /var/lib/rustdesk-api/rustdeskapi.db ".timeout 10000" ".backup $out.tmp"
      test "$(${pkgs.sqlite}/bin/sqlite3 $out.tmp 'pragma integrity_check')" = ok
      ${pkgs.coreutils}/bin/mv $out.tmp $out
      ${pkgs.findutils}/bin/find /var/lib/rustdesk-api-backup -name 'rustdeskapi-*.db' -mtime +14 -delete
    '';
  };
  systemd.timers.rustdesk-api-backup = {
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnCalendar = "*-*-* 07:45:00";
      Persistent = true;
    };
  };

  # Tailnet-only HTTPS 21443 -> 127.0.0.1:21114 (same shape as ./briefs.nix).
  systemd.services.rustdesk-api-tailscale-serve = {
    description = "Serve the RustDesk API on the tailnet over HTTPS 21443";
    wantedBy = [ "multi-user.target" ];
    after = [ "tailscaled.service" "podman-rustdesk-api.service" ];
    bindsTo = [ "tailscaled.service" ];
    wants = [ "podman-rustdesk-api.service" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStartPre = "${pkgs.coreutils}/bin/timeout 120 ${pkgs.bash}/bin/sh -c 'until ${ts} status >/dev/null 2>&1; do sleep 1; done'";
      ExecStart = "${pkgs.bash}/bin/sh -c 'for i in 1 2 3 4 5 6; do ${ts} serve --bg --https=21443 http://127.0.0.1:21114 && exit 0; sleep $$i; done; exit 1'";
      ExecStop = "${pkgs.bash}/bin/sh -c 'for i in 1 2 3 4 5 6; do ${ts} serve --https=21443 off && exit 0; sleep $$i; done; exit 1'";
    };
  };
}
