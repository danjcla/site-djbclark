# Matrix homeserver for freedomincluded.org on vps-hub (2026-12-23):
# Tuwunel (services.matrix-tuwunel) serving @user:freedomincluded.org, delegated via
# https://freedomincluded.org/.well-known/matrix/{server,client} to https://matrix.freedomincluded.org.
#
# - Loopback only: Tuwunel binds 127.0.0.1:6167; public 443 belongs to ade-nats-cloud.
# - Registration: token-only via /etc/credstore/tuwunel-registration-token (root 0600, never in git),
#   loaded into the sandboxed DynamicUser service via systemd LoadCredential.
# - Public HTTPS & federation: dedicated Cloudflare Tunnel (vps-hub-matrix) forwarding
#   https://matrix.freedomincluded.org -> http://127.0.0.1:6167. Token lives in
#   /etc/credstore/cloudflared-matrix-token (root 0600, never in git).
{
  pkgs,
  ...
}:

let
  serverName = "freedomincluded.org";
  matrixHost = "matrix.freedomincluded.org";
  matrixPort = 6167;
  regToken = "/etc/credstore/tuwunel-registration-token";
  tunnelToken = "/etc/credstore/cloudflared-matrix-token";
in
{
  services.matrix-tuwunel = {
    enable = true;
    settings.global = {
      server_name = serverName;
      address = [ "127.0.0.1" ];
      port = [ matrixPort ];
      allow_registration = true;
      registration_token_file = "/run/credentials/tuwunel.service/registration-token";
      grant_admin_to_first_user = true;
      allow_federation = true;
      well_known = {
        client = "https://${matrixHost}";
        server = "${matrixHost}:443";
      };
    };
  };

  systemd.services.tuwunel = {
    unitConfig.ConditionPathExists = regToken;
    restartIfChanged = true;
    # Restart after systemd reloads so the credential path unit cannot start the old unit.
    stopIfChanged = false;
    restartTriggers = [ "credential-path-restart-verification" ];
    serviceConfig.LoadCredential = [ "registration-token:${regToken}" ];
  };
  systemd.paths.tuwunel = {
    wantedBy = [ "multi-user.target" ];
    pathConfig.PathExists = regToken;
  };

  systemd.services.cloudflared-matrix = {
    description = "Cloudflare Tunnel for https://${matrixHost} -> 127.0.0.1:${toString matrixPort}";
    after = [
      "network-online.target"
      "tuwunel.service"
    ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathExists = tunnelToken;
    restartIfChanged = true;
    # Restart after systemd reloads so the credential path unit cannot start the old unit.
    stopIfChanged = false;
    restartTriggers = [ "credential-path-restart-verification" ];
    serviceConfig = {
      LoadCredential = [ "tunnel-token:${tunnelToken}" ];
      ExecStart = "${pkgs.cloudflared}/bin/cloudflared tunnel --no-autoupdate run --token-file %d/tunnel-token";
      Restart = "on-failure";
      RestartSec = "10s";
      DynamicUser = true;
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
    };
  };
  systemd.paths.cloudflared-matrix = {
    wantedBy = [ "multi-user.target" ];
    pathConfig.PathExists = tunnelToken;
  };
}
