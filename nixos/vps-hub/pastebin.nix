# Public-read / authenticated-write pastebin at https://pastebin.freedomincluded.org on vps-hub (2026-12-30):
# - wastebin 3.9.0 (custom static-pie binary at /var/lib/wastebin/bin/wastebin) bound to 127.0.0.1:8091
# - oauth2-proxy (GitHub OAuth, allowlisted to djbclark) bound to 127.0.0.1:4180
# - pastebin-git (Save to GitHub / Save to Plektra) bound to 127.0.0.1:4182
# - nginx loopback vhost on 127.0.0.1:8090 / [::1]:8090 with strict security headers, rate limiting, and auth_request
# - Dedicated Cloudflare Tunnel (vps-hub-pastebin) forwarding https://pastebin.freedomincluded.org -> http://127.0.0.1:8090
# - Tailnet-only Tailscale Serve HTTPS on :23443 -> http://127.0.0.1:8090 (bypasses login for tailnet devices)
#
# Runtime secrets live in /etc/credstore/ (root 0600, never in git or Nix store):
# - /etc/credstore/wastebin-env
# - /etc/credstore/pastebin-oauth2-proxy.env
# - /etc/credstore/pastebin-git.env
# - /etc/credstore/cloudflared-pastebin-token
{
  config,
  pkgs,
  ...
}:

let
  host = "pastebin.freedomincluded.org";
  nginxPort = 8090;
  wastebinPort = 8091;
  oauthPort = 4180;
  gitPort = 4182;
  tailscalePort = 23443;

  wastebinEnv = "/etc/credstore/wastebin-env";
  oauthEnv = "/etc/credstore/pastebin-oauth2-proxy.env";
  gitEnv = "/etc/credstore/pastebin-git.env";
  tunnelToken = "/etc/credstore/cloudflared-pastebin-token";

  ts = "${config.services.tailscale.package}/bin/tailscale";

  staticRoot = pkgs.runCommand "pastebin-static" { } ''
    mkdir -p $out/pb
    cp ${./pastebin/login.html} $out/login.html
    cp ${./pastebin/login.css} $out/pb/login.css
    cp ${./pastebin/signin.html} $out/pb/signin.html
    cp ${./pastebin/ok.gif} $out/pb/ok.gif
    cp ${./pastebin/robots.txt} $out/robots.txt
    cp ${./pastebin/security.txt} $out/security.txt
  '';

  securityHeaders = ''
    add_header Content-Security-Policy "default-src 'none'; script-src 'self'; img-src 'self' data:; style-src 'self' data:; font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header X-Frame-Options "DENY" always;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
  '';

  proxyHideHeaders = ''
    proxy_hide_header Content-Security-Policy;
    proxy_hide_header X-Content-Type-Options;
    proxy_hide_header Referrer-Policy;
    proxy_hide_header X-Frame-Options;
    proxy_hide_header X-Robots-Tag;
    proxy_hide_header Strict-Transport-Security;
  '';
in
{
  users.users.wastebin = {
    isSystemUser = true;
    group = "wastebin";
    home = "/var/lib/wastebin";
  };
  users.groups.wastebin = { };

  systemd.tmpfiles.rules = [
    "d /var/lib/wastebin 0750 wastebin wastebin -"
    "d /var/lib/wastebin/bin 0755 root root -"
    "d /var/backups/wastebin 0750 root root -"
    "z /var/lib/wastebin/state.db 0640 wastebin wastebin -"
    "z /var/lib/wastebin/state.db-wal 0640 wastebin wastebin -"
    "z /var/lib/wastebin/state.db-shm 0640 wastebin wastebin -"
  ];

  systemd.services.wastebin = {
    description = "wastebin 3.9.0 pastebin backend (127.0.0.1:${toString wastebinPort})";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathExists = [
      "/var/lib/wastebin/bin/wastebin"
      wastebinEnv
    ];
    serviceConfig = {
      User = "wastebin";
      Group = "wastebin";
      EnvironmentFile = wastebinEnv;
      Environment = [
        "WASTEBIN_ADDRESS_PORT=127.0.0.1:${toString wastebinPort}"
        "WASTEBIN_DATABASE_PATH=/var/lib/wastebin/state.db"
        "WASTEBIN_BASE_URL=https://${host}"
        "WASTEBIN_TITLE=pastebin"
        "WASTEBIN_MAX_BODY_SIZE=1048576"
        "WASTEBIN_PASTE_EXPIRATIONS=0=d,10m,1h,1d,1w,1M,1y"
        "WASTEBIN_BUTTON_LABELS=true"
        "WASTEBIN_DRAFT_AUTOSAVE=true"
        "WASTEBIN_CUSTOM_JS_PATH=${./pastebin/custom.js}"
      ];
      ExecStart = "/var/lib/wastebin/bin/wastebin";
      Restart = "on-failure";
      RestartSec = "5s";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      ReadWritePaths = [ "/var/lib/wastebin" ];
    };
  };

  systemd.services.pastebin-oauth2-proxy = {
    description = "oauth2-proxy for pastebin.freedomincluded.org (GitHub OAuth, allowlist djbclark)";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathExists = oauthEnv;
    restartIfChanged = true;
    # The credential path unit immediately starts this service whenever it stops.
    # Restart in one step after systemd reloads, so it always gets the new unit.
    # No ExecStop command is defined, so restarting with the new unit is safe.
    stopIfChanged = false;
    serviceConfig = {
      DynamicUser = true;
      EnvironmentFile = oauthEnv;
      ExecStart = builtins.concatStringsSep " " [
        "${pkgs.oauth2-proxy}/bin/oauth2-proxy"
        "--provider=github"
        "--github-user=djbclark"
        "--scope=user:email"
        "--email-domain=*"
        "--http-address=127.0.0.1:${toString oauthPort}"
        "--upstream=static://202"
        "--proxy-prefix=/oauth2"
        "--redirect-url=https://${host}/oauth2/callback"
        "--cookie-name=_pastebin_oauth"
        "--cookie-secure=true"
        "--cookie-httponly=true"
        "--cookie-samesite=lax"
        "--reverse-proxy=true"
        "--set-xauthrequest=true"
        "--pass-access-token=false"
        "--whitelist-domain=${host}"
      ];
      Restart = "on-failure";
      RestartSec = "5s";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
    };
  };
  systemd.paths.pastebin-oauth2-proxy = {
    wantedBy = [ "multi-user.target" ];
    pathConfig.PathExists = oauthEnv;
  };

  systemd.services.pastebin-git = {
    description = "pastebin Save to git (GitHub / Plektra, OAuth tokens in memory only)";
    after = [
      "network-online.target"
      "wastebin.service"
    ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathExists = gitEnv;
    restartIfChanged = true;
    # Restart after systemd reloads so the credential path unit cannot start the old unit.
    stopIfChanged = false;
    restartTriggers = [ "credential-path-restart-verification" ];
    serviceConfig = {
      DynamicUser = true;
      EnvironmentFile = gitEnv;
      Environment = [
        "LISTEN=127.0.0.1:${toString gitPort}"
        "BASE_URL=https://${host}"
        "WASTEBIN_URL=http://127.0.0.1:${toString wastebinPort}"
        "PYTHONDONTWRITEBYTECODE=1"
      ];
      ExecStart = "${pkgs.python3}/bin/python3 ${./pastebin/pastebin_git.py}";
      Restart = "on-failure";
      RestartSec = "5s";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      PrivateDevices = true;
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectControlGroups = true;
      RestrictAddressFamilies = [
        "AF_INET"
        "AF_INET6"
      ];
      StateDirectory = "pastebin-git";
      LimitCORE = 0;
      IPAddressDeny = [
        "10.0.0.0/8"
        "172.16.0.0/12"
        "192.168.0.0/16"
        "100.64.0.0/10"
        "169.254.0.0/16"
      ];
      MemoryMax = "256M";
      TasksMax = 128;
    };
  };
  systemd.paths.pastebin-git = {
    wantedBy = [ "multi-user.target" ];
    pathConfig.PathExists = gitEnv;
  };

  services.nginx = {
    enable = true;
    appendHttpConfig = ''
      # Pastebin trusted write bypass: localhost and Tailscale CGNAT (real client IP via CF-Connecting-IP on tunnel).
      geo $pb_trusted {
        default 0;
        127.0.0.0/8 1;
        ::1 1;
        100.64.0.0/10 1;
      }

      # Safe post-login redirect target (prevents open redirects).
      map $request_uri $pb_rd_safe {
        ~^/(?:new(?:\?|$)|_pb/)                         /;
        ~^(?<pbgit>/_git/(?:save|plektra)/[A-Za-z0-9+_.-]+)  $pbgit;
        ~^/delete/(?<pbdel>[A-Za-z0-9+_.-]+)            /$pbdel;
        ~^(?<p>/(?:[A-Za-z0-9_.~%-][A-Za-z0-9_.~/%-]*)?) $p;
        default /;
      }

      # Public reads (GET/HEAD + password-protected paste POST); all other routes/methods require auth.
      map "$request_method $request_uri" $pb_write {
        default                                                          1;
        "~^(?:GET|HEAD) /_pb/(?:can-post|signin)(?:\?|$)"                1;
        "~^(?:GET|HEAD) /_git/"                                          1;
        "~^(?:GET|HEAD) "                                                0;
        "~^POST /new(?:\?|$)"                                            1;
        "~^POST /(?:md/)?[A-Za-z0-9+_-]+(?:\.[A-Za-z0-9+_-]+)?(?:\?|$)"  0;
      }

      # Per-IP rate limiting (trusted localhost/tailnet exempt).
      map $pb_trusted $pb_limit_key {
        1       "";
        default $binary_remote_addr;
      }
      limit_req_zone $pb_limit_key zone=pb_req:10m rate=20r/s;
    '';

    virtualHosts.${host} = {
      listen = [
        {
          addr = "127.0.0.1";
          port = nginxPort;
        }
        {
          addr = "[::1]";
          port = nginxPort;
        }
      ];
      extraConfig = ''
        client_max_body_size 1m;
        server_tokens off;
        set_real_ip_from 127.0.0.1;
        set_real_ip_from ::1;
        real_ip_header CF-Connecting-IP;
        ${securityHeaders}
      '';
      locations = {
        "= /robots.txt" = {
          extraConfig = ''
            alias ${staticRoot}/robots.txt;
            default_type "text/plain; charset=utf-8";
            ${securityHeaders}
          '';
        };
        "= /.well-known/security.txt" = {
          extraConfig = ''
            alias ${staticRoot}/security.txt;
            default_type "text/plain; charset=utf-8";
            ${securityHeaders}
          '';
        };
        "= /_auth" = {
          extraConfig = ''
            internal;
            if ($pb_trusted) { return 204; }
            if ($pb_write = 0) { return 204; }
            proxy_method GET;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-Uri $request_uri;
            proxy_pass http://127.0.0.1:${toString oauthPort}/oauth2/auth;
          '';
        };
        "= /_chooser" = {
          extraConfig = ''
            internal;
            root ${staticRoot};
            rewrite ^ /login.html break;
            ssi on;
            add_header Cache-Control "no-store" always;
            ${securityHeaders}
          '';
        };
        "^~ /_pb/" = {
          extraConfig = ''
            limit_req zone=pb_req burst=200 nodelay;
            alias ${staticRoot}/pb/;
            ${securityHeaders}
          '';
        };
        "= /_pb/can-post" = {
          extraConfig = ''
            limit_req zone=pb_req burst=200 nodelay;
            auth_request /_auth;
            alias ${staticRoot}/pb/ok.gif;
            default_type image/gif;
            expires epoch;
            ${securityHeaders}
          '';
        };
        "= /_pb/signin" = {
          extraConfig = ''
            limit_req zone=pb_req burst=200 nodelay;
            auth_request /_auth;
            error_page 401 /_chooser;
            alias ${staticRoot}/pb/signin.html;
            default_type "text/html; charset=utf-8";
            expires epoch;
            ${securityHeaders}
          '';
        };
        "^~ /_git/" = {
          extraConfig = ''
            limit_req zone=pb_req burst=200 nodelay;
            auth_request /_auth;
            error_page 401 /_chooser;
            proxy_pass http://127.0.0.1:${toString gitPort};
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
            proxy_read_timeout 120s;
            proxy_hide_header Content-Security-Policy;
            add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://github.com" always;
            add_header X-Content-Type-Options "nosniff" always;
            add_header Referrer-Policy "no-referrer" always;
            add_header X-Frame-Options "DENY" always;
            add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
            add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
          '';
        };
        "/oauth2/" = {
          extraConfig = ''
            limit_req zone=pb_req burst=60 nodelay;
            proxy_pass http://127.0.0.1:${toString oauthPort};
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Forwarded-Uri $request_uri;
            add_header Content-Security-Policy "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://github.com" always;
            add_header X-Content-Type-Options "nosniff" always;
            add_header Referrer-Policy "no-referrer" always;
            add_header X-Frame-Options "DENY" always;
            add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
            add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
          '';
        };
        "^~ /raw/" = {
          extraConfig = ''
            limit_req zone=pb_req burst=200 nodelay;
            auth_request /_auth;
            error_page 401 /_chooser;
            proxy_pass http://127.0.0.1:${toString wastebinPort};
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
            ${proxyHideHeaders}
            ${securityHeaders}
          '';
        };
        "^~ /dl/" = {
          extraConfig = ''
            limit_req zone=pb_req burst=200 nodelay;
            auth_request /_auth;
            error_page 401 /_chooser;
            proxy_pass http://127.0.0.1:${toString wastebinPort};
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
            ${proxyHideHeaders}
            ${securityHeaders}
          '';
        };
        "/" = {
          extraConfig = ''
            limit_req zone=pb_req burst=200 nodelay;
            auth_request /_auth;
            error_page 401 /_chooser;
            proxy_pass http://127.0.0.1:${toString wastebinPort};
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header Accept-Encoding "";
            sub_filter "<body" "<body class=\"line-wrap\"";
            sub_filter_once on;
            ${proxyHideHeaders}
            ${securityHeaders}
          '';
        };
      };
    };
  };

  systemd.services.cloudflared-pastebin = {
    description = "Cloudflare Tunnel for https://${host} -> 127.0.0.1:${toString nginxPort}";
    after = [
      "network-online.target"
      "nginx.service"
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
  systemd.paths.cloudflared-pastebin = {
    wantedBy = [ "multi-user.target" ];
    pathConfig.PathExists = tunnelToken;
  };

  systemd.services.pastebin-tailscale-serve = {
    description = "Serve pastebin on the tailnet over HTTPS :${toString tailscalePort} (no login required)";
    wantedBy = [ "multi-user.target" ];
    after = [
      "tailscaled.service"
      "nginx.service"
    ];
    bindsTo = [ "tailscaled.service" ];
    wants = [ "nginx.service" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStartPre = "${pkgs.coreutils}/bin/timeout 120 ${pkgs.bash}/bin/sh -c 'until ${ts} status >/dev/null 2>&1; do sleep 1; done'";
      ExecStart = "${pkgs.bash}/bin/sh -c 'for i in 1 2 3 4 5 6; do ${ts} serve --bg --https=${toString tailscalePort} http://127.0.0.1:${toString nginxPort} && exit 0; sleep $$i; done; exit 1'";
      ExecStop = "${pkgs.bash}/bin/sh -c 'for i in 1 2 3 4 5 6; do ${ts} serve --https=${toString tailscalePort} off && exit 0; sleep $$i; done; exit 1'";
    };
  };

  # Daily WAL-safe SQLite backup (keeps 14 days, logs to systemd journal).
  systemd.services.wastebin-backup = {
    description = "WAL-safe daily backup of wastebin SQLite database";
    serviceConfig = {
      Type = "oneshot";
      ExecStart = pkgs.writeShellScript "wastebin-backup" ''
        set -euo pipefail
        mkdir -p /var/backups/wastebin
        out="/var/backups/wastebin/state-$(date -u +%Y%m%d).db"
        ${pkgs.sqlite}/bin/sqlite3 /var/lib/wastebin/state.db ".timeout 5000" ".backup '$out'"
        chmod 0640 "$out"
        ${pkgs.findutils}/bin/find /var/backups/wastebin -name 'state-*.db' -mtime +14 -delete
        echo "wastebin-backup: wrote $out ($(stat -c%s "$out") bytes)"
      '';
    };
  };
  systemd.timers.wastebin-backup = {
    description = "Daily wastebin SQLite backup timer";
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnCalendar = "*-*-* 03:15:00 UTC";
      Persistent = true;
    };
  };

  # Daily expired-paste purge (logs deleted count to systemd journal).
  systemd.services.wastebin-purge-expired = {
    description = "Purge expired pastes from wastebin SQLite database";
    serviceConfig = {
      Type = "oneshot";
      User = "wastebin";
      Group = "wastebin";
      ExecStart = pkgs.writeShellScript "wastebin-purge-expired" ''
        set -euo pipefail
        deleted=$(${pkgs.sqlite}/bin/sqlite3 /var/lib/wastebin/state.db ".timeout 5000" "DELETE FROM entries WHERE expires IS NOT NULL AND expires <= datetime('now'); SELECT changes();")
        echo "wastebin-purge-expired: purged $deleted expired paste(s)"
      '';
    };
  };
  systemd.timers.wastebin-purge-expired = {
    description = "Daily expired-paste purge timer";
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnCalendar = "*-*-* 03:30:00 UTC";
      Persistent = true;
    };
  };
}
