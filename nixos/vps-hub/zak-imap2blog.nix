# Zak DonGia's imap2blog hosting prep on vps-hub (2026-12-21, Daniel-approved non-blocked prep).
#
# - User esekla: key-only SSH login with the ed25519 key Zak sent on 2026-11-29; no wheel/sudo.
#   services.openssh.settings.AllowUsers in ./configuration.nix also lists "esekla".
# - Dovecot 2.4 (nixpkgs 26.05 default; the locked nixpkgs has 2.4.5) with the Maildir settings
#   imap2blog expects: mail_driver = maildir, mail_path = ~/Maildir, mailbox_list_layout = fs,
#   maildir_broken_filename_sizes = yes (Zak's notes for /etc/dovecot/conf.d/10-mail).
#   IMAPS listens on loopback only (127.0.0.1/::1 port 993) and is reached through an SSH tunnel;
#   plaintext IMAP (143) is disabled and TLS is required (Zak, 2026-12-22). The TLS certificate is a
#   long-lived self-signed one for localhost/127.0.0.1/::1, generated once on the host by
#   zak-dovecot-imaps-cert.service, because clients connect to 127.0.0.1 through the tunnel.
#   No public or tailnet IMAP/IMAPS port is opened and the firewall is untouched: maynardchess.club
#   DNS is not pointed here, and whether the pipeline needs SMTP (and so mail DNS) is still open.
#   No SMTP/Postfix here (the Mailman branch adds Postfix on TCP 25 separately).
#   Login uses system users through PAM (services.dovecot2.enablePAM). esekla has no password, so IMAP
#   login stays impossible until a password is set for esekla by hand after deploy.
# - Build tools for esekla's instamp/zakmake flow: boost (boost_program_options), gcc, gnumake,
#   pkg-config, git and git-tools (git-restore-mtime), in a per-user profile /etc/profiles/per-user/esekla, not system-wide.
#   Boost headers (boost.dev) and libraries (boost.out) are found without -I/-L through CPATH and
#   LIBRARY_PATH set for esekla only in environment.shellInit.
# - Static web targets: loopback-only nginx on 127.0.0.1:8088, the same listener the Mailman branch
#   uses (nixos/vps-hub/mailman.nix); the listen settings use lib.mkDefault so both branches merge.
#   Placeholder pages are served from /srv/maynardchess/dev (dev.maynardchess.club) and
#   /srv/maynardchess/prod (maynardchess.club and www.maynardchess.club, placeholder names until the
#   production name is settled). Reach them with ssh -L 8088:127.0.0.1:8088. No DNS change and no
#   Cloudflare Tunnel hostname is added here.
# - instamp.cpp is not in git (Zak's own source, license not stated); copy it after deploy:
#     scp /workspace/zak-hosting/instamp.cpp esekla@vps-hub:instamp.cpp
# Not deployed while /var/lib/hermes-migration/upgrade.hold is set.
{
  config,
  pkgs,
  lib,
  ...
}:

let
  imapsCertDir = "/var/lib/zak-dovecot-imaps";
  webRoot = "/srv/maynardchess";
  webPort = 8088;
  prodWebPort = 8089;
  devHost = "dev.maynardchess.club";
  prodHosts = [
    "maynardchess.club"
    "www.maynardchess.club"
  ];

  placeholder =
    name:
    pkgs.writeText "maynardchess-${name}-index.html" ''
      <!doctype html>
      <html lang="en">
      <head><meta charset="utf-8"><title>Maynard Chess (${name})</title></head>
      <body><h1>Maynard Chess (${name})</h1><p>Placeholder for the imap2blog site.</p></body>
      </html>
    '';

  staticHost = root: {
    root = "${webRoot}/${root}";
    locations."/".tryFiles = "$uri $uri/ =404";
  };

  # Old MediaWiki URLs (/wiki/..., /w/index.php?title=..., /index.php?title=...)
  # redirect to the matching imap2blog page; anything else under them goes home.
  wikiRedirects = ''
    location = /wiki { return 301 /; }
    location = /wiki/ { return 301 /; }
    location = /wiki/Main_Page { return 301 /; }
    location = /wiki/Maynard-area_Chess_Club { return 301 /; }
    location = /wiki/Maynard-area_Chess_Club/ { return 301 /; }
    location = /wiki/Maynard-area_Chess_Club/Accounting { return 301 /1798560480_Accounting_history_g1_180008.html; }
    location = /wiki/Maynard-area_Chess_Club/Clocks_HOWTO { return 301 /1767020580_Chess_clocks_HOWTO_g2_200004.html; }
    location = /wiki/Maynard-area_Chess_Club/Donate { return 301 /1767020640_Donations_g1_200005.html; }
    location = /wiki/Maynard-area_Chess_Club/KidsChess5x6 { return 301 /1798560360_Chess_variants_for_kids_g1_180006.html; }
    location = /wiki/Maynard-area_Chess_Club/Organizing_Notes { return 301 /1798560420_Organizing_notes_g1_180007.html; }
    location = /wiki/Area { return 301 /1798560540_Area_g1_180009.html; }
    location = /wiki/Category:Area { return 301 /1798560540_Area_g1_180009.html; }
    location ^~ /wiki/Area/ { return 301 /1798560540_Area_g1_180009.html; }
    location = /wiki/File:KidsChess5x6.pdf { return 301 /media/KidsChess5x6.pdf; }
    location = /wiki/File:Chess_Club_Donations_Begging.jpg { return 301 /media/Chess_Club_Donations_Begging.jpg; }
    location = /wiki/File:Avery5520_Return_Address_Labels.pdf { return 301 /media/Avery5520_Return_Address_Labels.pdf; }
    location = /wiki/File:Avery5520_Area_Community_B-Board_Requests.pdf { return 301 /media/Avery5520_Area_Community_B-Board_Requests.pdf; }
    location ^~ /wiki/ { return 301 /; }
    location ~ ^/(w/)?index\.php$ {
      if ($arg_title = "") { return 301 /; }
      rewrite ^ /wiki/$arg_title? permanent;
    }
  '';

  prodHost = staticHost "prod" // {
    extraConfig = wikiRedirects;
  };

  # Per-user build tools: only esekla's login profile gets them.
  eseklaTools = pkgs.buildEnv {
    name = "esekla-build-tools";
    paths = [
      pkgs.boost.dev
      pkgs.boost.out # libboost_program_options.so, which boost.dev does not carry
      pkgs.gcc
      pkgs.gnumake
      pkgs.pkg-config
      pkgs.git
      pkgs.git-tools # git-restore-mtime, which Zak's build uses for source mtimes (Zak, 2026-12-28)
    ];
    pathsToLink = [
      "/bin"
      "/include"
      "/lib"
      "/share/pkgconfig"
    ];
  };
in
{
  users.users.esekla = {
    isNormalUser = true;
    createHome = true;
    description = "Zak DonGia (Maynard Chess imap2blog)";
    openssh.authorizedKeys.keys = [
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH+DMxBk8Q2dx7dSG/NaxFgbfzpt6QDlbeYc/7uL+cxm 3375034+Esekla@users.noreply.github.com"
    ];
  };

  systemd.tmpfiles.rules = [
    "d /etc/profiles/per-user 0755 root root -"
    "L+ /etc/profiles/per-user/esekla - - - - ${eseklaTools}"
    # Static site dirs owned by esekla; placeholder pages only when missing, so esekla's later edits stay.
    "d ${webRoot} 0755 esekla users -"
    "d ${webRoot}/dev 0755 esekla users -"
    "d ${webRoot}/prod 0755 esekla users -"
    "C ${webRoot}/dev/index.html 0644 esekla users - ${placeholder "dev"}"
    "C ${webRoot}/prod/index.html 0644 esekla users - ${placeholder "prod"}"
  ];

  # NixOS does not source /etc/profile.d, so this goes into /etc/profile and /etc/zshenv, which login shells read. Only esekla gets these. gcc reads CPATH for headers and LIBRARY_PATH for libraries, so plain "g++ x.cpp -lboost_program_options"
  # finds the Boost headers and library, and the binary runs without LD_LIBRARY_PATH.
  environment.shellInit = ''
    if [ "$(id -un)" = esekla ] && [ -d /etc/profiles/per-user/esekla/include ]; then
      export CPATH="/etc/profiles/per-user/esekla/include''${CPATH:+:$CPATH}"
      # LIBRARY_PATH, not NIX_LDFLAGS: this gcc wrapper only reads NIX_LDFLAGS when it is built
      # for a cross role. gcc honours LIBRARY_PATH, and the ld wrapper records it in RUNPATH.
      export LIBRARY_PATH="/etc/profiles/per-user/esekla/lib''${LIBRARY_PATH:+:$LIBRARY_PATH}"
      export PKG_CONFIG_PATH="/etc/profiles/per-user/esekla/lib/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    fi
  '';

  services.dovecot2 = {
    enable = true;
    enablePAM = true;
    settings = {
      # Required explicitly by the NixOS Dovecot 2.4 module.
      dovecot_config_version = "2.4.5";
      dovecot_storage_version = "2.4.5";
      protocols.imap = true;
      # Loopback only; IMAP clients connect through an SSH tunnel.
      listen = [
        "127.0.0.1"
        "::1"
      ];
      # Zak's Maildir settings for imap2blog.
      mail_driver = "maildir";
      mail_path = "~/Maildir";
      mailbox_list_layout = "fs";
      maildir_broken_filename_sizes = true;
      # Encrypted IMAP only (Zak, 2026-12-22): TLS required, IMAPS on 993, plaintext 143 off.
      ssl = "required";
      ssl_server_cert_file = "${imapsCertDir}/cert.pem";
      ssl_server_key_file = "${imapsCertDir}/key.pem";
      # Passwords only travel inside TLS now.
      auth_allow_cleartext = false;
      service = [
        {
          _section.name = "imap-login";
          "inet_listener imap".port = 0;
          "inet_listener imaps" = {
            port = 993;
            ssl = true;
          };
        }
      ];
    };
  };

  # Self-signed IMAPS certificate, created once and kept across rebuilds so Zak's Thunderbird
  # exception stays valid. Root-only directory; Dovecot reads the key as root at startup.
  systemd.services.zak-dovecot-imaps-cert = {
    description = "Generate the self-signed Dovecot IMAPS certificate for localhost (once)";
    wantedBy = [ "multi-user.target" ];
    before = [ "dovecot.service" ];
    requiredBy = [ "dovecot.service" ];
    path = [ pkgs.openssl ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      UMask = "0077";
    };
    script = ''
      dir=${imapsCertDir}
      install -d -m 0700 -o root -g root "$dir"
      if [ ! -s "$dir/cert.pem" ] || [ ! -s "$dir/key.pem" ]; then
        openssl req -x509 -newkey rsa:4096 -sha256 -nodes -days 3650 \
          -subj "/CN=localhost" \
          -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1" \
          -addext "basicConstraints=critical,CA:FALSE" \
          -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
          -addext "extendedKeyUsage=serverAuth" \
          -keyout "$dir/key.pem.new" -out "$dir/cert.pem.new"
        chmod 0600 "$dir/key.pem.new"
        chmod 0644 "$dir/cert.pem.new"
        mv "$dir/key.pem.new" "$dir/key.pem"
        mv "$dir/cert.pem.new" "$dir/cert.pem"
      fi
    '';
  };

  # Loopback only, same listener as the Mailman branch (lib.mkDefault so the two merge cleanly).
  services.nginx = {
    enable = true;
    defaultListenAddresses = lib.mkDefault [
      "127.0.0.1"
      "[::1]"
    ];
    defaultHTTPListenPort = lib.mkDefault webPort;
    virtualHosts = {
      ${devHost} = staticHost "dev";
    }
    // lib.genAttrs prodHosts (_: prodHost)
    // {
      # Bare loopback URLs (no Host header, no /etc/hosts): 127.0.0.1:8088 is the dev site and
      # 127.0.0.1:8089 the prod site, each the default server on its port. The Host-based names
      # above stay on 8088 for a later public subdomain or tunnel.
      "maynardchess-dev-loopback" = staticHost "dev" // {
        default = true;
      };
      "maynardchess-prod-loopback" = prodHost // {
        default = true;
        listen = [
          {
            addr = "127.0.0.1";
            port = prodWebPort;
          }
          {
            addr = "[::1]";
            port = prodWebPort;
          }
        ];
      };
    };
  };

  # Tailnet-only HTTPS preview of the club dev site. Separate port; never funnel it.
  systemd.services.maynardchess-dev-tailscale-serve = {
    description = "Serve the Maynard Chess dev site on the tailnet over HTTPS 22443";
    wantedBy = [ "multi-user.target" ];
    after = [ "tailscaled.service" "nginx.service" ];
    bindsTo = [ "tailscaled.service" ];
    wants = [ "nginx.service" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStartPre = "${pkgs.coreutils}/bin/timeout 120 ${pkgs.bash}/bin/sh -c 'until ${config.services.tailscale.package}/bin/tailscale status >/dev/null 2>&1; do sleep 1; done'";
      ExecStart = "${pkgs.bash}/bin/sh -c 'for i in 1 2 3 4 5 6; do ${config.services.tailscale.package}/bin/tailscale serve --bg --https=22443 http://127.0.0.1:8088 && exit 0; sleep $$i; done; exit 1'";
      ExecStop = "${pkgs.bash}/bin/sh -c 'for i in 1 2 3 4 5 6; do ${config.services.tailscale.package}/bin/tailscale serve --https=22443 off && exit 0; sleep $$i; done; exit 1'";
    };
  };

  # Zak edits and publishes the live club site himself (Daniel approved, 2026-12-29).
  # - The club page emails (/home/djbclark/Maildir/Publish) are bind-mounted at
  #   /home/esekla/club-pages, so esekla reaches them without access to djbclark's home (0700).
  #   Group "users" (only djbclark and esekla) gets read/write there.
  # - `preview` and `publish` run the fixed root-owned scripts in /etc/maynardchess through sudo,
  #   which esekla may use only for those two scripts, with no arguments and no password.
  #   (A setuid wrapper was tried first, but bash drops root privileges when it runs a script.)
  fileSystems."/home/esekla/club-pages" = {
    device = "/home/djbclark/Maildir/Publish";
    fsType = "none";
    options = [ "bind" ];
  };

  environment.etc = {
    "maynardchess/club-lib.sh" = {
      source = ./maynardchess-club/club-lib.sh;
      mode = "0644";
    };
    "maynardchess/club-backup.sh" = {
      source = ./maynardchess-club/club-backup.sh;
      mode = "0755";
    };
    "maynardchess/preview" = {
      source = ./maynardchess-club/preview;
      mode = "0755";
    };
    "maynardchess/publish" = {
      source = ./maynardchess-club/publish;
      mode = "0755";
    };
  };

  security.sudo.extraRules = [
    {
      users = [ "esekla" "djbclark" ];
      runAs = "root";
      commands = [
        { command = "/etc/maynardchess/preview \"\""; options = [ "NOPASSWD" ]; }
        { command = "/etc/maynardchess/publish \"\""; options = [ "NOPASSWD" ]; }
      ];
    }
  ];

  environment.systemPackages = [
    (pkgs.writeShellScriptBin "preview" ''
      exec /run/wrappers/bin/sudo -n /etc/maynardchess/preview
    '')
    (pkgs.writeShellScriptBin "publish" ''
      exec /run/wrappers/bin/sudo -n /etc/maynardchess/publish
    '')
  ];
}
