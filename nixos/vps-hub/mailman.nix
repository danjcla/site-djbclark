# Maynard Chess mailing list on vps-hub (2026-12-20, Daniel-approved architecture):
# Mailman 3 (Postorius + HyperKitty) for maynard-chess@lists.maynardchess.club, migrated from MIT Mailman 2.1.
#
# - Mail: Postfix on public TCP 25 as mail.maynardchess.club, accepting lists.maynardchess.club through
#   Mailman's generated relay_domains/transport_maps (LMTP to Mailman). The apex maynardchess.club keeps
#   Cloudflare Email Routing; nothing here touches it.
# - DKIM: OpenDKIM signs lists.maynardchess.club with selector "lists", RSA 2048, key generated on the host
#   in /var/lib/opendkim/keys (outside the Nix store). Print the DNS TXT with: mailman-dkim-dns
# - STARTTLS: a self-signed certificate generated on the host in /var/lib/postfix-tls. The only ACME setup on
#   vps-hub is ade-nats-cloud's DNS-01 for cloud-nats.fiefd.com, whose Cloudflare token covers fiefd.com, not
#   maynardchess.club, and inbound port 80 is closed, so no ACME certificate is requested here.
# - Web UI: nginx + uwsgi on 127.0.0.1:8088 only (public 443 stays with ade-nats-cloud/nats-server), reached
#   through a remotely managed Cloudflare Tunnel. The tunnel runs from a token in
#   /etc/credstore/cloudflared-mailman-token (root 0600, placed by hand, never in git); until that file
#   exists the unit is skipped by ConditionPathExists and a path unit starts it when the file appears.
# - List privacy (hidden roster, members-only archives) and the MIT settings/members are applied after deploy
#   by ./mailman/mailman-import-mit.py, not declaratively.
{ pkgs, ... }:

let
  listDomain = "lists.maynardchess.club";
  mailHost = "mail.maynardchess.club";
  webPort = 8088;
  dkimSelector = "lists";
  dkimDir = "/var/lib/opendkim/keys";
  milterPort = 8891;
  tlsDir = "/var/lib/postfix-tls";
  tunnelToken = "/etc/credstore/cloudflared-mailman-token";

  dkimDns = pkgs.writeShellApplication {
    name = "mailman-dkim-dns";
    runtimeInputs = [
      pkgs.openssl
      pkgs.coreutils
    ];
    text = ''
      key="${dkimDir}/${dkimSelector}.private"
      if [ ! -r "$key" ]; then
        echo "mailman-dkim-dns: $key not readable (run as root after opendkim has started)" >&2
        exit 1
      fi
      p=$(openssl rsa -in "$key" -pubout -outform DER 2>/dev/null | openssl base64 -A)
      bits=$(openssl rsa -in "$key" -noout -text 2>/dev/null | sed -n 's/.*(\([0-9]*\) bit.*/\1/p' | head -n1)
      echo "# ${dkimSelector}._domainkey.${listDomain} (RSA $bits-bit)"
      echo '${dkimSelector}._domainkey.${listDomain}. IN TXT "v=DKIM1; k=rsa; p='"$p"'"'
      echo "# Cloudflare: type TXT, name ${dkimSelector}._domainkey.lists, content:"
      echo "v=DKIM1; k=rsa; p=$p"
    '';
  };
in
{
  services.postfix = {
    enable = true;
    settings.main = {
      myhostname = mailHost;
      mydomain = "maynardchess.club";
      # Only local system mail is delivered locally; list mail goes to Mailman through relay_domains.
      mydestination = [
        "$myhostname"
        "localhost.$mydomain"
        "localhost"
      ];
      inet_interfaces = "all";
      # Required by the Mailman module (nixpkgs nixos/modules/services/mail/mailman.nix assertions).
      relay_domains = [ "hash:/var/lib/mailman/data/postfix_domains" ];
      transport_maps = [ "hash:/var/lib/mailman/data/postfix_lmtp" ];
      local_recipient_maps = [
        "hash:/var/lib/mailman/data/postfix_lmtp"
        "proxy:unix:passwd.byname"
        "$alias_maps"
      ];
      # Inbound STARTTLS (opportunistic) with the host-generated self-signed certificate.
      smtpd_tls_chain_files = [
        "${tlsDir}/mail.key"
        "${tlsDir}/mail.crt"
      ];
      smtpd_tls_security_level = "may";
      smtpd_tls_loglevel = 1;
      # DKIM signing of outbound and locally generated mail.
      smtpd_milters = [ "inet:127.0.0.1:${toString milterPort}" ];
      non_smtpd_milters = [ "inet:127.0.0.1:${toString milterPort}" ];
      milter_default_action = "accept";
    };
  };

  systemd.services.postfix-tls-cert = {
    description = "Generate the self-signed STARTTLS certificate for ${mailHost}";
    before = [
      "postfix-setup.service"
      "postfix.service"
    ];
    requiredBy = [ "postfix-setup.service" ];
    path = [ pkgs.openssl ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    script = ''
      install -d -m 0750 -o root -g postfix ${tlsDir}
      if [ ! -s ${tlsDir}/mail.key ] || [ ! -s ${tlsDir}/mail.crt ]; then
        umask 027
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
          -subj "/CN=${mailHost}" -addext "subjectAltName=DNS:${mailHost}" \
          -keyout ${tlsDir}/mail.key -out ${tlsDir}/mail.crt
      fi
      chown root:postfix ${tlsDir}/mail.key ${tlsDir}/mail.crt
      chmod 0640 ${tlsDir}/mail.key
      chmod 0644 ${tlsDir}/mail.crt
    '';
  };

  services.opendkim = {
    enable = true;
    selector = dkimSelector;
    domains = "csl:${listDomain}";
    keyPath = dkimDir;
    socket = "inet:${toString milterPort}@127.0.0.1";
    settings = {
      Mode = "s";
      Canonicalization = "relaxed/simple";
      OversignHeaders = "From";
    };
  };

  # OpenDKIM's own preStart generates a 1024-bit key; create a 2048-bit key first so it keeps ours.
  systemd.services.opendkim-key-2048 = {
    description = "Generate the RSA 2048-bit DKIM key for ${listDomain}";
    before = [ "opendkim.service" ];
    requiredBy = [ "opendkim.service" ];
    path = [
      pkgs.opendkim
      pkgs.openssl
    ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
    };
    script = ''
      install -d -m 0700 -o opendkim -g opendkim ${dkimDir}
      if [ ! -s ${dkimDir}/${dkimSelector}.private ]; then
        ( cd ${dkimDir} && umask 077 && opendkim-genkey --bits=2048 -s ${dkimSelector} -d ${listDomain} )
        chown opendkim:opendkim ${dkimDir}/${dkimSelector}.private ${dkimDir}/${dkimSelector}.txt
      fi
    '';
  };

  services.mailman = {
    enable = true;
    siteOwner = "djbclark@gmail.com";
    webHosts = [ listDomain ];
    serve.enable = true;
    hyperkitty.enable = true;
    webSettings = {
      # cloudflared -> loopback nginx is plain HTTP; trust the tunnel's forwarded scheme so Django
      # builds https:// links and accepts the https origin on form posts.
      SECURE_PROXY_SSL_HEADER = [
        "HTTP_X_FORWARDED_PROTO"
        "https"
      ];
      CSRF_TRUSTED_ORIGINS = [ "https://${listDomain}" ];
      ACCOUNT_DEFAULT_HTTP_PROTOCOL = "https";
      DEFAULT_FROM_EMAIL = "noreply@${listDomain}";
    };
  };

  # Loopback only: never bind nginx on public or tailnet addresses (public 443 is ade-nats-cloud).
  services.nginx = {
    defaultListenAddresses = [
      "127.0.0.1"
      "[::1]"
    ];
    defaultHTTPListenPort = webPort;
  };

  systemd.services.cloudflared-mailman = {
    description = "Cloudflare Tunnel for https://${listDomain} -> 127.0.0.1:${toString webPort}";
    after = [
      "network-online.target"
      "nginx.service"
    ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    unitConfig.ConditionPathExists = tunnelToken;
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
  # Start the tunnel as soon as the token file is placed (no reboot needed).
  systemd.paths.cloudflared-mailman = {
    wantedBy = [ "multi-user.target" ];
    pathConfig.PathExists = tunnelToken;
  };

  networking.firewall.allowedTCPPorts = [ 25 ];

  environment.systemPackages = [
    dkimDns
    pkgs.opendkim
  ];
}
