# Freedom Included vote sites, distributed-ready SSO, and chat stack on vps-hub (2026-12-23):
# - auth.freedomincluded.org -> authentik 2026.11.1 (127.0.0.1:9000)
# - vote.freedomincluded.org -> Fider v0.42.0 (127.0.0.1:3001)
# - vote.fiefd.com           -> Fider v0.42.0 (127.0.0.1:3002)
# - chat.freedomincluded.org -> Chatwoot v4.21.0 (127.0.0.1:3000)
# - Shared PostgreSQL 16 + pgvector (Patroni-ready, aliased as "db" on vote-sso-net)
# - Public HTTPS via dedicated Cloudflare Tunnel (vps-hub-vote-sso)
#
# Secrets live under /etc/credstore/vote-sso/*.env and /etc/credstore/cloudflared-vote-sso-token
# (root 0600/0400, never in git).
{
  pkgs,
  ...
}:

let
  netName = "vote-sso-net";
  credDir = "/etc/credstore/vote-sso";
  dataDir = "/var/lib/vote-sso";
  tunnelToken = "/etc/credstore/cloudflared-vote-sso-token";
in
{
  systemd.tmpfiles.rules = [
    "d ${dataDir} 0750 root root -"
    "d ${dataDir}/postgres 0700 999 999 -"
    "d ${dataDir}/authentik 0755 root root -"
    "d ${dataDir}/authentik/media 0755 1000 1000 -"
    "d ${dataDir}/authentik/templates 0755 1000 1000 -"
    "d ${dataDir}/authentik/blueprints 0755 root root -"
    "d ${dataDir}/chatwoot-storage 0755 root root -"
    "d ${dataDir}/chatwoot-redis 0755 root root -"
    "d ${dataDir}/config 0755 root root -"
    "d ${dataDir}/config/init 0755 root root -"
  ];

  systemd.services.podman-network-vote-sso = {
    description = "Create Podman network ${netName} for Freedom Included vote/SSO/chat stack";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${pkgs.bash}/bin/bash -c '${pkgs.podman}/bin/podman network exists ${netName} || ${pkgs.podman}/bin/podman network create ${netName}'";
    };
  };

  virtualisation.oci-containers = {
    backend = "podman";

    containers = {
      vs-postgres = {
        image = "docker.io/pgvector/pgvector:0.8.7-pg16";
        ports = [ "127.0.0.1:5432:5432" ];
        volumes = [
          "${dataDir}/postgres:/var/lib/postgresql/data"
          "${dataDir}/config/postgresql.conf:/etc/postgresql/postgresql.conf:ro"
          "${dataDir}/config/pg_hba.patroni-ready.conf:/etc/postgresql/pg_hba.conf.extra:ro"
          "${dataDir}/config/init:/docker-entrypoint-initdb.d:ro"
        ];
        environmentFiles = [ "${credDir}/postgres.env" ];
        cmd = [
          "postgres"
          "-c"
          "config_file=/etc/postgresql/postgresql.conf"
        ];
        extraOptions = [
          "--network=${netName}"
          "--network-alias=db"
          "--memory=2g"
          "--shm-size=256m"
        ];
      };

      vs-authentik-server = {
        image = "ghcr.io/goauthentik/server:2026.11.1";
        cmd = [ "server" ];
        ports = [ "127.0.0.1:9000:9000" ];
        volumes = [
          "${dataDir}/authentik/media:/media"
          "${dataDir}/authentik/templates:/templates"
          "${dataDir}/authentik/blueprints:/blueprints/custom:ro"
        ];
        environmentFiles = [ "${credDir}/authentik.env" ];
        environment = {
          AUTHENTIK_POSTGRESQL__HOST = "db";
          AUTHENTIK_POSTGRESQL__NAME = "authentik";
          AUTHENTIK_POSTGRESQL__USER = "authentik";
          AUTHENTIK_POSTGRESQL__CONN_MAX_AGE = "0";
          AUTHENTIK_POSTGRESQL__CONN_HEALTH_CHECKS = "true";
          AUTHENTIK_ERROR_REPORTING__ENABLED = "false";
        };
        dependsOn = [ "vs-postgres" ];
        extraOptions = [
          "--network=${netName}"
          "--memory=1g"
        ];
      };

      vs-authentik-worker = {
        image = "ghcr.io/goauthentik/server:2026.11.1";
        cmd = [ "worker" ];
        user = "root";
        volumes = [
          "${dataDir}/authentik/media:/media"
          "${dataDir}/authentik/templates:/templates"
          "${dataDir}/authentik/blueprints:/blueprints/custom:ro"
        ];
        environmentFiles = [ "${credDir}/authentik.env" ];
        environment = {
          AUTHENTIK_POSTGRESQL__HOST = "db";
          AUTHENTIK_POSTGRESQL__NAME = "authentik";
          AUTHENTIK_POSTGRESQL__USER = "authentik";
          AUTHENTIK_POSTGRESQL__CONN_MAX_AGE = "0";
          AUTHENTIK_POSTGRESQL__CONN_HEALTH_CHECKS = "true";
          AUTHENTIK_ERROR_REPORTING__ENABLED = "false";
        };
        dependsOn = [ "vs-postgres" ];
        extraOptions = [
          "--network=${netName}"
          "--memory=1g"
        ];
      };

      vs-fider-fi = {
        image = "docker.io/getfider/fider:v0.42.0";
        ports = [ "127.0.0.1:3001:3000" ];
        environmentFiles = [ "${credDir}/fider-fi.env" ];
        environment = {
          HOST_MODE = "single";
          BASE_URL = "https://vote.freedomincluded.org";
          EMAIL_NOREPLY = "Freedom Included <noreply@freedomincluded.org>";
          EMAIL_SMTP_HOST = "smtp.resend.com";
          EMAIL_SMTP_PORT = "587";
          EMAIL_SMTP_USERNAME = "resend";
          EMAIL_SMTP_ENABLE_STARTTLS = "true";
        };
        dependsOn = [ "vs-postgres" ];
        extraOptions = [
          "--network=${netName}"
          "--memory=384m"
        ];
      };

      vs-fider-fiefd = {
        image = "docker.io/getfider/fider:v0.42.0";
        ports = [ "127.0.0.1:3002:3000" ];
        environmentFiles = [ "${credDir}/fider-fiefd.env" ];
        environment = {
          HOST_MODE = "single";
          BASE_URL = "https://vote.fiefd.com";
          EMAIL_NOREPLY = "fiefd <noreply@freedomincluded.org>";
          EMAIL_SMTP_HOST = "smtp.resend.com";
          EMAIL_SMTP_PORT = "587";
          EMAIL_SMTP_USERNAME = "resend";
          EMAIL_SMTP_ENABLE_STARTTLS = "true";
        };
        dependsOn = [ "vs-postgres" ];
        extraOptions = [
          "--network=${netName}"
          "--memory=384m"
        ];
      };

      vs-chatwoot-redis = {
        image = "docker.io/valkey/valkey:9.2.2-alpine";
        volumes = [ "${dataDir}/chatwoot-redis:/data" ];
        environmentFiles = [ "${credDir}/chatwoot-redis.env" ];
        cmd = [
          "sh"
          "-c"
          "valkey-server --requirepass \"$CHATWOOT_REDIS_PASSWORD\" --appendonly yes"
        ];
        extraOptions = [
          "--network=${netName}"
          "--network-alias=chatwoot-redis"
          "--memory=256m"
        ];
      };

      vs-chatwoot-rails = {
        image = "docker.io/chatwoot/chatwoot:v4.21.0";
        ports = [ "127.0.0.1:3000:3000" ];
        volumes = [ "${dataDir}/chatwoot-storage:/app/storage" ];
        environmentFiles = [ "${credDir}/chatwoot.env" ];
        environment = {
          NODE_ENV = "production";
          RAILS_ENV = "production";
          INSTALLATION_ENV = "docker";
        };
        entrypoint = "docker/entrypoints/rails.sh";
        cmd = [
          "bundle"
          "exec"
          "rails"
          "s"
          "-p"
          "3000"
          "-b"
          "0.0.0.0"
        ];
        dependsOn = [
          "vs-postgres"
          "vs-chatwoot-redis"
        ];
        extraOptions = [
          "--network=${netName}"
          "--memory=1536m"
        ];
      };

      vs-chatwoot-sidekiq = {
        image = "docker.io/chatwoot/chatwoot:v4.21.0";
        volumes = [ "${dataDir}/chatwoot-storage:/app/storage" ];
        environmentFiles = [ "${credDir}/chatwoot.env" ];
        environment = {
          NODE_ENV = "production";
          RAILS_ENV = "production";
          INSTALLATION_ENV = "docker";
        };
        cmd = [
          "bundle"
          "exec"
          "sidekiq"
          "-C"
          "config/sidekiq.yml"
        ];
        dependsOn = [
          "vs-postgres"
          "vs-chatwoot-redis"
        ];
        extraOptions = [
          "--network=${netName}"
          "--memory=1g"
        ];
      };
    };
  };

  systemd.services = {
    podman-vs-postgres = {
      after = [ "podman-network-vote-sso.service" ];
      requires = [ "podman-network-vote-sso.service" ];
      unitConfig.ConditionPathExists = "${credDir}/postgres.env";
    };
    podman-vs-authentik-server = {
      after = [ "podman-network-vote-sso.service" ];
      requires = [ "podman-network-vote-sso.service" ];
      unitConfig.ConditionPathExists = "${credDir}/authentik.env";
    };
    podman-vs-authentik-worker = {
      after = [ "podman-network-vote-sso.service" ];
      requires = [ "podman-network-vote-sso.service" ];
      unitConfig.ConditionPathExists = "${credDir}/authentik.env";
    };
    podman-vs-fider-fi = {
      after = [ "podman-network-vote-sso.service" ];
      requires = [ "podman-network-vote-sso.service" ];
      unitConfig.ConditionPathExists = "${credDir}/fider-fi.env";
    };
    podman-vs-fider-fiefd = {
      after = [ "podman-network-vote-sso.service" ];
      requires = [ "podman-network-vote-sso.service" ];
      unitConfig.ConditionPathExists = "${credDir}/fider-fiefd.env";
    };
    podman-vs-chatwoot-redis = {
      after = [ "podman-network-vote-sso.service" ];
      requires = [ "podman-network-vote-sso.service" ];
      unitConfig.ConditionPathExists = "${credDir}/chatwoot-redis.env";
    };
    podman-vs-chatwoot-rails = {
      after = [ "podman-network-vote-sso.service" ];
      requires = [ "podman-network-vote-sso.service" ];
      unitConfig.ConditionPathExists = "${credDir}/chatwoot.env";
    };
    podman-vs-chatwoot-sidekiq = {
      after = [ "podman-network-vote-sso.service" ];
      requires = [ "podman-network-vote-sso.service" ];
      unitConfig.ConditionPathExists = "${credDir}/chatwoot.env";
    };

    cloudflared-vote-sso = {
      description = "Cloudflare Tunnel for auth/vote/chat.freedomincluded.org and vote.fiefd.com";
      after = [
        "network-online.target"
        "podman-vs-authentik-server.service"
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
  };

  systemd.paths.cloudflared-vote-sso = {
    wantedBy = [ "multi-user.target" ];
    pathConfig.PathExists = tunnelToken;
  };
}
