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

  defaultPostgresqlConf = pkgs.writeText "vote-sso-postgresql.conf" ''
    # Patroni-ready PostgreSQL 16 settings for the single node on vps-hub.
    listen_addresses = '*'
    data_directory = '/var/lib/postgresql/data'

    # --- replication prerequisites (Patroni) ---
    wal_level = replica
    max_wal_senders = 10
    max_replication_slots = 10
    wal_keep_size = 1GB
    hot_standby = on
    wal_log_hints = on
    max_slot_wal_keep_size = 4GB

    # --- durability: ACID ---
    fsync = on
    synchronous_commit = on
    full_page_writes = on

    # --- sizing for vps-hub (24 GB RAM shared) ---
    shared_buffers = 512MB
    effective_cache_size = 1536MB
    work_mem = 8MB
    maintenance_work_mem = 128MB
    max_connections = 200
  '';

  defaultPgHbaExtraConf = pkgs.writeText "vote-sso-pg_hba.patroni-ready.conf" ''
    # Appended to pg_hba.conf by postgres/init/00-hba.sh on first start.
    # Local/container network access
    host    all             all             10.0.0.0/8              scram-sha-256
    host    all             all             172.16.0.0/12           scram-sha-256
    # Future Patroni peers (fill in the tailnet or private IPs of nodes 2 and 3)
    # host    replication     replicator      <node2-ip>/32           scram-sha-256
    # host    replication     replicator      <node3-ip>/32           scram-sha-256
  '';

  defaultInitHbaSh = pkgs.writeText "vote-sso-00-hba.sh" ''
    #!/bin/sh
    set -eu
    cat /etc/postgresql/pg_hba.conf.extra >> "$PGDATA/pg_hba.conf"
  '';

  defaultInitDatabasesSh = pkgs.writeText "vote-sso-01-databases.sh" ''
    #!/bin/sh
    # Creates one role + database per app, plus the future replication role.
    set -eu
    psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
      -v ak="$AUTHENTIK_DB_PASSWORD" -v fi="$FIDER_FI_DB_PASSWORD" \
      -v fd="$FIDER_FIEFD_DB_PASSWORD" -v cw="$CHATWOOT_DB_PASSWORD" -v rp="$REPLICATOR_PASSWORD" <<'SQL'
    CREATE ROLE authentik   LOGIN PASSWORD :'ak';
    CREATE ROLE fider_fi    LOGIN PASSWORD :'fi';
    CREATE ROLE fider_fiefd LOGIN PASSWORD :'fd';
    CREATE ROLE chatwoot    LOGIN PASSWORD :'cw';
    CREATE ROLE replicator  LOGIN REPLICATION PASSWORD :'rp';
    CREATE DATABASE authentik   OWNER authentik;
    CREATE DATABASE fider_fi    OWNER fider_fi;
    CREATE DATABASE fider_fiefd OWNER fider_fiefd;
    CREATE DATABASE chatwoot    OWNER chatwoot;
    SQL
    for db in chatwoot; do
      psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$db" -c "CREATE EXTENSION IF NOT EXISTS vector; CREATE EXTENSION IF NOT EXISTS pg_trgm; CREATE EXTENSION IF NOT EXISTS pgcrypto; CREATE EXTENSION IF NOT EXISTS pg_stat_statements;"
    done
  '';
in
{
  systemd.tmpfiles.rules = [
    "d ${dataDir} 0750 root root -"
    "d ${dataDir}/postgres 0700 999 999 -"
    "d ${dataDir}/authentik 0755 root root -"
    "d ${dataDir}/authentik/data 0755 1000 1000 -"
    "d ${dataDir}/authentik/data/media 0755 1000 1000 -"
    "d ${dataDir}/authentik/templates 0755 1000 1000 -"
    "d ${dataDir}/authentik/blueprints 0755 root root -"
    "d ${dataDir}/chatwoot-storage 0755 root root -"
    "d ${dataDir}/chatwoot-redis 0755 root root -"
    "d ${dataDir}/config 0755 root root -"
    "d ${dataDir}/config/init 0755 root root -"
    # Seed PostgreSQL config and first-boot init scripts only when missing so host edits stay intact.
    "C ${dataDir}/config/postgresql.conf 0644 root root - ${defaultPostgresqlConf}"
    "C ${dataDir}/config/pg_hba.patroni-ready.conf 0644 root root - ${defaultPgHbaExtraConf}"
    "C ${dataDir}/config/init/00-hba.sh 0755 root root - ${defaultInitHbaSh}"
    "C ${dataDir}/config/init/01-databases.sh 0755 root root - ${defaultInitDatabasesSh}"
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
          "${dataDir}/authentik/data:/data"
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
          "${dataDir}/authentik/data:/data"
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
          # Fider v0.42.0 passes EMAIL_NOREPLY raw to SMTP MAIL FROM (smtp.go:103,146),
          # so this must be a bare addr-spec with no display name or angle brackets.
          EMAIL_NOREPLY = "noreply@freedomincluded.org";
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
          # Bare addr-spec required by Fider SMTP MAIL FROM; uses freedomincluded.org
          # because fiefd.com is not yet a verified domain in Resend.
          EMAIL_NOREPLY = "noreply@freedomincluded.org";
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
      restartIfChanged = true;
      # Restart after systemd reloads so the credential path unit cannot start the old unit.
      stopIfChanged = false;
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
