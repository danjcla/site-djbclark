{ config, lib, pkgs, ... }:

let
  cfg = config.services.hermesMigration;
  user = "djbclark";
  home = "/home/${user}";
  isolated = cfg.isolateRuntime;
  runtimeUser = "hermes-runtime";
  runtimeHome = "/var/lib/${runtimeUser}";
  hermesHome = "${if isolated then runtimeHome else home}/.hermes";
  # Include every service that runs code from the fork or writes its auth store.
  # Do not change the PostgreSQL peer identity, other proxies or the shared bus.
  runtimeNames = [
    "gateway" "dashboard" "mcp-bridge" "memory-journal"
    "gateway-fork-invariants" "bot-screen" "xai-oauth-bridge"
  ];
  migration = "/var/lib/hermes-migration";
  rfbDir = "${hermesHome}/bot-desktop";
  runtimeBin = "${migration}/bin";
  postgresData = "/var/lib/litellm-postgres";
  postgresRun = "/run/litellm-postgres";
  postgres = pkgs.postgresql_18;
  signalCli = import ./signal-cli-0_14_11.nix { inherit pkgs; };
  python = pkgs.python314;
  loopback = "127.0.0.1";
  address = cfg.tailnetAddress;
  # Pip-wheel entrypoints under ${runtimeBin} need host libc helpers outside their venv.
  pipWheelLdLibraryPath = lib.makeLibraryPath [
    pkgs.stdenv.cc.cc.lib
    pkgs.zlib
    pkgs.zstd
    pkgs.openssl
  ];
  prismaQueryEngine = "${migration}/prisma-engines/query-engine";
  prismaSchemaEngine = "${migration}/prisma-engines/schema-engine";
  prismaEngineExports = ''
    if [ ! -x ${prismaQueryEngine} ] || [ ! -x ${prismaSchemaEngine} ]; then
      echo 'Staged Prisma engines missing; need executable query-engine and schema-engine under ${migration}/prisma-engines/' >&2
      exit 1
    fi
    export PRISMA_QUERY_ENGINE_BINARY=${prismaQueryEngine}
    export PRISMA_SCHEMA_ENGINE_BINARY=${prismaSchemaEngine}
  '';
  tailscale = config.services.tailscale.package;
  funnel = pkgs.writeShellScriptBin "hermes-funnel" ''
    exec ${python}/bin/python3 ${./hermes-funnel.py} ${tailscale}/bin/tailscale "$@"
  '';

  upgradeHoldCondition = [ "!${migration}/upgrade.hold" ];
  staging = [ "${migration}/staging.ready" ];
  activation = staging ++ [
    "${migration}/cutover.ready"
    "!${migration}/gateway.hold"
    "!${migration}/xai-refresher.hold"
  ];

  botScreenPackages = [
    pkgs.tigervnc
    pkgs.xfce4-session
    pkgs.xfwm4
    pkgs.xfce4-panel
    pkgs.xfdesktop
    pkgs.xfce4-settings
    pkgs.dbus
    pkgs.xauth
    pkgs.xdpyinfo
    pkgs.setxkbmap
    pkgs.xprop
    pkgs.chromium
  ] ++ lib.optional (pkgs ? agent-browser) pkgs.agent-browser;
  runtimePackages = botScreenPackages ++ [
    pkgs.bash
    pkgs.coreutils
    pkgs.curl
    pkgs.findutils
    pkgs.gh # cron 61817e4f5f4f (core-6332-probe-watch) calls it
    pkgs.git
    pkgs.gnugrep
    pkgs.gnused
    pkgs.openssh
    pkgs.plocate
    postgres
    pkgs.ripgrep
    pkgs.rsync
    pkgs.sqlite
    pkgs.gnutar
    pkgs.util-linux
    pkgs.zstd
    python
  ];

  # Provisioned artifacts stay outside the world-readable Nix store. An absent
  # binary or fixture is never replaced with an alternate runtime.
  runtime = name: "${runtimeBin}/${name}";
  app = args: lib.escapeShellArgs args;
  checkProvider = ''
    if ! ${pkgs.jq}/bin/jq -e '.agents.providers.hermes.enabled == false' \
        ${home}/.paseo/config.json >/dev/null 2>&1; then
      echo 'Paseo Hermes provider must be explicitly disabled' >&2
      exit 1
    fi
  '';
  checkIndex = ''
    if ! ${pkgs.plocate}/bin/plocate --database /var/lib/plocate/plocate.db --limit 1 /etc >/dev/null; then
      echo 'The host-local plocate index must be populated before the gateway starts' >&2
      exit 1
    fi
  '';
  # PID 1 connects once per start, including restarts. Never pass the operator's
  # config, index, session bus or general vault access to the agent.
  inputs = {
    provider = checkProvider + "printf ok";
    gateway = checkProvider + checkIndex + "printf ok";
    dashboard = ''
      exec /run/current-system/sw/bin/sudo-secretspec get HERMES_DASHBOARD_BASIC_AUTH_SECRET \
        --reason 'Hermes dashboard startup' </dev/null
    '';
  };
  socketPath = name: "/run/hermes-input-${name}.sock";
  inputSockets = lib.mapAttrs' (name: _: lib.nameValuePair "hermes-input-${name}" {
    socketConfig = {
      ListenStream = socketPath name;
      SocketMode = "0600";
      Accept = true;
      RemoveOnStop = true;
    };
  }) inputs;
  inputServices = lib.mapAttrs' (name: body: lib.nameValuePair "hermes-input-${name}@" {
    serviceConfig = {
      User = user;
      Group = "users";
      ExecStart = pkgs.writeShellScript "hermes-input-${name}" body;
      StandardInput = "socket";
      StandardOutput = "socket";
      StandardError = "null";
      LimitCORE = 0;
      RuntimeMaxSec = 20;
    };
  }) inputs;
  service =
    {
      name, command, conditions ? staging, dependencies ? [ ],
      environment ? { }, configOverrides ? { }, autoStart ? true,
    }:
    let
      private = isolated && builtins.elem name runtimeNames;
      needsState = private || (isolated && builtins.elem name [ "mcp-auth" "xai-oauth-auth" "funnel" ]);
      cutover = builtins.elem "${migration}/cutover.ready" conditions;
      guard = if name == "gateway" then "gateway" else "provider";
      requiredInputs = lib.optionals private (
        lib.optional cutover guard ++ lib.optional (name == "dashboard") "dashboard"
      );
      deps = dependencies ++ map (input: "hermes-input-${input}.socket") requiredInputs;
      start = pkgs.writeShellScript "${name}-start" (
        lib.optionalString (cutover && !private) checkProvider
        + lib.optionalString (cutover && private) ''
          if [[ "$(<"$CREDENTIALS_DIRECTORY/${guard}")" != ok ]]; then
            echo 'Hermes operator preflight failed' >&2
            exit 1
          fi
        ''
        + command
      );
    in
    {
      description = "Hermes migration ${name}";
      wantedBy = lib.optional autoStart "multi-user.target";
      after = [ "network-online.target" ] ++ deps;
      wants = [ "network-online.target" ];
      requires = deps;
      unitConfig.ConditionPathExists = conditions ++ lib.optional needsState "${migration}/isolation.ready";
      path = runtimePackages;
      environment = {
        HOME = if private then runtimeHome else home;
        HERMES_HOME = if private then hermesHome else "${home}/.hermes";
        TZ = "America/New_York";
        SSL_CERT_FILE = "/etc/ssl/certs/ca-certificates.crt";
        LD_LIBRARY_PATH = pipWheelLdLibraryPath;
      } // lib.optionalAttrs (!private) {
        DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/agent-session-bus/bus";
      } // environment;
      serviceConfig = {
        ExecStart = start;
        User = if private then runtimeUser else user;
        Group = if private then runtimeUser else "users";
        UMask = "0077";
        Restart = "on-failure";
        RestartSec = 10;
      } // configOverrides // lib.optionalAttrs private {
        WorkingDirectory = runtimeHome;
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        RestrictSUIDSGID = true;
        ProtectSystem = "strict";
        ProtectHome = "tmpfs";
        # The staged launcher still imports the fork via its old absolute path.
        # In this namespace that path aliases only the private runtime home.
        BindPaths = [ "${runtimeHome}:${home}" ];
        ReadWritePaths = [ runtimeHome ];
        InaccessiblePaths = [ "-/run/agent-session-bus" "-/run/wrappers" ];
        PrivateTmp = true;
        ProtectProc = "invisible";
        LimitCORE = 0;
        LoadCredential = map (input: "${input}:${socketPath input}") requiredInputs;
      };
    };

  # Retrieve named broker entries into the service environment. Values are
  # excluded from argv, unit text, regular files, and journal output.
  dollar = "$";
  broker = key: ''
    ${key}="$(/run/current-system/sw/bin/sudo-secretspec get ${key} --reason 'Hermes runtime ${key}' </dev/null)" || exit 1
    if [ -z "${dollar}${key}" ]; then
      printf '%s\n' 'Broker returned an empty value for ${key}' >&2
      exit 1
    fi
    export ${key}
  '';
  command = argv: "exec ${app argv}";
  brokerCommand = keys: argv: lib.concatMapStrings broker keys + command argv;
  bearerProxy = { name, token, listen, upstream, mcp ? false }:
    let
      caddyfile = pkgs.writeText "${name}.Caddyfile" ''
        {
          admin off
          auto_https off
          persist_config off
        }
        http://:${toString listen} {
          bind ${if mcp then loopback else address}
          @authorized header Authorization "Bearer {${dollar}${token}}"
          handle @authorized {
            ${lib.optionalString mcp ''
              # Tailscale strips the --set-path mount before proxying, so the
              # public /hermes-mcp arrives as / and /hermes-mcp/mcp as /mcp.
              # Direct loopback callers may still send the prefix.
              @bare path / /hermes-mcp
              rewrite @bare /mcp
              @prefixed path /hermes-mcp/*
              uri @prefixed strip_prefix /hermes-mcp
            ''}
            reverse_proxy http://${loopback}:${toString upstream} {
              header_up -Authorization
              ${lib.optionalString mcp ''
                # mcp-proxy answers 421 to the public Funnel Host header.
                header_up Host {upstream_hostport}
              ''}
              flush_interval -1
            }
          }
          handle {
            respond 401
          }
        }
      '';
    in
    broker token + ''
      # Caddy substitutes environment values before parsing. Accept only the
      # bearer-token alphabet and never print the value on failure.
      if ! [[ "${dollar}${token}" =~ ^[A-Za-z0-9._~+/-]+=*$ ]]; then
        printf '%s\n' 'Broker value is not a valid bearer token' >&2
        exit 1
      fi
      exec ${pkgs.caddy}/bin/caddy run --adapter caddyfile --config ${caddyfile}
    '';

  pgHba = pkgs.writeText "litellm-pg_hba.conf" ''
    local all     litellm                 peer map=litellm
    host  litellm litellm 127.0.0.1/32     scram-sha-256
  '';
  pgIdent = pkgs.writeText "litellm-pg_ident.conf" ''
    litellm ${user} litellm
  '';

  casProbe = pkgs.writeText "hermes-s1-cas-proof.py" ''
    import sys
    from pathlib import Path
    from tempfile import TemporaryDirectory

    sys.path.insert(0, "${runtimeBin}")
    from s1_evidence import EvidenceStore, now_iso

    with TemporaryDirectory(prefix="s1-cas-", dir="/run/hermes-s1-cas-proof") as path:
        root = Path(path)
        store = EvidenceStore(db_path=root / "evidence.sqlite3", cas_root=root / "cas")
        try:
            data = b"isolated Hermes service CAS verification\n" * 2048
            event, created = store.put_event(
                producer="hermes-readiness",
                source_uri="local:synthetic",
                source_locator="sample",
                raw=data,
                ts_utc=now_iso(),
            )
            if not created:
                raise RuntimeError("CAS probe did not create its synthetic event")
        finally:
            store.close()
        reopened = EvidenceStore(db_path=root / "evidence.sqlite3", cas_root=root / "cas")
        try:
            if reopened.raw_for(event) != data:
                raise RuntimeError("CAS write and readback did not agree")
        finally:
            reopened.close()
    print("S1 CAS synthetic write and readback passed")
  '';

  botSession = pkgs.writeShellScript "hermes-bot-screen-session" ''
    set -eu
    export DISPLAY=:90 XAUTHORITY=/run/hermes-bot-screen/Xauthority
    touch "$XAUTHORITY"
    chmod 600 "$XAUTHORITY"
    xauth add "$DISPLAY" MIT-MAGIC-COOKIE-1 "$(mcookie)"
    rfb_dir=${rfbDir}
    rfb_socket="$rfb_dir/rfb.sock"
    if [ -L "$rfb_dir" ] || { [ -e "$rfb_dir" ] && [ ! -O "$rfb_dir" ]; }; then
      echo 'Bot Screen requires a service-owned socket directory' >&2
      exit 1
    fi
    install -d -m 0700 "$rfb_dir"
    if [ -L "$rfb_socket" ] || { [ -e "$rfb_socket" ] && [ ! -S "$rfb_socket" ]; }; then
      echo 'Bot Screen RFB path is occupied by a non-socket' >&2
      exit 1
    fi
    Xvnc "$DISPLAY" -auth "$XAUTHORITY" -nolisten tcp -localhost yes -rfbport -1 \
      -rfbunixpath "$rfb_socket" -rfbunixmode 0600 -SecurityTypes None &
    display_pid=$!
    trap 'kill "$display_pid" 2>/dev/null || true' EXIT
    for attempt in $(seq 1 50); do
      xdpyinfo >/dev/null 2>&1 && break
      kill -0 "$display_pid" 2>/dev/null || exit 1
      sleep 0.1
    done
    xdpyinfo >/dev/null
    xfce4-session
  '';
in
{
  options.services.hermesMigration = {
    enable = lib.mkEnableOption "the held vps-hub Hermes migration runtime";
    isolateRuntime = lib.mkEnableOption "an unprivileged Hermes fork and auth-store runtime";
    tailnetAddress = lib.mkOption {
      type = lib.types.str;
      description = "Local Tailscale IPv4 address for dashboard and authenticated xAI ingress.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = builtins.match "100\\.([6][4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.[0-9]{1,3}\\.[0-9]{1,3}" address != null;
        message = "Hermes dashboard and authenticated xAI ingress need a Tailscale IPv4 bind address.";
      }
    ];

    environment.systemPackages = runtimePackages ++ [ pkgs.caddy funnel (lib.hiPrio signalCli) ];
    networking.firewall.interfaces.tailscale0.allowedTCPPorts = [ 9119 14012 ];
    systemd.tmpfiles.rules = [ "d ${migration} 0755 root root - -" ];

    users.groups = lib.optionalAttrs isolated { ${runtimeUser} = { }; };
    users.users = lib.optionalAttrs isolated {
      ${runtimeUser} = {
        isSystemUser = true;
        group = runtimeUser;
        home = runtimeHome;
        createHome = true;
        homeMode = "0700";
      };
    };
    systemd.sockets = lib.optionalAttrs isolated inputSockets;
    systemd.services = lib.optionalAttrs isolated inputServices // {
      hermes-gateway = service {
        name = "gateway";
        command = lib.optionalString (!isolated) checkIndex + ''
          if ! ${pkgs.jq}/bin/jq -e '
            if type == "object" then .jobs else . end
            | arrays
            | all(.[]; if .id == "1ccb235e9d50" or .id == "ac5b83ee2df8" then .enabled == false else true end)
          ' ${hermesHome}/cron/jobs.json >/dev/null; then
            echo 'Hermes cron must leave the journal and fork-invariant jobs with systemd' >&2
            exit 1
          fi
        '' + command [ (runtime "hermes") "gateway" "run" ];
        conditions = activation ++ [ "${hermesHome}/config.yaml" ];
        dependencies = lib.optional (!isolated) "agent-session-bus.service"
          ++ [ "litellm.service" "hermes-bot-screen.service" ];
        environment = {
          DISPLAY = ":90";
          XAUTHORITY = "/run/hermes-bot-screen/Xauthority";
        };
      };
      hermes-dashboard = service {
        name = "dashboard";
        command = (if isolated then ''
          HERMES_DASHBOARD_BASIC_AUTH_SECRET="$(<"$CREDENTIALS_DIRECTORY/dashboard")" || exit 1
          test -n "$HERMES_DASHBOARD_BASIC_AUTH_SECRET" || exit 1
          export HERMES_DASHBOARD_BASIC_AUTH_SECRET
        '' else broker "HERMES_DASHBOARD_BASIC_AUTH_SECRET") + command [
          (runtime "hermes") "dashboard" "--host" address "--port" "9119" "--no-open" "--skip-build"
        ];
        conditions = staging ++ [ "${hermesHome}/config.yaml" ];
        dependencies = [ "tailscaled.service" ];
        environment.HERMES_DASHBOARD_PUBLIC_URL = "http://${address}:9119";
      };
      hermes-mcp-bridge = service {
        name = "mcp-bridge";
        command = command [
          (runtime "mcp-proxy") "--host" loopback "--port" "18790" "--pass-environment"
          "--" (runtime "hermes-mcp-plus")
        ];
        environment.HERMES_BIN = runtime "hermes";
      };
      hermes-mcp-auth = service {
        name = "mcp-auth";
        command = bearerProxy {
          name = "hermes-mcp";
          token = "HERMES_MCP_TOKEN";
          listen = 18791;
          upstream = 18790;
          mcp = true;
        };
        dependencies = [ "hermes-mcp-bridge.service" ];
      };
      xai-oauth-bridge = service {
        name = "xai-oauth-bridge";
        command = command [
          (runtime "hermes-python") (runtime "xai_oauth_bridge.py") "--host" loopback "--port" "14011"
        ];
        conditions = activation ++ [ "${hermesHome}/auth.json" ];
      };
      xai-oauth-auth = service {
        name = "xai-oauth-auth";
        command = bearerProxy {
          name = "xai-oauth";
          token = "XAI_OAUTH_BRIDGE_TOKEN";
          listen = 14012;
          upstream = 14011;
        };
        conditions = activation;
        dependencies = [ "tailscaled.service" "xai-oauth-bridge.service" ];
      };
      signal-cli-hermes = service {
        name = "signal-cli";
        command = ''
          version=$(${signalCli}/bin/signal-cli --version) || exit 1
          if [ "$version" != "signal-cli 0.14.11" ]; then
            echo "Signal daemon requires signal-cli 0.14.11" >&2
            exit 1
          fi
        '' + command [
          "${signalCli}/bin/signal-cli" "--config" "${home}/.local/share/signal-cli"
          "daemon" "--http" "${loopback}:18765"
        ];
        conditions = activation ++ [ "${home}/.local/share/signal-cli/data/accounts.json" ];
      };
      hermes-memory-journal = service {
        name = "memory-journal";
        command = command [
          "${pkgs.util-linux}/bin/flock" "--nonblock" "${hermesHome}/memory-journal-writer.lock"
          (runtime "hermes") "--run-module" "cron.scripts.memory_journal_consumer"
        ];
        conditions = activation;
        dependencies = [ "hermes-gateway.service" ];
        autoStart = false;
        configOverrides = { Type = "oneshot"; Restart = "no"; };
      };
      hermes-gateway-fork-invariants = service {
        name = "gateway-fork-invariants";
        command = command [ (runtime "check-gateway-fork-invariants") ];
        conditions = activation;
        dependencies = [ "hermes-gateway.service" ];
        autoStart = false;
        configOverrides = { Type = "oneshot"; Restart = "no"; };
      };
      litellm-postgres = service {
        name = "litellm-postgres";
        command = ''
          test "$(cat ${postgresData}/PG_VERSION)" = 18 || exit 1
          exec ${postgres}/bin/postgres -D ${postgresData} -h ${loopback} -p 5433 -k ${postgresRun} \
            -c hba_file=${pgHba} -c ident_file=${pgIdent} -c password_encryption=scram-sha-256 \
            -c unix_socket_permissions=0700
        '';
        conditions = staging ++ [ "${postgresData}/PG_VERSION" ];
        configOverrides = {
          StateDirectory = "litellm-postgres";
          StateDirectoryMode = "0700";
          RuntimeDirectory = "litellm-postgres";
          RuntimeDirectoryMode = "0700";
        };
      };
      litellm = service {
        name = "litellm";
        command = lib.concatMapStrings broker [ "LITELLM_MASTER_KEY" "LITELLM_SALT_KEY" "LITELLM_DATABASE_URL" ]
          + ''
            export DATABASE_URL="$LITELLM_DATABASE_URL"
            if GEMINI_API_KEY="$(/run/current-system/sw/bin/sudo-secretspec get GEMINI_API_KEY --reason 'LiteLLM Gemini fallback' </dev/null 2>/dev/null)" && [ -n "$GEMINI_API_KEY" ]; then
              export GEMINI_API_KEY
            else
              unset GEMINI_API_KEY
              printf '%s\n' 'LiteLLM Gemini fallback unavailable: broker did not provide GEMINI_API_KEY' >&2
            fi
          ''
          + prismaEngineExports
          + command [ (runtime "litellm") "--config" "${home}/.litellm/config.yaml" "--host" loopback "--port" "4000" ];
        conditions = staging ++ [
          "${home}/.litellm/config.yaml"
          prismaQueryEngine
          prismaSchemaEngine
        ];
        dependencies = [ "litellm-postgres.service" ];
      };
      basic-memory-mcp = service {
        name = "basic-memory-mcp";
        command = command [
          (runtime "basic-memory") "mcp" "--transport" "streamable-http" "--host" loopback "--port" "18796"
        ];
        conditions = staging ++ [ "${home}/.basic-memory/config.json" ];
      };
      arxiv-mcp = service {
        name = "arxiv-mcp";
        command = command [
          (runtime "arxiv-mcp-server") "--storage-path" "${home}/.local/share/arxiv-papers"
        ];
        environment = { TRANSPORT = "http"; HOST = loopback; PORT = "18800"; };
      };
      paper-search-mcp = service {
        name = "paper-search-mcp";
        command = command [
          (runtime "mcp-proxy") "--host" loopback "--port" "18802" "--pass-environment" "--"
          (runtime "paper-search-mcp")
        ];
      };
      firecrawl-router-open = service {
        name = "firecrawl-router-open";
        command = brokerCommand [ "FIRECRAWL_SELFHOST_API_KEY" ] [
          (runtime "firecrawl-router") "--listen" "${loopback}:18805" "--open" "--"
          (runtime "firecrawl-mcp")
        ];
        environment = {
          HTTP_STREAMABLE_SERVER = "true";
          HOST = loopback;
          PORT = "18804";
          FIRECRAWL_SELFHOST_URL = "https://djbclark-firecrawl.sipb.cloud";
        };
      };
      sipb-llms-proxy = service {
        name = "sipb-llms-proxy";
        # This entrypoint owns the private SIPB client config. The draft's
        # contract fixes the loopback bind and port in its argument vector.
        command = command [ (runtime "sipb-llms-proxy") "--host" loopback "--port" "8890" ];
      };
      hermes-bot-screen = service {
        name = "bot-screen";
        # cua-driver is a staged, reviewed entrypoint (hermes-staging.md). Until it is
        # supplied, stay inactive instead of crash-looping: the failing restarts made
        # switch-to-configuration (and so nixos-upgrade) exit 4. Bot Screen / cua-driver
        # is operator-ruled non-gating for parity (e2868b5).
        conditions = staging ++ [ (runtime "cua-driver") ];
        command = ''
          export PATH=${runtimeBin}:"$PATH"
          for executable in Xvnc xfwm4 xfce4-panel xfdesktop xfsettingsd dbus-run-session \
              xauth xdpyinfo setxkbmap xprop chromium agent-browser cua-driver; do
            command -v "$executable" >/dev/null || { echo "Bot Screen dependency missing: $executable" >&2; exit 1; }
          done
          exec dbus-run-session -- ${botSession}
        '';
        configOverrides = {
          RuntimeDirectory = "hermes-bot-screen";
          RuntimeDirectoryMode = "0700";
        };
      };
      hermes-s1-cas-proof = service {
        name = "s1-cas-proof";
        command = command [ "${python}/bin/python3" "${casProbe}" ];
        conditions = [ ];
        autoStart = false;
        configOverrides = {
          Type = "oneshot";
          Restart = "no";
          RuntimeDirectory = "hermes-s1-cas-proof";
          RuntimeDirectoryMode = "0700";
          PrivateNetwork = true;
          ProtectHome = true;
        };
      };
      hermes-funnel = service {
        name = "funnel";
        command = command [ "${funnel}/bin/hermes-funnel" "reconcile" ];
        conditions = activation ++ [ "${migration}/funnel.ready" ];
        dependencies = [ "tailscaled.service" "hermes-mcp-auth.service" ];
        autoStart = false;
        configOverrides = { Type = "oneshot"; Restart = "no"; };
      };
    } // lib.optionalAttrs config.system.autoUpgrade.enable {
      nixos-upgrade.unitConfig.ConditionPathExists = upgradeHoldCondition;
    };

    systemd.timers = lib.mapAttrs (name: timerConfig: {
      wantedBy = [ "timers.target" ];
      unitConfig.ConditionPathExists = activation ++ lib.optional (name == "hermes-funnel")
        "${migration}/funnel.ready";
      inherit timerConfig;
    }) {
      hermes-memory-journal = { OnActiveSec = "1s"; OnUnitActiveSec = "5min"; };
      hermes-gateway-fork-invariants = { OnActiveSec = "6h"; OnUnitActiveSec = "6h"; };
      hermes-funnel = { OnActiveSec = "1min"; OnUnitActiveSec = "5min"; };
    } // lib.optionalAttrs config.system.autoUpgrade.enable {
      nixos-upgrade.unitConfig.ConditionPathExists = upgradeHoldCondition;
    };
  };
}
