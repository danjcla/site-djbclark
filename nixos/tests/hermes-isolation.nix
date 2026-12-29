{ pkgs }:
let
  # Stand in for the two launchers. Test the actual service mount namespace,
  # credentials and privileges before reporting readiness.
  probe = pkgs.writeShellScript "hermes-isolation-probe" ''
    set -eu
    test "$(id -un)" = hermes-runtime
    test "$(id -Gn)" = hermes-runtime
    test "$HOME" = /var/lib/hermes-runtime
    test "$HERMES_HOME" = "$HOME/.hermes"
    test "$HOME" -ef /home/djbclark
    test ! -e /home/djbclark/.paseo
    test ! -e /run/agent-session-bus/bus
    test ! -e /run/wrappers/bin/sudo
    test -z "''${DBUS_SESSION_BUS_ADDRESS-}"
    grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
    grep -Eq '^CapBnd:[[:space:]]+0+$' /proc/self/status
    case "$1" in
      dashboard) test "$HERMES_DASHBOARD_BASIC_AUTH_SECRET" = synthetic ;;
      gateway|--host) test -z "''${HERMES_DASHBOARD_BASIC_AUTH_SECRET-}" ;;
      *) exit 1 ;;
    esac
    touch "$HOME/$1.ready"
    exec sleep infinity
  '';
  broker = pkgs.writeShellScriptBin "sudo-secretspec" ''
    test "$1" = get && test "$2" = HERMES_DASHBOARD_BASIC_AUTH_SECRET || exit 1
    test ! -e /run/deny-dashboard || exit 1
    printf '%s\n' synthetic
  '';
in
pkgs.testers.runNixOSTest {
  name = "hermes-isolation";
  nodes.machine = { lib, ... }: {
    imports = [ ../vps-hub/hermes.nix ];
    services.hermesMigration = {
      enable = true;
      isolateRuntime = true;
      tailnetAddress = "100.64.0.10";
    };
    users.users.djbclark.isNormalUser = true;
    environment.systemPackages = [ broker ];
    # The dashboard fixture has no network listener. Keep its real dependency
    # graph without attempting a Tailscale login inside the VM.
    systemd.services.tailscaled.serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${pkgs.coreutils}/bin/true";
    };
    systemd.services.hermes-gateway.serviceConfig.Restart = lib.mkForce "no";
    systemd.services.hermes-dashboard.serviceConfig.Restart = lib.mkForce "no";
  };
  testScript = ''
    machine.wait_for_unit("multi-user.target")
    root = "/var/lib/hermes-migration"
    home = "/var/lib/hermes-runtime"
    provider = "/home/djbclark/.paseo/config.json"
    machine.succeed(f"mkdir -p {root}/bin /run/agent-session-bus /home/djbclark/.paseo /var/lib/plocate")
    machine.succeed("touch /run/agent-session-bus/bus")
    machine.succeed(f"install -d -o hermes-runtime -m 700 {home}/.hermes/cron {home}/.hermes")
    machine.succeed(f"touch {home}/.hermes/config.yaml; echo '[]' > {home}/.hermes/cron/jobs.json")
    machine.succeed("echo /etc/passwd > /tmp/files; plocate-build -p /tmp/files /var/lib/plocate/plocate.db; chmod 644 /var/lib/plocate/plocate.db")
    for name in ("hermes", "mcp-proxy"):
        machine.succeed(f"ln -s ${probe} {root}/bin/{name}")
    machine.succeed(f"touch {root}/staging.ready {root}/cutover.ready")
    machine.succeed("systemctl start hermes-mcp-bridge")
    machine.fail("systemctl is-active --quiet hermes-mcp-bridge")
    machine.succeed(f"touch {root}/isolation.ready")
    machine.succeed("systemctl start hermes-mcp-bridge hermes-dashboard")
    for mark in ("--host", "dashboard"):
        machine.wait_until_succeeds(f"test -e {home}/{mark}.ready")
    machine.fail("runuser -u hermes-runtime -- test -r /run/hermes-input-dashboard.sock")
    machine.succeed("systemctl start --no-block hermes-gateway")
    machine.wait_until_succeeds("systemctl is-failed --quiet hermes-gateway")
    machine.fail(f"test -e {home}/gateway.ready")
    machine.succeed("echo '{\"agents\":{\"providers\":{\"hermes\":{\"enabled\":false}}}}' > " + provider)
    machine.succeed("systemctl reset-failed hermes-gateway; systemctl start hermes-gateway")
    machine.wait_until_succeeds(f"test -e {home}/gateway.ready")
    machine.succeed(f"rm {provider} {home}/gateway.ready; touch /run/deny-dashboard")
    machine.succeed("systemctl restart --no-block hermes-gateway hermes-dashboard")
    for name in ("gateway", "dashboard"):
        machine.wait_until_succeeds(f"systemctl is-failed --quiet hermes-{name}")
    machine.succeed("systemctl is-active --quiet hermes-mcp-bridge")
    machine.fail(f"test -e {home}/gateway.ready")
    machine.succeed("test $(systemctl show -p User --value litellm-postgres) = djbclark")
  '';
}
