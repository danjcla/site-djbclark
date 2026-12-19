{ pkgs }:

pkgs.testers.runNixOSTest {
  name = "hermes-private-bot-screen";

  nodes.machine = {
    imports = [ ../vps-hub/hermes.nix ];
    networking.hostName = "vps-hub";
    services.hermesMigration = {
      enable = true;
      tailnetAddress = "100.64.0.10";
    };
    users.users.djbclark = {
      isNormalUser = true;
      group = "users";
    };
    environment.systemPackages = [ pkgs.iproute2 pkgs.python314 ];
    virtualisation.memorySize = 2048;
  };

  testScript = ''
    import shlex

    machine.wait_for_unit("multi-user.target")
    machine.fail("systemctl is-active --quiet hermes-bot-screen.service")
    machine.fail("systemctl is-active --quiet signal-cli-hermes.service")
    machine.succeed("signal-cli --config /tmp/empty-signal-test --version | grep -Fx 'signal-cli 0.14.11'")
    socket = "/home/djbclark/.hermes/bot-desktop/rfb.sock"
    machine.succeed("install -d -o djbclark /home/djbclark/.hermes")
    # Cua is outside this socket smoke. The actual Xvnc and Xfce services run.
    machine.succeed("mkdir -p /var/lib/hermes-migration/bin")
    machine.succeed("ln -s ${pkgs.coreutils}/bin/true /var/lib/hermes-migration/bin/cua-driver")
    machine.succeed("install -m 0644 /dev/null /var/lib/hermes-migration/staging.ready")
    machine.succeed("systemctl start hermes-bot-screen.service")
    machine.wait_until_succeeds(f"test -S {socket}")
    machine.succeed(f"test \"$(stat -c '%a:%U' {socket})\" = 600:djbclark")
    machine.succeed(f"test \"$(stat -c '%a:%U' $(dirname {socket}))\" = 700:djbclark")

    check = (
        "import socket; "
        "s = socket.socket(socket.AF_UNIX); s.settimeout(3); "
        f"s.connect({socket!r}); "
        "assert s.makefile('rb').readline().startswith(b'RFB '); s.close()"
    )
    machine.succeed(f"runuser -u djbclark -- python3 -c {shlex.quote(check)}")
    machine.fail(f"runuser -u nobody -- python3 -c {shlex.quote(check)}")
    machine.succeed("test -z \"$(ss -H -ltnp '( sport = :5990 or sport = :6090 )')\"")
    machine.fail("ss -H -ltnp | grep -F Xvnc")
    machine.fail("systemctl is-active --quiet signal-cli-hermes.service")
  '';
}
