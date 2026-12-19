{ pkgs }:

pkgs.testers.runNixOSTest {
  name = "hermes-held-staging-rollback";

  nodes.machine = { lib, ... }: {
    imports = [ ../vps-hub/hermes.nix ];
    networking.hostName = lib.mkForce "vps-hub";
    services.hermesMigration = {
      enable = true;
      tailnetAddress = "100.82.208.87";
    };
    users.users.djbclark = {
      isNormalUser = true;
      group = "users";
    };
    environment.systemPackages = [ pkgs.jq pkgs.iproute2 ];
    environment.etc."hermes-ci/s1_evidence.py".source = ../../bin/s1_evidence.py;
    # This VM has no production credentials, application artifacts, or data.
    # A distinct generation models the current VPS with Hermes absent.
    system.configurationRevision = "1111111111111111111111111111111111111111";
    specialisation.without-hermes.configuration = {
      services.hermesMigration.enable = lib.mkForce false;
      system.configurationRevision = lib.mkForce "2222222222222222222222222222222222222222";
    };
    virtualisation.memorySize = 1536;
  };

  testScript = ''
    import json
    import shlex

    check = "${pkgs.python314}/bin/python3 ${../../bin/hermes-migrate-held-generation}"
    ready = "${pkgs.python314}/bin/python3 ${../../bin/hermes-wait-ready}"
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("install -m 0644 /dev/null /var/lib/hermes-migration/gateway.hold")
    machine.succeed("install -m 0644 /dev/null /var/lib/hermes-migration/xai-refresher.hold")
    machine.succeed(r"pg_restore --version | grep -E '^pg_restore \(PostgreSQL\) 18\.'")
    machine.succeed("install -Dm0444 /etc/hermes-ci/s1_evidence.py /var/lib/hermes-migration/bin/s1_evidence.py")
    machine.succeed("systemctl start hermes-s1-cas-proof.service")
    machine.succeed("journalctl -b -u hermes-s1-cas-proof.service | grep -F 'synthetic write and readback passed'")
    machine.fail("systemctl is-active hermes-gateway.service")
    machine.fail("systemctl is-active xai-oauth-bridge.service")
    machine.fail("systemctl is-active signal-cli-hermes.service")
    machine.fail("systemctl is-active hermes-funnel.timer")
    held = machine.succeed("readlink -f /run/current-system").strip()
    absent = machine.succeed(f"readlink -f {shlex.quote(held)}/specialisation/without-hermes").strip()
    assert held != absent

    # Require the actual readiness helper to exit 2 when the unit is absent.
    machine.succeed(f"nix-env -p /nix/var/nix/profiles/system --set {shlex.quote(absent)}")
    # The test VM boots a kernel directly and has no GRUB installation target.
    machine.succeed(f"{shlex.quote(absent)}/bin/switch-to-configuration test")
    machine.succeed("test \"$(systemctl show -p LoadState --value hermes-gateway.service)\" = not-found")
    machine.succeed(
        f"{ready} --platform systemd --capture --allow-stopped > /tmp/held-before.json; rc=0; "
        f"{ready} --platform systemd --mode held-staged --before /tmp/held-before.json "
        "--timeout-s 5 || rc=$?; test \"$rc\" = 2"
    )

    # Restore the selected profile and running configuration in the VM.
    machine.succeed(f"nix-env -p /nix/var/nix/profiles/system --set {shlex.quote(held)}")
    machine.succeed(f"{shlex.quote(held)}/bin/switch-to-configuration test")
    machine.succeed(
        f"{ready} --platform systemd --capture --allow-stopped > /tmp/held-before.json && "
        f"{ready} --platform systemd --mode held-staged --before /tmp/held-before.json "
        "--require-stopped-unit xai-oauth-bridge.service --require-stopped-unit signal-cli-hermes.service "
        "--timeout-s 10"
    )
    fields = json.dumps({
        "schema_version": 1,
        "run_id": "isolated-ci-rehearsal",
        "held_generation": held,
        "deploy_revision": "1111111111111111111111111111111111111111",
    })
    machine.succeed(
        "umask 077; printf '%s' " + shlex.quote(fields)
        + " | jq --arg at \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\" '. + {rehearsed_at_utc: $at}' > /tmp/rolled-back.json"
    )
    machine.succeed(f"{check} --record /tmp/rolled-back.json --run-id isolated-ci-rehearsal | jq -e '.ok'")
    machine.fail(f"{check} --record /tmp/rolled-back.json --run-id different-run")
    machine.fail(r"ss -ltn | grep -E ':(14011|14012|18765|8443)\b'")
  '';
}
