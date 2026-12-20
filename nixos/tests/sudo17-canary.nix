{ baseline, candidate }:

let
  pkgs = candidate.inputs.nixpkgs.legacyPackages.x86_64-linux;
  oldBroker = baseline.nixosConfigurations.vps-hub.config.services.sudo-secretspec.package;
  newBroker = candidate.nixosConfigurations.vps-hub.config.services.sudo-secretspec.package;
  declarations = pkgs.writeText "sudo17-canary-declarations.toml" ''
    [project]
    name = "sudo17-canary"
    revision = "1.0"

    [profiles.default]
    CANARY_CREDENTIAL = { description = "Synthetic VM credential", required = true }
  '';
in
pkgs.testers.runNixOSTest {
  name = "sudo-secretspec-sudo17-upgrade-rollback";

  nodes.machine = { lib, ... }: {
    imports = [ candidate.inputs.sudo-secretspec.nixosModules.default ];
    users.users.canary.isNormalUser = true;
    services.sudo-secretspec = {
      enable = true;
      operator = "canary";
      package = oldBroker;
      inherit declarations;
    };
    specialisation.sudo17.configuration.services.sudo-secretspec.package = lib.mkForce newBroker;
  };

  testScript = ''
    import shlex

    operator = "sudo -u canary -- sudo-secretspec"
    reason = "--reason disposable-upgrade-canary"
    machine.start()
    machine.wait_for_unit("multi-user.target")
    previous = machine.succeed("readlink -f /run/current-system").strip()
    candidate = previous + "/specialisation/sudo17"

    def verify(release, package):
        machine.succeed(f"{operator} --version | grep -Fx 'sudo-secretspec 0.21.1-{release}'")
        machine.succeed(f"test \"$(readlink -f /run/current-system/sw/bin/sudo-secretspec)\" = '{package}/bin/sudo-secretspec'")
        machine.succeed(f"{operator} template-check {reason}")
        machine.succeed(f"{operator} check {reason}")
        machine.succeed(
            f"test \"$({operator} get CANARY_CREDENTIAL {reason})\" = ci-fixture-value"
        )
        machine.succeed(f"{operator} audit-verify")

    with subtest("create a synthetic value on the previous generation"):
        machine.succeed(f"printf '%s' ci-fixture-value | {operator} set CANARY_CREDENTIAL {reason}")
        verify("sudo.15", "${oldBroker}")

    with subtest("activate the exact candidate package over the existing vault"):
        machine.succeed(f"{shlex.quote(candidate)}/bin/switch-to-configuration test")
        verify("sudo.17", "${newBroker}")

    with subtest("restore the previous activation and verify the same value and ledger"):
        machine.succeed(f"{shlex.quote(previous)}/bin/switch-to-configuration test")
        verify("sudo.15", "${oldBroker}")
  '';
}
