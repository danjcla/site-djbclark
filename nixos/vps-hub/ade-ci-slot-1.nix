{ pkgs, ... }:

let
  name = "ade-ci-slot-1";
  slotId = 5181;
  runtimeDir = "/run/${name}";
  resolver = "1.1.1.1";
  podman = "${pkgs.podman}/bin/podman --cgroup-manager=cgroupfs";
  egressUnit = "${name}-egress.service";
  egressRules = pkgs.writeText "${name}-egress.nft" ''
    destroy table inet ade_ci_egress
    table inet ade_ci_egress {
      chain output {
        type filter hook output priority filter; policy accept;
        meta skuid ${toString slotId} jump runner
      }
      chain runner {
        oifname { "lo", "tailscale0" } reject
        fib daddr type local reject
        ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } reject
        ip6 daddr { ::1, fc00::/7, fe80::/10 } reject
      }
    }
  '';
  loadEgress = "${pkgs.nftables}/bin/nft -f ${egressRules}";
in
{
  users.groups.${name}.gid = slotId;
  users.users.${name} = {
    isSystemUser = true;
    uid = slotId;
    group = name;
    home = "/var/lib/${name}";
    createHome = true;
    subUidRanges = [
      {
        startUid = 240000;
        count = 65536;
      }
    ];
    subGidRanges = [
      {
        startGid = 240000;
        count = 65536;
      }
    ];
  };

  systemd.tmpfiles.rules = [ "d ${runtimeDir} 0700 ${name} ${name} -" ];

  # Install only this table. The host firewall and Hyades proxy still use iptables.
  systemd.services."${name}-egress" = {
    description = "Install egress restrictions for ${name}";
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = loadEgress;
      ExecReload = loadEgress;
    };
    reloadIfChanged = true;
  };

  systemd.services.${name} = {
    description = "Ephemeral private GitHub Actions overflow runner pilot";
    after = [
      "network-online.target"
      egressUnit
    ];
    wants = [ "network-online.target" ];
    bindsTo = [ egressUnit ];
    path = [
      "/run/wrappers"
      pkgs.passt
    ];
    serviceConfig = {
      User = name;
      Group = name;
      RuntimeDirectory = name;
      RuntimeDirectoryMode = "0700";
      RuntimeDirectoryPreserve = "yes";
      Environment = "XDG_RUNTIME_DIR=${runtimeDir}";
      LoadCredential = "runner.jit:/run/ade-ci-control/slot-1.jit";
      CPUQuota = "100%";
      MemoryMax = "1536M";
      MemorySwapMax = "0";
      TasksMax = 512;
      Restart = "no";
      RuntimeMaxSec = "40min";
      TimeoutStopSec = "30s";
      ExecStart = pkgs.writeShellScript name ''
        set -eu
        exec ${podman} run --rm --pull=never \
          --name ${name} --cgroups=disabled \
          --network=pasta --dns=${resolver} \
          --cap-drop=ALL --security-opt=no-new-privileges \
          --entrypoint=/bin/bash -i localhost/ade-actions-ubuntu-2404:validated \
          -ec 'cd /opt/actions-runner; IFS= read -r jit; exec ./run.sh --jitconfig "$jit"' \
          < "$CREDENTIALS_DIRECTORY/runner.jit"
      '';
      ExecStopPost = "-${podman} rm -f --ignore ${name}";
    };
  };
}
