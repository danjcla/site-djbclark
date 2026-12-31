# grok-box-offbox-monitor: off-box half of the Grok Bot box second monitor (COD-121, 2026-12-31).
# Was /root/grok-bot-box-generation/grok-box-offbox-monitor.py, run every 10 min over ssh by bigmac's
# launchd dead-man job. Now a declarative systemd service + timer on vps-hub, so it no longer depends
# on bigmac being awake. State stays in /root/grok-bot-box-generation because the box uploads
# second-monitor.json there. Alerts go to Chief of Staff via notify-bot-vps.
{ config, pkgs, ... }:
let
  stateDir = "/root/grok-bot-box-generation";
  checker = pkgs.writeTextFile {
    name = "grok-box-offbox-monitor";
    executable = true;
    destination = "/bin/grok-box-offbox-monitor";
    text = "#!${pkgs.python3}/bin/python3\n" + builtins.readFile ./files/grok-box-offbox-monitor.py;
  };
in
{
  systemd.services.grok-box-offbox-monitor = {
    description = "Off-box check of the Grok Bot box second-monitor heartbeat";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    environment = {
      OFFBOX_STATE_DIR = stateDir;
      NOTIFY_BOT_VPS = "${pkgs.briefs}/bin/notify-bot-vps";
    };
    path = [ pkgs.briefs ];
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "${checker}/bin/grok-box-offbox-monitor";
      TimeoutStartSec = "2min";
      Nice = 10;
    };
  };

  systemd.timers.grok-box-offbox-monitor = {
    description = "Run the Grok Bot box off-box check every 10 minutes";
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnBootSec = "3min";
      OnUnitActiveSec = "10min";
      AccuracySec = "30s";
      Persistent = false;
    };
  };
}
