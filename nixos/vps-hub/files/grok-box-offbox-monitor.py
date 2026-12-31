#!/usr/bin/env python3
"""grok-box-offbox-monitor: off-box half of the second monitor (vps-hub, run every 10 min by bigmac's
existing launchd dead-man job). Added 2026-12-31, COD-121.
Moved into the vps-hub NixOS config 2026-12-31: systemd timer grok-box-offbox-monitor.timer runs it
every 10 minutes; paths and the notify command come from the environment.

Reads /root/grok-bot-box-generation/second-monitor.json, which the box guardian loop (not Monit)
uploads about every 5 minutes, and compares it with Monit's own view contained in it.

States written to offbox-monitor.json:
  ok                  heartbeat fresh, Monit running, no confirmed problems
  box-paused-or-down  heartbeat older than STALE s. The box is paused, down, or cannot reach vps-hub.
                      Box pauses of 30 min to 2+ h are routine, so this alerts only after DOWN_ALERT s.
  monit-down          heartbeat fresh but the Monit process is not running: Monit stopped while the box runs
  problems            heartbeat fresh, Monit running, but the second monitor reports problems
Alerts go to Chief of Staff through notify-bot-vps (same Chief of Staff webhook route Monit alerts use),
once per state change, reminder every 8 h, one recovery notice. Healthy runs send nothing.
"""
import json, os, subprocess, sys, time

D = os.environ.get("OFFBOX_STATE_DIR", "/root/grok-bot-box-generation")
HB = D + "/second-monitor.json"
OUT = D + "/offbox-monitor.json"
STATE = D + "/offbox-monitor.state.json"
LOG = D + "/offbox-monitor.log"
NOTIFY = os.environ.get("NOTIFY_BOT_VPS", "notify-bot-vps")
STALE = 25 * 60
DOWN_ALERT = 3 * 3600
REMINDER = 8 * 3600
DRY = "-n" in sys.argv


def load(p):
    try:
        with open(p) as f:
            return json.load(f)
    except Exception:
        return {}


def save(p, d):
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=1, sort_keys=True)
    os.replace(tmp, p)


def log(msg):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    with open(LOG, "a") as f:
        f.write(f"{stamp} {msg}\n")


def send(subject, msg):
    if DRY:
        print("DRY would notify:", subject, "|", msg)
        return True
    try:
        p = subprocess.run([NOTIFY, "chief-of-staff", "-f", "grok-box-offbox-monitor", "-s", subject, msg],
                           capture_output=True, timeout=60)
        return p.returncode == 0
    except Exception:
        return False


def main():
    now = time.time()
    hb = load(HB)
    age = now - float(hb.get("epoch", 0)) if hb else None
    detail = ""
    if age is None or age > STALE:
        state = "box-paused-or-down"
        detail = "no heartbeat yet" if age is None else f"box heartbeat is {int(age // 60)} min old"
    elif not hb.get("monit_process_running", False):
        state = "monit-down"
        detail = "box heartbeat is fresh but the Monit process is not running"
    elif hb.get("second_monitor_problems"):
        state = "problems"
        detail = "; ".join(f"{k}: {v}" for k, v in sorted(hb["second_monitor_problems"].items()))
    else:
        state = "ok"
    result = {
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "state": state,
        "detail": detail,
        "heartbeat_age_s": None if age is None else int(age),
        "monit_process_running": hb.get("monit_process_running"),
        "monit_summary_counts": hb.get("monit_summary_counts"),
        "monit_summary_bad": hb.get("monit_summary_bad"),
        "second_monitor_problems": hb.get("second_monitor_problems"),
        "last_pause": hb.get("last_pause"),
    }
    if not DRY:
        save(OUT, result)
    st = load(STATE)
    prev = st.get("state", "ok")
    since = float(st.get("since", now))
    if state != prev:
        since = now
        log(f"state {prev} -> {state}: {detail}")
    alertable = state in ("monit-down", "problems") or (state == "box-paused-or-down" and now - since >= DOWN_ALERT)
    alerted = st.get("alerted", "")
    if alertable:
        if alerted != state or now - float(st.get("last_sent", 0)) >= REMINDER:
            if send(f"Off-box monitor: {state}", f"vps-hub off-box monitor: {state}. {detail}. Monit summary: {json.dumps(hb.get('monit_summary_counts'), sort_keys=True)}"):
                st["alerted"] = state
                st["last_sent"] = now
                log(f"alert sent: {state}")
    elif state == "ok" and alerted:
        if send("Off-box monitor: recovered", f"vps-hub off-box monitor: OK again (previously {alerted})."):
            st["alerted"] = ""
            log("recovery sent")
    st["state"] = state
    st["since"] = since
    if not DRY:
        save(STATE, st)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
