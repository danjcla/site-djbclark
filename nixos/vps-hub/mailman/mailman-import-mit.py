#!/usr/bin/env python3
"""Import the MIT Mailman 2.1 export of maynard-chess into Mailman 3 on vps-hub.

Reads the export directory written on 2026-12-20 (default /root/maynard-chess-mit-export):

  subscribers.json  list of {email, display_name, delivery_mode, flags{hide, ack, nodupes,
                    plain, mod, nomail, digest}}
  settings.json     {source, exported_at, mailman2_version, general{...}, privacy_subscribing{...},
                    privacy_sender{...}, nondigest{...}, archive{...}}

Idempotent: creates the list only if missing, re-applies settings every run, and adds only
members/owners/moderators/nonmembers that are not already subscribed. Nobody is emailed:
the list is created with -no-notify, members are added with welcome messages and admin
membership-change notices disabled (Mailman's addmembers --no-welcome-msg).

  sudo python3 mailman-import-mit.py --export-dir /root/maynard-chess-mit-export --dry-run
  sudo python3 mailman-import-mit.py --export-dir /root/maynard-chess-mit-export

Never commit the export directory: it holds member addresses.
"""
import argparse
import json
import os
import pwd
import shutil
import subprocess
import sys
import tempfile

LIST = "maynard-chess@lists.maynardchess.club"
NEW_OWNER = "djbclark@gmail.com"
REPLACED_OWNERS = {"djbclark@mit.edu"}

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--export-dir", default="/root/maynard-chess-mit-export")
ap.add_argument("--list", default=LIST)
ap.add_argument("--dry-run", action="store_true", help="validate and print the plan; change nothing")
args = ap.parse_args()

subs = json.load(open(os.path.join(args.export_dir, "subscribers.json")))
st = json.load(open(os.path.join(args.export_dir, "settings.json")))
for key in ("general", "privacy_subscribing", "privacy_sender", "nondigest", "archive"):
    if key not in st:
        sys.exit(f"settings.json: missing section {key!r}")
if not isinstance(subs, list) or not all("email" in s and "delivery_mode" in s for s in subs):
    sys.exit("subscribers.json: expected a list of {email, delivery_mode, ...}")


def mapped_owners(owners):
    out = []
    for o in owners:
        o2 = NEW_OWNER if o.strip().lower() in REPLACED_OWNERS else o.strip()
        if o2.lower() not in [x.lower() for x in out]:
            out.append(o2)
    if NEW_OWNER not in [x.lower() for x in out]:
        out.insert(0, NEW_OWNER)
    return out


g, ps, snd, nd, ar = (st[k] for k in ("general", "privacy_subscribing", "privacy_sender", "nondigest", "archive"))
owners = mapped_owners(g.get("owner", []))
modes = {}
for s in subs:
    modes[s["delivery_mode"]] = modes.get(s["delivery_mode"], 0) + 1

plan = {
    "list": args.list,
    "members": len({s["email"].lower() for s in subs}),
    "delivery_modes": modes,
    "owners_after_mapping": owners,
    "moderators": g.get("moderator", []),
    "advertised": ps.get("advertised"),
    "roster": ps.get("private_roster"),
    "archive_private": ar.get("archive_private"),
    "reply_goes_to_list": g.get("reply_goes_to_list"),
    "subject_prefix": g.get("subject_prefix"),
    "bans": len(ps.get("ban_list", [])),
    "accept_these_nonmembers": len(snd.get("accept_these_nonmembers", [])),
    "discard_these_nonmembers": len(snd.get("discard_these_nonmembers", [])),
}
print(json.dumps(plan, indent=1))
if args.dry_run:
    print("dry-run: nothing changed")
    sys.exit(0)

if os.geteuid() != 0:
    sys.exit("run as root (sudo) so the script can act as the mailman user")
mailman = shutil.which("mailman")
if not mailman:
    sys.exit("mailman not found in PATH (is services.mailman deployed?)")
mm = pwd.getpwnam("mailman")


def run_mm(cmd, **kw):
    return subprocess.run(["runuser", "-u", "mailman", "--"] + cmd, check=True, text=True,
                          capture_output=True, **kw)


lists = run_mm([mailman, "lists", "--bare"]).stdout.split()
if args.list not in [x.strip().lower() for x in lists]:
    run_mm([mailman, "create", "-no-notify", args.list])
    print(f"created {args.list}")
else:
    print(f"{args.list} already exists")

# Stage the export and the withlist helper where the mailman user can read them.
stage = tempfile.mkdtemp(prefix="mailman-mit-import-", dir="/var/lib/mailman")
try:
    os.chown(stage, mm.pw_uid, mm.pw_gid)
    for name in ("subscribers.json", "settings.json"):
        dst = os.path.join(stage, name)
        shutil.copyfile(os.path.join(args.export_dir, name), dst)
        os.chown(dst, mm.pw_uid, mm.pw_gid)
        os.chmod(dst, 0o600)
    helper = os.path.join(stage, "mailman_mit_apply.py")
    shutil.copyfile(os.path.join(os.path.dirname(os.path.abspath(__file__)), "mailman_mit_apply.py"), helper)
    os.chown(helper, mm.pw_uid, mm.pw_gid)
    os.chmod(helper, 0o600)
    res = subprocess.run(
        ["runuser", "-u", "mailman", "--", "env", f"PYTHONPATH={stage}", mailman, "withlist",
         "--run", "mailman_mit_apply.apply", "--", stage, NEW_OWNER],
        check=False, text=True, capture_output=True, cwd=stage)
    sys.stdout.write(res.stdout)
    sys.stderr.write(res.stderr)
    if res.returncode != 0:
        sys.exit(res.returncode)
finally:
    shutil.rmtree(stage, ignore_errors=True)
print("import complete")
