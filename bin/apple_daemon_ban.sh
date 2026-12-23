#!/bin/bash
#
# apple_daemon_ban.sh — freeze-on-sight for the Apple background daemons that
# macos/sip-doit-with-sudo.sh flags as disabled. On this macOS build the
# launchd disable flags do NOT stop launchd activating those jobs on
# XPC/event demand (measured 2026-10-10), and bootout is SIP-refused
# (rc 150 by label, rc 5 by plist path), so this script is the enforcement
# layer the flags cannot be.
#
# Gui-domain jobs are SIGSTOPped, not killed. Killing cannot contain a
# daemon that is pathological from its first second: 2026-10-10, kill-on-
# sight every 60 s still left suggestd burning ~a core for most of every
# pass, and it fought App Tamer — TERM is undeliverable to a stopped
# process, so the KILL escalation destroyed App Tamer's freezes and forced
# a respawn. A frozen job burns no CPU, never exits, and therefore never
# respawns; the only burn window is the ≤60 s after login/boot (or a reap).
# At logout/restart/shutdown the persistent com.djbclark.shutdown-thaw agent
# (bin/shutdown-thaw.sh) CONTs and TERMs every frozen job, because a stopped
# process stalls the shutdown into a hard reset (2026-10-15).
# triald/helpd/sirittsd/knowledgeconstructiond (short one-shots) and the root system-domain jobs are
# TERMed. The Apple Intelligence daemons (generativeexperiencesd,
# intelligencecontextd, intelligenceflowd, modelmanagerd, modelcatalogd) are
# flag-only (2026-10-13): persistent clients reactivate them within ~1 s of a
# kill, so enforcing them only churned; see sip-doit-with-sudo.sh
# FLAG_ONLY_DAEMONS.
#
# Exit codes (watchdogd "apple-daemons" command probe):
#   0  healthy — nothing to do, or everything found was frozen/killed
#   1  the root helper is missing or failing (config problem: alert)
#   75 no console user / login window (skip)
#
# The one stdout line is the watchdogd probe detail; actions are logged to
# ~/Library/Logs/watchdogd/apple-daemon-ban.log. Labels must stay in step
# with macos/sip-doit-with-sudo.sh, the root helper's system half, and
# macos/quiet/daemons.tsv (tests/test_quiet_mac.py).

export PATH="/opt/homebrew/bin:$PATH"
set -u

LOG_DIR="$HOME/Library/Logs/watchdogd"
LOG="$LOG_DIR/apple-daemon-ban.log"
ROOT_HELPER=/usr/local/libexec/djbclark/apple_daemon_ban_root.sh

CONSOLE_UID=$(gstat -c %u /dev/console 2>/dev/null || true)
if [ -z "${CONSOLE_UID:-}" ] || [ "$CONSOLE_UID" = "0" ]; then
  echo "skip: no console user"
  exit 75
fi

mkdir -p "$LOG_DIR"
say() { echo "$(gdate '+%F %T') $*" >>"$LOG"; }

# job_pid <domain> <label>: the pid launchd reports, or empty. pgrep -x is
# wrong here (macos/sip-doit-with-sudo.sh, 2026-10-10): triald's process
# name is the truncated path "/usr/libexec/tri", and cloudd matches across
# the gui and system domains. launchd's pid is per-domain and per-label.
job_pid() {
  launchctl print "$1/$2" 2>/dev/null | gawk '/^\tpid =/{print $3; exit}'
}

stat_of() { ps -o stat= -p "$1" 2>/dev/null | gtr -d ' '; }

# freeze <domain> <label>: SIGSTOP on sight. Already stopped (by App Tamer
# or an earlier pass) means nothing to do — this must never fight or undo
# another freezer, and must never let launchd see the job exit.
freeze() {
  local domain=$1 label=$2 pid
  pid=$(job_pid "$domain" "$label")
  case "$pid" in ''|*[!0-9]*|0) return 0 ;; esac
  case "$(stat_of "$pid")" in T*) return 0 ;; esac
  if kill -STOP "$pid" 2>/dev/null; then
    say "STOP  $domain/$label pid $pid"
    FROZEN="$FROZEN ${label#com.apple.}($pid)"
  else
    say "STOP failed $domain/$label pid $pid"
  fi
}

# kill_pid <domain> <label>: TERM, then KILL if the same pid survives 1 s.
# A respawn gets a new pid; the next pass picks that up.
kill_pid() {
  local domain=$1 label=$2 pid
  pid=$(job_pid "$domain" "$label")
  case "$pid" in ''|*[!0-9]*|0) return 0 ;; esac
  kill -TERM "$pid" 2>/dev/null || return 0
  sleep 1
  if [ "$(job_pid "$domain" "$label")" = "$pid" ]; then
    kill -KILL "$pid" 2>/dev/null
    say "KILL  $domain/$label pid $pid (ignored TERM)"
  else
    say "TERM  $domain/$label pid $pid"
  fi
  KILLED="$KILLED ${label#com.apple.}($pid)"
}

FREEZE_LABELS=(
  "com.apple.suggestd"
  "com.apple.cloudd"
  "com.apple.photoanalysisd"
  "com.apple.spotlightknowledged"
  "com.apple.spotlightknowledged.updater"
  "com.apple.spotlightknowledged.importer"
  "com.apple.siriactionsd"   # Shortcuts/App Intents backend; long-lived, respawns on kill (2026-10-15)
  "com.apple.sharingd"       # AirDrop/Handoff/Continuity; KeepAlive+RunAtLoad, only a freeze sticks (2026-10-15)
  "com.apple.duetexpertd"    # CoreDuet suggestions expert, suggestd's sibling (2026-10-15)
  "com.apple.mediaanalysisd" # Visual Look Up/Live Text/Photos analysis; main ANE client (2026-10-15)
  "com.apple.campo"          # Siri AI.app; KeepAlive+RunAtLoad; reactivates generativeexperiencesd (2026-10-15)
  "com.apple.siriknowledged"
  "com.apple.intelligenceplatformd"   # knowledgeconstructiond's parent (2026-10-15)
  # BiomeAgent is intentionally not frozen (2026-11-08). SecurityAgent blocks
  # forever in a Biome stream XPC while it is SIGSTOPped, so a cold sudo -i
  # (pam_tid password sheet, no Touch ID templates after migration) never
  # prompts. See macos/sip-doit-with-sudo.sh.
  # Notification Center makes a synchronous XPC call to chronod. Keep it runnable.
  "com.apple.homeenergyd"    # Home energy/grid-forecast sync (HomeEnergyDaemon.framework); operator: disable (2026-11-02)
  "com.apple.geoanalyticsd"   # Maps/geo usage analytics (2026-11-02)
  "com.apple.analyticsagent"   # Mac Analytics collector (2026-11-02)
  "com.apple.inputanalyticsd"   # keyboard/input analytics (2026-11-02)
  "com.apple.proactiveeventtrackerd"   # Proactive event tracking (2026-11-02)
  "com.apple.feedbackd"   # Feedback Assistant (2026-11-02)
  "com.apple.ap.adprivacyd"   # ad privacy / personalised-ad metrics (2026-11-02)
  "com.apple.ap.promotedcontentd"   # promoted content (ads) (2026-11-02)
  "com.apple.tipsd"   # Tips (2026-11-02)
  # UsageTrackingAgent is flag-only (2026-11-15): kill -STOP returns EPERM.
  "com.apple.knowledge-agent"   # CoreDuet-style knowledge store agent (2026-11-02)
  "com.apple.weatherd"   # Weather (2026-11-02)
  "com.apple.financed"   # Stocks/finance data (2026-11-02)
  "com.apple.studentd"   # Classroom/Schooltime (2026-11-02)
  "com.apple.businessservicesd"   # Apple Business services (2026-11-02)
  "com.apple.betaenrollmentagent"   # beta enrollment (2026-11-02)
)
# Per-user background domain (user/<uid>), where launchd keeps these; gui/<uid> cannot see them.
USER_FREEZE_LABELS=(
  # usernoted needs contactsd to resolve senders of communication notifications.
)
TERM_LABELS=(
  "com.apple.triald"
  "com.apple.helpd"
  "com.apple.sirittsd"
  "com.apple.knowledgeconstructiond"   # nightly Apple Intelligence FullPipeline, one-shot (2026-10-15)
  # Not frozen (2026-12-20): WebKit's Live Text starts VKCImageAnalyzer on the app's main thread when the
  # mouse rests on a picture, and that waits synchronously on this service. Stopped, it hangs the app.
  "com.apple.visualintelligenced"
)

FROZEN=""
KILLED=""
for label in "${FREEZE_LABELS[@]}"; do
  freeze "gui/$CONSOLE_UID" "$label"
done
for label in ${USER_FREEZE_LABELS[@]+"${USER_FREEZE_LABELS[@]}"}; do
  freeze "user/$CONSOLE_UID" "$label"
done
for label in "${TERM_LABELS[@]}"; do
  kill_pid "gui/$CONSOLE_UID" "$label"
done

# System-domain jobs run as root. The helper is a fixed root-owned script
# allowed by exactly one sudoers line (no args, no env); sudo -n never
# prompts. Its stdout is kill log lines; append them to the log.
if [ ! -x "$ROOT_HELPER" ]; then
  say "root helper missing: $ROOT_HELPER (install: roles/watchdogd/README.md)"
  echo "root helper missing: $ROOT_HELPER"
  exit 1
fi
if ! ROOT_OUT=$(sudo -n "$ROOT_HELPER" 2>&1); then
  say "root helper failed: $ROOT_OUT"
  echo "root helper failed"
  exit 1
fi
[ -n "$ROOT_OUT" ] && printf '%s\n' "$ROOT_OUT" >>"$LOG"
while read -r line; do
  case "$line" in
    TERM\ *|KILL\ *) KILLED="$KILLED sys:${line#* }" ;;
  esac
done <<<"$ROOT_OUT"

# Check if Spotlight indexing has re-enabled on the primary volume.
# Policy (home-agents.md): Spotlight volume indexing is deliberately OFF.
# Guard against interfering with nightly maintenance:
#   1. NeoFinder stub export nightly holds nightly.lock (flock).
#   2. NeoFinder batch scripts or catalog updates actively running.
#   3. Scheduled nightly window (01:00 - 05:45 local time).
nightly_indexing_active() {
  local lock_file="$HOME/Library/Application Support/neofinder-stub-export/nightly.lock"
  if [ -f "$lock_file" ]; then
    if lsof -t "$lock_file" >/dev/null 2>&1; then
      return 0
    fi
  fi

  local pid
  for name in "neofinder-stub-export.py" "neofinder-spotlight-batch.sh" "neofinder-catalog-update"; do
    pid=$(pgrep -f "$name" 2>/dev/null | ghead -n 1 || true)
    if [ -n "$pid" ] && [ "$pid" != "$$" ]; then
      return 0
    fi
  done

  local cur_hour cur_min cur_mins
  cur_hour=$(gdate '+%H' 2>/dev/null || date '+%H')
  cur_min=$(gdate '+%M' 2>/dev/null || date '+%M')
  cur_mins=$(( 10#$cur_hour * 60 + 10#$cur_min ))
  # 01:00 = 60 mins; 05:45 = 345 mins
  if [ "$cur_mins" -ge 60 ] && [ "$cur_mins" -le 345 ]; then
    return 0
  fi

  return 1
}

DISABLED_INDEXING=""
if mdutil -s / 2>/dev/null | ggrep -q 'Indexing enabled' || \
   mdutil -s /System/Volumes/Data 2>/dev/null | ggrep -q 'Indexing enabled'; then
  if nightly_indexing_active; then
    say "MDUTIL indexing enabled, but nightly job/window is active; leaving alone"
  elif sudo -n /usr/bin/mdutil -a -i off >/dev/null 2>&1; then
    say "MDUTIL indexing was enabled; turned off with mdutil -a -i off"
    DISABLED_INDEXING="mdutil:off"
  else
    say "MDUTIL indexing enabled but sudo -n mdutil -a -i off failed"
  fi
fi

# Semantic caches over 50 MiB, and gui/user disable flags that a macOS update
# dropped. Path checks and the label list live in macos/quiet/. A failure
# here must not change this script's exit status. System-domain flags stay
# with the root helper / sip-doit-with-sudo.sh (this pass is not root).
QUIET_DIR=$(CDPATH= cd -- "$(dirname "$0")/../macos/quiet" && pwd)
if [ -f "$QUIET_DIR/daemons.tsv" ]; then
  disabled_gui=$(launchctl print-disabled "gui/$CONSOLE_UID" 2>/dev/null || true)
  disabled_user=$(launchctl print-disabled "user/$CONSOLE_UID" 2>/dev/null || true)
  while IFS=$'\t' read -r action domain label _why; do
    case "$action" in
      ''|\#*) continue ;;
    esac
    case "$domain" in
      gui) blob=$disabled_gui ;;
      user) blob=$disabled_user ;;
      *) continue ;;
    esac
    if printf '%s\n' "$blob" | ggrep -Eq "\"$label\" => (disabled|true)"; then
      continue
    fi
    if launchctl disable "$domain/$CONSOLE_UID/$label"; then
      say "disable $domain/$label"
    fi
  done <"$QUIET_DIR/daemons.tsv"
fi
QUIET_PY="${QUIET_MAC_PYTHON:-/opt/homebrew/bin/python3}"
if [ ! -x "$QUIET_PY" ]; then
  QUIET_PY=$(command -v python3 || true)
fi
EMPTIED=""
if [ -n "${QUIET_PY:-}" ] && [ -f "$QUIET_DIR/quiet_mac.py" ]; then
  if EMPTIED=$("$QUIET_PY" "$QUIET_DIR/quiet_mac.py" empty-stores 2>>"$LOG"); then
    [ -n "$EMPTIED" ] && say "$EMPTIED"
  else
    say "empty-stores failed"
    EMPTIED=""
  fi
fi

out=""
[ -n "$FROZEN" ] && out="frozen:$FROZEN"
[ -n "$KILLED" ] && out="$out${out:+ }killed:$KILLED"
[ -n "$DISABLED_INDEXING" ] && out="$out${out:+ }$DISABLED_INDEXING"
[ -n "$EMPTIED" ] && out="$out${out:+ }stores:${EMPTIED//$'\n'/ }"
if [ -n "$out" ]; then
  echo "$out"
else
  echo "ok: nothing to enforce"
fi
exit 0
