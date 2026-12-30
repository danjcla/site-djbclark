#!/usr/bin/env bash
# Shared steps for the Maynard Chess club site preview/publish commands (COD-101, 2026-12-29).
set -euo pipefail

CLUB=/home/djbclark/src/maynardchess-imap2blog
PUB=/home/djbclark/Maildir/Publish
export PATH=/run/current-system/sw/bin:$PATH

as_daniel() { runuser -u djbclark -- env HOME=/home/djbclark USER=djbclark "$@"; }

lock_build() {
  exec 9>/run/lock/maynardchess-club.lock
  flock -w 120 9 || { echo "Another preview or publish is running; try again in a minute." >&2; exit 1; }
}

# Keep the page emails readable and writable by both Daniel (djbclark) and Zak (esekla),
# including files an editor wrote with restrictive permissions.
fix_content_perms() {
  chgrp -R users "$PUB"
  find "$PUB" -type d -exec chmod 2770 {} +
  find "$PUB" -type f -exec chmod 0660 {} +
  setfacl -R -m u:djbclark:rwX,u:esekla:rwX "$PUB"
  setfacl -R -d -m u::rwx,g::rwx,u:djbclark:rwx,u:esekla:rwx,m::rwx,o::--- "$PUB"
}

check_index() {
  local n
  n=$(grep -lxs '^Subject: index[[:space:]]*$' "$PUB"/cur/* "$PUB"/new/* 2>/dev/null | wc -l || true)
  if [ "$n" -ne 1 ]; then
    echo "Warning: found $n page emails with the subject exactly 'index' (expected 1). The home page may be wrong." >&2
  fi
}

build_site() {
  cd "$CLUB"
  as_daniel bash -c 'source ./club-env.sh && cd imap2blog && make build-site'
}

# rsync runs as root so publishing works whatever the prod directory ownership is
# (systemd-tmpfiles resets /srv/maynardchess/prod to esekla on activation).
# -L copies symlink targets as files, as the earlier prod deploys did.
deploy_to() {
  local dest=$1
  rsync -rl --delete --exclude '.*' --chmod=Du=rwx,Dgo=rx,Fu=rw,Fgo=r "$CLUB/build/site/" "$dest/"
}
