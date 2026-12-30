#!/usr/bin/env bash
# Back up /home/djbclark/Maildir/Publish to the orphan club-pages branch of
# github.com/djbclark/maynardchess-imap2blog (remote "backup"). Runs as djbclark.
set -euo pipefail
export PATH=/run/current-system/sw/bin:$PATH
REPO=/home/djbclark/src/maynardchess-imap2blog/imap2blog
PUB=/home/djbclark/Maildir/Publish
WT=/home/djbclark/src/maynardchess-imap2blog/.club-pages-backup
cd "$REPO"
git fetch -q backup club-pages
if [ ! -e "$WT/.git" ]; then
  git worktree prune
  rm -rf "$WT"
  git worktree add -q --detach "$WT" backup/club-pages
fi
cd "$WT"
git checkout -q --detach backup/club-pages
git reset -q --hard backup/club-pages
mkdir -p Publish/cur
rsync -r --delete --exclude '.*' "$PUB/cur/" Publish/cur/
( cd Publish/cur && find . -maxdepth 1 -type f -printf 'Publish/cur/%P\0' | sort -z | xargs -0 sha256sum ) > SHA256SUMS
git add -A -- Publish SHA256SUMS
if git diff --cached --quiet; then
  echo "GitHub backup already up to date ($(git rev-parse --short HEAD))."
  exit 0
fi
git -c user.name='Daniel JB Clark' -c user.email='djbclark@gmail.com' commit -q -m "Update Maynard Chess club page backup ($(ls Publish/cur | wc -l) files)"
git push -q backup HEAD:refs/heads/club-pages
echo "GitHub backup updated: club-pages $(git rev-parse --short HEAD)."
