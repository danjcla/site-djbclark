### Fixed

- `bin/bgrun`: detach the run watcher into its own session and process group (`setsid` on Linux, `perl -MPOSIX` on macOS, with plain background fallback) so a caller's process-group reap after a short run no longer kills it before recording `deadline done` and `history.tsv`; trap `TERM`/`HUP`/`INT` to flush `done` and history if the watched pid is already gone; poll every 1 s during the first minute before falling back to `BG_WATCH_POLL`. (#395)
