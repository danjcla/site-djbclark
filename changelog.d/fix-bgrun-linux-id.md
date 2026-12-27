### Fixed

- `bin/bgrun`: resolve a USER that is not a plain name with `command id -un`. NixOS has no `/usr/bin/id`, so that fallback never ran. The regression test runs this line and the deadline `--holder` probe with PATH set to a stub directory only, so a Mac PATH that still contains `/usr/bin` cannot hide a return to those absolute paths.
