### Fixed

- `justfile` and `tests/test_sudo_ask_grant.py`: add `jinja2` to `just test`/`just lint` and guard FHS-only `sudo_ask_grant` tests so `just test` collects cleanly on NixOS and runs the portable `sudo_ask_grant` and M6 schedule tests.
