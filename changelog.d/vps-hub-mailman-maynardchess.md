### Added

- vps-hub: Mailman 3 (Postorius, HyperKitty) for `maynard-chess@lists.maynardchess.club` with Postfix on TCP 25, OpenDKIM (selector `lists`, RSA 2048), self-signed STARTTLS, loopback-only nginx on 127.0.0.1:8088 and a token-based Cloudflare Tunnel that stays inactive until `/etc/credstore/cloudflared-mailman-token` exists; plus the MIT Mailman 2.1 import script (`nixos/vps-hub/mailman.nix`, `nixos/vps-hub/mailman/`, `docs/vps-hub-mailman-maynardchess.md`). Not deployed while `upgrade.hold` is set.
