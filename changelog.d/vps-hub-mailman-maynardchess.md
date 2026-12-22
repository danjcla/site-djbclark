### Added

- vps-hub: Mailman 3 (Postorius, HyperKitty) for `maynard-chess@lists.maynardchess.club` with Postfix on TCP 25, OpenDKIM (selector `lists`, RSA 2048), self-signed STARTTLS, loopback-only nginx on 127.0.0.1:8088 and a token-based Cloudflare Tunnel that stays inactive until `/etc/credstore/cloudflared-mailman-token` exists; plus the MIT Mailman 2.1 import script (`nixos/vps-hub/mailman.nix`, `nixos/vps-hub/mailman/`, `docs/vps-hub-mailman-maynardchess.md`). Not deployed while `upgrade.hold` is set.

### Changed

- vps-hub Mailman web UI: `https://mail.maynardchess.club/` landing page linking only to `/mailman/` (Postorius under `/mailman/`), HyperKitty forums at `https://forums.maynardchess.club/` (redirects to `/archives/`); SMTP name moved to `mx.maynardchess.club` (Postfix `myhostname`, STARTTLS certificate, MX/SPF/PTR); Django Site pointed at the forums host (`nixos/vps-hub/mailman.nix`, `nixos/vps-hub/mailman/mailman_mit_apply.py`). Not deployed.
