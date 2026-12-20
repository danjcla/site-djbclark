# Maynard Chess Mailman 3 on vps-hub

Status 2026-12-20: authored and build-verified on branch `feat/vps-hub-mailman-maynardchess`; **not deployed**.
vps-hub deploys stay paused while `/var/lib/hermes-migration/upgrade.hold` exists. Architecture approved by
Daniel on 2026-12-20: list `maynard-chess@lists.maynardchess.club` (subdomain only, so Cloudflare Email
Routing on the apex `maynardchess.club` is untouched), web UI through a Cloudflare Tunnel to loopback nginx.

## What the config does (`nixos/vps-hub/mailman.nix`)

- **Postfix** on public TCP 25, `myhostname = mail.maynardchess.club`. `lists.maynardchess.club` is accepted
  through Mailman's generated `relay_domains` / `transport_maps` / `local_recipient_maps` and delivered to
  Mailman over LMTP (127.0.0.1:8024).
- **STARTTLS** (opportunistic) with a self-signed RSA 2048 certificate generated on the host in
  `/var/lib/postfix-tls` by `postfix-tls-cert.service`. No ACME: vps-hub's only ACME certificate is
  ade-nats-cloud's DNS-01 for `cloud-nats.fiefd.com`, and inbound port 80 is closed.
- **OpenDKIM** signs `lists.maynardchess.club`, selector `lists`, RSA 2048. `opendkim-key-2048.service`
  creates the key in `/var/lib/opendkim/keys` (outside the Nix store) before OpenDKIM starts, because
  OpenDKIM's own generator defaults to 1024 bits. Milter on 127.0.0.1:8891.
- **Mailman 3** with Postorius and HyperKitty, `siteOwner = djbclark@gmail.com`, web host
  `lists.maynardchess.club`.
- **nginx** listens only on `127.0.0.1:8088` and `[::1]:8088`. Public 443 stays with ade-nats-cloud.
- **cloudflared-mailman.service** runs a remotely managed Cloudflare Tunnel from the token in
  `/etc/credstore/cloudflared-mailman-token` (root 0600, placed by hand, never committed). Without the file
  the unit is skipped (`ConditionPathExists`); `cloudflared-mailman.path` starts it once the file appears.

## After deploy

1. Put the tunnel token in place:
   `install -m 0600 -o root -g root /dev/stdin /etc/credstore/cloudflared-mailman-token < token-file`
   In the Cloudflare Zero Trust dashboard, the tunnel's public hostname `lists.maynardchess.club` must point
   to service `http://127.0.0.1:8088`.
2. Print the DKIM TXT record: `sudo mailman-dkim-dns`, then add it in Cloudflare.
3. Copy the MIT export directory to vps-hub (it holds member addresses; keep it out of git), e.g.
   `/root/maynard-chess-mit-export/` with `subscribers.json` and `settings.json`, mode 0600.
4. Dry run, then import:
   `sudo python3 nixos/vps-hub/mailman/mailman-import-mit.py --export-dir /root/maynard-chess-mit-export --dry-run`
   `sudo python3 nixos/vps-hub/mailman/mailman-import-mit.py --export-dir /root/maynard-chess-mit-export`
   The import creates the list with `-no-notify`, applies the MIT settings, sets privacy to match MIT
   (`advertised = false`, roster visible to list administrators only, archives private/members-only),
   replaces owner `djbclark@MIT.EDU` with `djbclark@gmail.com` (keeps `maynard-chess-help@mit.edu` as owner
   and moderator), imports the ban, the nonmember accept/discard rules, the custom footer, and all members
   with their delivery mode (regular or plaintext digests). Nobody is sent a welcome or notice. Re-running
   adds nothing twice.
5. In Postorius, create the superuser/admin account if web administration is needed
   (`sudo mailman-web createsuperuser`).

## DNS (Cloudflare zone maynardchess.club)

| Type | Name | Value | Note |
| --- | --- | --- | --- |
| A | mail | 91.90.82.78 | DNS only (grey cloud) |
| AAAA | mail | 2a02:c207:2373:6421::1 | DNS only |
| MX | lists | mail.maynardchess.club, priority 10 | |
| TXT | lists | `v=spf1 mx a:mail.maynardchess.club -all` | SPF for the list domain |
| TXT | _dmarc.lists | `v=DMARC1; p=none; rua=mailto:djbclark@gmail.com` | start with p=none |
| TXT | lists._domainkey.lists | from `sudo mailman-dkim-dns` after deploy | DKIM |
| CNAME | lists | `<tunnel-id>.cfargotunnel.com` | proxied; created by the tunnel's public hostname |

Contabo reverse DNS: `91.90.82.78` and `2a02:c207:2373:6421::1` -> `mail.maynardchess.club`.
