# Maynard Chess Mailman 3 on vps-hub

Status 2026-12-25: cut over to the bare domain `maynard-chess@maynardchess.club`.
Web UI stays through the Cloudflare Tunnel to loopback nginx: landing page at `mail.maynardchess.club`
whose only link goes to `/mailman/` (Postorius), and the forums (HyperKitty) separately at
`forums.maynardchess.club`. The SMTP name is `mx.maynardchess.club` so the proxied web names never carry
port 25.

## What the config does (`nixos/vps-hub/mailman.nix`)

- **Postfix** on public TCP 25, `myhostname = mx.maynardchess.club` (STARTTLS certificate CN/SAN `mx.maynardchess.club`).
  `maynardchess.club` is accepted through Mailman's generated `relay_domains` / `transport_maps` /
  `local_recipient_maps` and list addresses are delivered to Mailman over LMTP (`127.0.0.1:8024`).
- **Postfix catch-all** (`virtual_alias_maps` PCRE map): passes `maynard-chess*` Mailman addresses
  (including `+VERP`/`+confirm` extensions) through unchanged to LMTP, and forwards
  `djbclark@maynardchess.club` and all other non-list `*@maynardchess.club` mail to `djbclark@gmail.com`.
  This replaces Cloudflare Email Routing on the `maynardchess.club` apex.
- **STARTTLS** (opportunistic) with a self-signed RSA 2048 certificate generated on the host in
  `/var/lib/postfix-tls` by `postfix-tls-cert.service`. No ACME: vps-hub's only ACME certificate is
  ade-nats-cloud's DNS-01 for `cloud-nats.fiefd.com`, and inbound port 80 is closed.
- **DKIM**: with `sesRelayEnabled = true`, outbound `@maynardchess.club` mail goes through Amazon SES
  (us-east-1), which signs it with SES Easy DKIM. OpenDKIM and its Postfix milters are disabled, because
  SES rewrites headers and the additional local signature fails verification. Setting
  `sesRelayEnabled = false` restores local delivery and **OpenDKIM**, which signs `maynardchess.club`,
  selector `lists`, RSA 2048. `opendkim-key-2048.service`
  creates the key in `/var/lib/opendkim/keys` (outside the Nix store; retained while SES is enabled) before OpenDKIM starts, because
  OpenDKIM's own generator defaults to 1024 bits. Milter on `127.0.0.1:8891`.
- **Mailman 3** with Postorius and HyperKitty, `siteOwner = djbclark@gmail.com`, web hosts
  `mail.maynardchess.club` and `forums.maynardchess.club` (`ALLOWED_HOSTS`; `CSRF_TRUSTED_ORIGINS`
  `https://mail.maynardchess.club`, `https://forums.maynardchess.club`).
- **https://mail.maynardchess.club/**: static landing page "Maynard Chess Mail" (Nix store) whose only link is
  `/mailman/`. `/mailman` redirects (301) to `/mailman/`. Under `/mailman/` nginx strips the prefix and passes
  `SCRIPT_NAME=/mailman` to uwsgi, so Postorius (`/mailman/mailman3/lists/`), accounts and admin link within
  `/mailman/`. Other paths on this host redirect to `/`.
- **https://forums.maynardchess.club/**: redirects (302) to HyperKitty at `/archives/`; accounts and the rest
  of mailman-web are served at the root of this host.
- **Static files**: Django `STATIC_URL` is `/static/` on both hosts (not prefixed by `SCRIPT_NAME`), served by
  nginx from `/var/lib/mailman-web-static/`; `/mailman/static/` is also aliased on the mail host.
- **uwsgi** serves the app at `/` (no `virtualRoot`), so Mailman's internal archiver
  `http://localhost:18507/archives/` keeps working. Locations that set `uwsgi_param` re-include
  `uwsgi_params`, because nginx otherwise drops the inherited parameters.
- **nginx** `absolute_redirect off` keeps nginx's own redirects relative (no `:8088`, no `http://`).
- **mailman-web-site.service** sets Django Site 1 to `forums.maynardchess.club` and maps mail domain
  `maynardchess.club` to it, so archive links HyperKitty returns to Mailman point at the forums host.
  Mailman domain `base_url` is `https://mail.maynardchess.club/mailman/mailman3`.
- **nginx** listens only on `127.0.0.1:8088` and `[::1]:8088`. Public 443 stays with ade-nats-cloud.
- **cloudflared-mailman.service** runs a remotely managed Cloudflare Tunnel from the token in
  `/etc/credstore/cloudflared-mailman-token` (root 0600, placed by hand, never committed). Without the file
  the unit is skipped (`ConditionPathExists`); `cloudflared-mailman.path` starts it once the file appears.

## After deploy

1. Put the tunnel token in place:
   `install -m 0600 -o root -g root /dev/stdin /etc/credstore/cloudflared-mailman-token < token-file`
   In the Cloudflare Zero Trust dashboard, the tunnel's public hostnames `mail.maynardchess.club` and
   `forums.maynardchess.club` must both point to service `http://127.0.0.1:8088`.
2. Only when `sesRelayEnabled = false`: print the DKIM TXT record: `sudo mailman-dkim-dns`, then add it in Cloudflare at `lists._domainkey`. With SES enabled, use the SES Easy DKIM DNS records.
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
| A | mx | 91.90.82.78 | DNS only (grey cloud) |
| AAAA | mx | 2a02:c207:2373:6421::1 | DNS only |
| MX | @ | mx.maynardchess.club, priority 10 | apex mail (replaced Cloudflare Email Routing) |
| TXT | @ | `v=spf1 mx a:mx.maynardchess.club -all` | SPF for the apex domain |
| TXT | _dmarc | `v=DMARC1; p=none; rua=mailto:djbclark@gmail.com` | start with p=none |
| TXT | lists._domainkey | from `sudo mailman-dkim-dns` | Legacy DKIM (selector `lists`, RSA 2048), used only when `sesRelayEnabled = false` |
| CNAME | mail | `<tunnel-id>.cfargotunnel.com` | proxied; created by the tunnel's public hostname |
| CNAME | forums | `<tunnel-id>.cfargotunnel.com` | proxied; created by the tunnel's public hostname |

Contabo reverse DNS: `91.90.82.78` and `2a02:c207:2373:6421::1` -> `mx.maynardchess.club`.
