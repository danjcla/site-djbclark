### Added

- vps-hub: Freedom Included vote/SSO/chat stack (`nixos/vps-hub/vote-sso.nix`): Patroni-ready single-node PostgreSQL 16 + pgvector, authentik (`auth.freedomincluded.org`), Fider for `vote.freedomincluded.org` and `vote.fiefd.com`, Chatwoot (`chat.freedomincluded.org`) with Valkey, and the dedicated Cloudflare Tunnel `vps-hub-vote-sso`. All secrets stay in `/etc/credstore/vote-sso/*.env` and `/etc/credstore/cloudflared-vote-sso-token` (never in git); each unit stays inactive until its credential file exists. (Daniel approved promotion 2026-12-23.)
