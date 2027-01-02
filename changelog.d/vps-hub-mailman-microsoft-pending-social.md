### Security

- vps-hub Mailman: when a Google or Yahoo sign-in verifies the address of a web account that had no verified address, social accounts attached to it earlier (an unconfirmed Microsoft sign-up) are now removed, so that identity cannot sign in to the account afterwards. The removal is logged by id. Accounts with a verified address are unchanged (`nixos/vps-hub/mailman.nix`, `nixos/vps-hub/mailman/social-login/`). Not deployed.
