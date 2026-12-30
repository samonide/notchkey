# Security

There is no public store release yet, and personal testing is still in progress. Until the first release is cut, please don't rely on this project for a production vault.

Found a problem? Report it privately with **Report a vulnerability** in this repo's Security tab. Please don't open a public issue for it, and never include real credentials.

## Known limits

- **First connection of a newer (V2) account:** notchkey accepts an account's signing keys only if they were locked with your own user key, so a server can't use keys it made itself, not even the first time. But when you connect for the first time, or again after signing out, notchkey has nothing saved to compare with. A dishonest server could then show an old copy of the account, such as one from before it became V2, and notchkey wouldn't notice.
- **Website addresses of old logins:** Newer logins carry a protected fingerprint of each website address, called a checksum. If it is missing or wrong, notchkey doesn't use that address. Some logins in older accounts were saved without one, and notchkey still accepts them, as the official Bitwarden apps do. For those logins, a dishonest server could remove the checksum and swap in another encrypted value from the same account without notchkey noticing. It can't read your logins or make up a new address this way.
- **Two-step verification:** Only authenticator app codes (TOTP) are supported at sign-in. Other two-step methods (WebAuthn/passkeys, email, Duo, YubiKey) return “not supported yet”.
- **Shared logins (`viewPassword: false`):** Shared organisation logins can be opened, viewed, filled, and copied; editing shared logins isn't built yet. When an organisation hides a shared login's password from you, the Vaultwarden server still sends the encrypted password, 2FA key, and hidden custom fields to this device, and notchkey can decrypt them. Only notchkey's own check keeps the password and hidden fields hidden and refuses to copy them (2FA codes stay allowed). Someone with access to this browser or a modified app could still read those values.
- **Clipboard persistence:** Copied passwords, usernames, and 2FA codes stay on your OS clipboard until you replace them. notchkey does not clear the clipboard automatically.
- **Organisation names on disk:** Organisation names from your Vaultwarden sync stay readable on this computer until you sign out (or reset notchkey). They are never logged, and keys are never stored unwrapped.
- **Chrome storage recovery and full disk:** If Chrome runs out of disk space, OPFS-backed recovery has narrow timeout and crash windows, including a case where Chrome is killed between `storage.local.clear()` and the following `storage.local.set()` when deleting a leftover OPFS backup and writing the `nk-signing-out` marker both fail, which can let the next start restore the signed-out account. See [docs/architecture.md](docs/architecture.md#recovery-notes) for the full list of storage-recovery limits.
- **What Fill can’t protect:**
  - Every script on the page, also from other companies, can read what notchkey fills in. It can also tell that a password manager did it.
  - A hidden password in a shared login can be filled, and then you can read it from the page with the browser’s own tools. Hidden means hidden in notchkey, not secret from you.
  - notchkey checks where a form **says** it sends. A page can still send the values anywhere else with its own code, or change the form afterwards. No warning doesn’t mean a page is safe.
  - notchkey refuses fields hidden with the common tricks, but not with every trick. A one-field sign-up form without any hints looks just like a login.
  - Lock, closing the popup and switching tabs stop a fill until the moment the values leave for the page. After that they can’t be taken back.
  - If the page reloads itself while the username is written, browsers without the Navigation API (for example Firefox 140) can’t tell notchkey. The page that was checked may then still get the password. The next page never does.
- **Old logins and Fill:** A dishonest server can change how closely an old login’s address has to match, for example from “exact” to “whole domain”, because that setting isn’t encrypted. It can also swap addresses, together with their checksums, between logins that share a key. Newer sealed logins don’t have this problem.
- **What saving can’t protect** (add/edit screens are built for personal logins only; editing shared logins isn’t built):
  - Before the first save on a vault that matters, make an **encrypted export** in the official Bitwarden app.
  - Vaultwarden 1.38.0 compares versions with about 2 seconds of leeway. If two devices save the same login within that time, the later save wins and the earlier change is gone, also from the password history. notchkey loads the login again right before it saves, which makes this rare, not impossible. Only the server can close this gap.
  - A request that was sent can’t be taken back. Locking or signing out in that moment doesn’t stop it, and the login may still be saved.
  - If the account’s keys are replaced in the instant between notchkey’s check and its save, a new login could be stored with the old key. Nobody could open it then.
  - notchkey reads a login back after saving. A dishonest server can show the right answer once and still throw the login away later.
  - Vaultwarden silently drops parts of a login that it doesn’t know. notchkey refuses to edit a login with sealed parts it doesn’t know, but can’t see what a server left out.
  - Unsaved typing is kept encrypted in the browser’s session memory, also while locked, together with the ids of the logins and the times. The key isn’t there while locked. Closing the browser, a browser crash or signing out deletes it, also a new password that you already set on a website but didn’t save yet.
  - Saved logins that could not be written to disk yet are kept in session memory (`saveAhead`) and laid over older local sync copies (`layOver`) so a save stays visible until the next sync or disk write succeeds.
