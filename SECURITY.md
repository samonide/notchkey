# Security

There is no released extension yet, so please don't use this project with real passwords.

Found a problem? Report it privately with **Report a vulnerability** in this repo's Security tab. Please don't open a public issue for it, and never include real credentials.

## Known limits

- **First connection of a newer (V2) account:** notchkey remembers the account's verifying key the first time it sees it, and refuses another one later. It can't tell whether that first one is right: a dishonest server could show its own key then, or an old copy of the account from before it became V2. It still can't read your logins that way. The same is true again after you sign out and connect, and for the first sync after an update from a notchkey that didn't check this yet.
- **Website addresses of old logins:** Newer logins carry a protected fingerprint of each website address, called a checksum. If it is missing or wrong, notchkey doesn't use that address. Some logins in older accounts were saved without one, and notchkey still accepts them, as the official Bitwarden apps do. For those logins, a dishonest server could remove the checksum and swap in another encrypted value from the same account without notchkey noticing. It can't read your logins or make up a new address this way.
- **Hidden passwords in shared logins (`viewPassword: false`):** When an organisation hides a shared login's password from you, the Vaultwarden server still sends the encrypted password, 2FA key, and hidden custom fields to this device, and notchkey can decrypt them. Only notchkey's own check keeps the password and hidden fields hidden and refuses to copy them (2FA codes stay allowed). Someone with access to this browser or a modified app could still read those values.
- **Organisation names on disk:** Organisation names from your Vaultwarden sync stay readable on this computer until you sign out (or reset notchkey). They are never logged, and keys are never stored unwrapped.
- **What Fill can’t protect:**
  - Every script on the page, also from other companies, can read what notchkey fills in. It can also tell that a password manager did it.
  - A hidden password in a shared login can be filled, and then you can read it from the page with the browser’s own tools. Hidden means hidden in notchkey, not secret from you.
  - notchkey checks where a form **says** it sends. A page can still send the values anywhere else with its own code, or change the form afterwards. No warning doesn’t mean a page is safe.
  - notchkey refuses fields hidden with the common tricks, but not with every trick. A one-field sign-up form without any hints looks just like a login.
  - Lock, closing the popup and switching tabs stop a fill until the moment the values leave for the page. After that they can’t be taken back.
  - If the page reloads itself while the username is written, browsers without the Navigation API (for example Firefox 140) can’t tell notchkey. The page that was checked may then still get the password. The next page never does.
- **Old logins and Fill:** A dishonest server can change how closely an old login’s address has to match, for example from “exact” to “whole domain”, because that setting isn’t encrypted. It can also swap addresses, together with their checksums, between logins that share a key. Newer sealed logins don’t have this problem.
