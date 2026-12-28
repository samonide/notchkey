# Security

There is no released extension yet, so please don't use this project with real passwords.

Found a problem? Report it privately with **Report a vulnerability** in this repo's Security tab. Please don't open a public issue for it, and never include real credentials.

## Known limits

- **Website addresses of old logins:** Newer logins carry a protected fingerprint of each website address, called a checksum. If it is missing or wrong, notchkey doesn't use that address. Some logins in older accounts were saved without one, and notchkey still accepts them, as the official Bitwarden apps do. For those logins, a dishonest server could remove the checksum and swap in another encrypted value from the same account without notchkey noticing. It can't read your logins or make up a new address this way.
- **Hidden passwords in shared logins (`viewPassword: false`):** When an organisation hides a shared login's password from you, the Vaultwarden server still sends the encrypted password, 2FA key, and hidden custom fields to this device, and notchkey can decrypt them. Only notchkey's own check keeps the password and hidden fields hidden and refuses to copy them (2FA codes stay allowed). Someone with access to this browser or a modified app could still read those values.
- **Organisation names on disk:** Organisation names from your Vaultwarden sync stay readable on this computer until you sign out (or reset notchkey). They are never logged, and keys are never stored unwrapped.
