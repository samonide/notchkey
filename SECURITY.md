# Security

There is no released extension yet, so please don't use this project with real passwords.

Found a problem? Report it privately with **Report a vulnerability** in this repo's Security tab. Please don't open a public issue for it, and never include real credentials.

## Known limits

- **Website addresses of old logins:** Newer logins carry a protected fingerprint of each website address, called a checksum. If it is missing or wrong, notchkey doesn't use that address. Some logins in older accounts were saved without one, and notchkey still accepts them, as the official Bitwarden apps do. For those logins, a dishonest server could remove the checksum and swap in another encrypted value from the same account without notchkey noticing. It can't read your logins or make up a new address this way.
