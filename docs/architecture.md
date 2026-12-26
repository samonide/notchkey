# Architecture

notchkey is a Manifest V3 browser extension for Chrome and Firefox built in TypeScript with minimal dependencies.

## What works today (Step 1)

- **Connect to a self-hosted Vaultwarden server:** HTTPS is required (plain HTTP is allowed only for `localhost`, `127.0.0.1`, and `[::1]`). Host permission is requested only for the server host you enter during setup. Because WebExtension match patterns cannot specify a port, the granted permission covers every port on that host.
- **V2 and V1 accounts:** Supports Vaultwarden 1.38+ V2 accounts (`COSE_Encrypt0` with `XAES-256-GCM` and `A256GCM`) and V1 accounts (`EncType 2` AES-256-CBC + HMAC-SHA256).
- **PBKDF2-SHA256 and Argon2id:** Both key derivation functions are supported (WebCrypto for PBKDF2, `@noble/hashes` for Argon2id).
- **Two-step verification:** Authenticator app (TOTP, provider `0`) works at sign-in. Other two-step methods return a clear "not supported yet" message.
- **Staying unlocked across background sleep:** The unwrapped user key lives only in `storage.session` (restricted to trusted extension contexts). Stopping and restarting the Chrome service worker or Firefox event page keeps the vault unlocked until the chosen deadline.
- **Auto-lock and lock reasons:** Locks on manual Lock, when "Stay unlocked for" (`4 hours`, `12 hours`, `7 days`, or `Until the browser closes`) expires (including after computer sleep), on browser restart, or when the server ends the session. The Locked screen states which reason occurred.
- **Offline unlock and sync:** Opening the vault with the server unreachable verifies the master password locally against the stored wrapped user key and decrypts the cached vault.
- **Per-item integrity:** MAC/AEAD integrity is checked before decrypting. A corrupted item shows an error row for that item without breaking the rest of the vault or overwriting server data.
- **Plain vault list and theme:** Shows decrypted item names and usernames in light or dark mode, usable by keyboard.

## What is not built yet

- Search, site matching, login detail view, clipboard copy, 2FA code display, and password generator (Step 2)
- On-page autofill suggestions and filling (Step 3)
- Save and update prompts (Step 4)
- Writing or modifying items on the server (Step 1 is strictly read-only)
- Non-authenticator two-step methods (WebAuthn/passkeys, email, Duo, YubiKey)
- Legacy `EncType 0` (unauthenticated AES-CBC without HMAC)

## Data storage and security boundary

| Storage area | Stored data | Plaintext vault data? |
| --- | --- | --- |
| `storage.session` (memory, trusted contexts only) | Unwrapped user key (`userKeyB64`, `userKeyVersion`), `accessToken`, `lockAt`, `stayDuration` | No (key and access token only; cleared on lock, timeout, or browser restart) |
| `storage.local` (disk) | `account` (`serverUrl`, `email`, `kdf`, `wrappedUserKey`, `deviceId`, `encryptedRefreshToken`), `syncCache` (raw encrypted ciphers + `syncedAt`), `prefs` (`stayDuration`, `theme`), `lockReason`, `stateEpoch` | No (all vault items and the refresh token remain encrypted on disk) |
| Never stored | Master password, decrypted passwords, decrypted vault items, plaintext refresh token | Never written to disk, logs, or sent to any server (only the PBKDF2 login hash goes to your server) |

Content scripts and web pages cannot access `storage.session` (`TRUSTED_CONTEXTS`). The background worker uses a fail-closed sender check (`src/background/security.ts`) that accepts messages only from this extension's own ID and known extension pages (`popup.html`), whether opened in a popup or a tab, and rejects web pages and content scripts.

## Module layout

- `src/crypto/`: WebCrypto KDF (`kdf.ts`), V1 EncType 2 encrypt-then-MAC (`enc-v1.ts`), V2 CBOR/COSE XAES-256-GCM and A256GCM (`cose.ts`), and vault decryption with per-item isolation (`vault.ts`)
- `src/api/`: HTTPS URL validation (`url.ts`) and read-only Vaultwarden HTTP client (`client.ts`)
- `src/lock/`: Pure lock and session state machine (`state.ts`)
- `src/background/`: MV3 service worker / event page (`index.ts`)
- `src/popup/`: Step 1 popup UI using `design/css/` tokens and components verbatim (`index.ts`, `keycut.ts`, `icons.ts`)
- `scripts/`: Build (`build.mjs`), unit tests (`test-unit.mjs`), and browser tests (`test-browsers.mjs`)
