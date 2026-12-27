# Architecture

notchkey is a Manifest V3 browser extension for Chrome and Firefox built in TypeScript with minimal dependencies.

## What works today (Step 1)

- **Connect to a self-hosted Vaultwarden server:** HTTPS is required (plain HTTP is allowed only for `localhost`, `127.0.0.1`, and `[::1]`). Host permission is requested only for the server host you enter during setup. Because WebExtension match patterns cannot specify a port, the granted permission covers every port on that host.
- **V2 and V1 accounts:** Supports Vaultwarden 1.38+ V2 accounts (`COSE_Encrypt0` with `XAES-256-GCM` and `A256GCM`) and V1 accounts (`EncType 2` AES-256-CBC + HMAC-SHA256). Sign-in states client version `2026.10.1`, the lowest Vaultwarden 1.38.0 accepts for V2. The signature keys and security state of a V2 account are not read or checked yet.
- **PBKDF2-SHA256 and Argon2id:** Both key derivation functions are supported (WebCrypto for PBKDF2, `@noble/hashes` for Argon2id).
- **Two-step verification:** Authenticator app (TOTP, provider `0`) works at sign-in. Other two-step methods return a clear "not supported yet" message.
- **Staying unlocked across background sleep:** The unwrapped user key lives only in `storage.session` (restricted to trusted extension contexts). Stopping and restarting the Chrome service worker or Firefox event page keeps the vault unlocked until the chosen deadline.
- **Auto-lock and lock reasons:** Locks on manual Lock, when "Stay unlocked for" (`4 hours`, `12 hours`, `7 days`, or `Until the browser closes`) expires (including after computer sleep), on browser restart, or when the server ends the session. The Locked screen states which reason occurred.
- **Offline unlock and sync:** Opening the vault with the server unreachable verifies the master password locally against the stored wrapped user key and decrypts the cached vault.
- **Time limits:** Every server request ends in a clear message if the server goes quiet (see below).
- **Plain refusals:** "Email or master password is wrong." appears only when the server says exactly that. A disabled account, an SSO-only server, an unverified email address, a client version refusal and any other refusal each get their own message. Text from the server is never shown.
- **Why a vault is not in sync:** An open cached vault says "Can’t reach" only for network failures and time limits. If the server refused the sign-in or had a fault, the note says that instead. The note stays until a sign-in or sync works, or the vault is locked. When only the master password can bring sync back, the note offers "Sign in again" and the sync button is hidden. A disabled account does not open at all.
- **Leaving a sign-in:** Replies that arrive after the user went back, locked, signed out or switched account are ignored. A late reply to a settings change only updates what is shown as in force. Going back also tells the background part, which drops that sign-in, or undoes it if it had just finished. Each sign-in has its own random ID, so a vault opened in another notchkey tab is left alone. A setup form left open in another tab can’t replace an account that is already here.
- **Interrupted requests:** If the browser stops the background part before it answers, the popup asks for the true state, shows it, and lets the user try again. The master password stays in the input field for that, and nowhere else. It is cleared after a wrong password, on unlock, on lock, on account switch and when the popup closes.
- **Per-item integrity:** MAC/AEAD integrity is checked before decrypting. A corrupted item shows an error row for that item without breaking the rest of the vault or overwriting server data.
- **Large vaults:** `unlimitedStorage` lets the encrypted copy grow past the 10 MB Chrome gives an extension. It adds no install warning in Chrome or Firefox, and the browser tests check that.
- **No room on the disk:** If the browser can’t write, notchkey says so, and the saved vault and its sync date stay as they were. Safety never waits for the disk:
  - Locking for any reason clears the key from memory first. A lock reason that can’t be saved is kept in session memory.
  - A shorter "Stay unlocked for" counts at once. A longer one counts only once it is saved. The screen shows what is in force.
  - Signing out removes the account and vault, then checks that they are gone, because Firefox can report success without removing anything. If single entries can’t be deleted, the whole extension storage is wiped, which Chrome allows on a full disk. If the data is still there, the Locked screen says so, the vault can’t be unlocked, and notchkey tries again each time it is used.
  - Chrome can keep refusing to write after there is room again, until it restarts. The message says to try that.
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
| `storage.session` (memory, trusted contexts only) | Unwrapped user key (`userKeyB64`, `userKeyVersion`), `accessToken`, `lockAt`, `stayDuration`, `serverNote` (why the vault is not in sync), `signInId` (random, which sign-in opened the vault), `unsaved` (lock reason, state counter or unfinished sign-out that could not be written to disk) | No (key, access token and session details only; cleared on lock, timeout, or browser restart) |
| `storage.local` (disk) | `account` (`serverUrl`, `email`, `kdf`, `wrappedUserKey`, `deviceId`, `encryptedRefreshToken`), `syncCache` (raw encrypted ciphers + `syncedAt`), `prefs` (`stayDuration`, `theme`), `lockReason`, `stateEpoch`, `signingOut` (only while a sign-out is unfinished) | No (all vault items and the refresh token remain encrypted on disk) |
| Never stored | Master password, decrypted passwords, decrypted vault items, plaintext refresh token | Never written to disk, logs, or sent to any server (only the PBKDF2 login hash goes to your server) |

Content scripts and web pages cannot access `storage.session` (`TRUSTED_CONTEXTS`). The background worker uses a fail-closed sender check (`src/background/security.ts`) that accepts messages only from this extension's own ID and known extension pages (`popup.html`), whether opened in a popup or a tab, and rejects web pages and content scripts.

## Limits on server requests

| Request | Time | Size | Why |
| --- | --- | --- | --- |
| Prelogin, token refresh | 15 s for the whole reply | 1 MiB | Small lookups on the server |
| Sign-in | 25 s for the whole reply | 1 MiB | Vaultwarden can wait up to 15 s on its mail server before it answers |
| Sync | 25 s without any data, 4 minutes in total | 64 MiB | A big vault takes time to build. The 25 s start again with every piece that arrives. Chrome ends any single task after 5 minutes, so 4 leaves room for the requests before it |

Waiting without an answer always ends before 30 s, when Chrome stops a background part whose request has no answer yet and Firefox stops an idle one. Firefox also counts waiting for the network as idle, so each new request and each arriving piece of a sync makes a harmless extension call that restarts its clock. A silent server cannot keep the background part running.

No answer in time counts as "server unreachable". A sync that is too big or takes too long in total gets its own message. The cached vault still opens in every case, and a stopped sync never changes it.

Redirects are never followed, not even on the same host. Following one could hand the login hash or a refresh token to another server. The user is asked for the final address instead. Requests skip the browser cache, so a fixed redirect is not remembered.

## Module layout

- `src/crypto/`: WebCrypto KDF (`kdf.ts`), V1 EncType 2 encrypt-then-MAC (`enc-v1.ts`), V2 CBOR/COSE XAES-256-GCM and A256GCM (`cose.ts`), and vault decryption with per-item isolation (`vault.ts`)
- `src/api/`: HTTPS URL validation (`url.ts`) and read-only Vaultwarden HTTP client (`client.ts`)
- `src/lock/`: Pure lock and session state machine (`state.ts`)
- `src/background/`: MV3 service worker / event page (`index.ts`)
- `src/popup/`: Step 1 popup UI using `design/css/` tokens and components verbatim (`index.ts`, `keycut.ts`, `icons.ts`)
- `scripts/`: Build (`build.mjs`), unit tests (`test-unit.mjs`), and browser tests (`test-browsers.mjs`)

## Recovery Notes
- **Dead refresh token & silent server on unlock**: Before opening the vault in session memory, `handleUnlock` checks the saved refresh token with the server, waiting at most 3 s. If the server answers within 3 s and rejects the token, `handleUnlock` performs at most one password sign-in in the same attempt (without opening the vault prematurely) so a dead session never prompts twice and a disabled account never opens. If the server accepts the connection and stays silent past 3 s, the saved vault opens from memory and the check finishes in the background: a later OK syncs and clears the note, a dead session locks with `session_ended`, and a disabled account locks with `disabled` and stays shut afterwards.
- **Full-disk unlock**: On a full disk, `handleUnlock` still opens the saved vault from session memory with the chosen lock time and shows the disk-space note, while sign-in still refuses cleanly and an unfinished sign-out screen hides the password field and shows only "Sign out again".
  - **Firefox**: unsaved state and any stale lock reason are written to disk on the next read once space is free.
  - **Chrome**: once a write is refused, Chrome cannot write again until it restarts, and restarting clears what was held in session memory. An old lock reason can therefore come back after the restart, including "disabled" for a re-enabled account, until one online unlock.
  - **Both browsers**: the same happens if the browser closes while the disk is still full. Shortening the stay-unlocked time on a full disk takes effect at once for the open vault, but the saved choice stays as it was, and the popup says it could not save.
- **Chrome storage recovery after a full disk**: After Chrome runs out of disk space, its LevelDB log for `storage.local` can stay damaged after a restart and silently drop later writes on every subsequent restart.
  - **Both browsers**: signing out, switching account, and resetting always call `storage.local.clear()`, verify the account and vault cache (plus any Chrome backup files) are gone, and keep only preferences, `stateEpoch`, and (on Chrome) `storageGen`. If anything remains, it stays marked as an unfinished sign-out.
  - **Chrome only**: a tiny clean marker (`nk-clean`) and write counter (`nk-gen`) live in OPFS (`navigator.storage.getDirectory()`), with no new permissions and no plaintext vault data or keys. Any `storage.local` write or remove failure deletes `nk-clean` (which still works at 0 bytes free). If writing `nk-gen` or `nk-clean` fails (or is skipped by the 1 s OPFS write-failure cooldown), notchkey marks the session suspect and deletes `nk-clean` without marking the running session damaged (so saves that still work are not falsely refused); while suspect is set, `recordGen` retries deleting `nk-clean` and never recreates it until a completed repair (`markClean`) clears the mark. On the next start, if `nk-clean` is missing or `storageGen` is behind `nk-gen`, the next write backs up the current encrypted snapshot to OPFS (`nk-backup.tmp` renamed atomically to `nk-backup.json`), clears `storage.local`, restores the snapshot, verifies full content per key, confirms the backup is deleted, and recreates `nk-clean` inside the single write queue. New state is always written after healing finishes.
  - **Safety and crash recovery**: `lock`, `signOut`, and `resetLocal` clear the session key before waiting behind the write queue. Every OPFS call inside the queue has a hard time limit (metadata 2 s, backup read/write 3 s); after one times out, notchkey skips OPFS for the rest of that background session so nothing behind it hangs, and aborts or removes any late-finishing temp/backup file without clearing `storage.local`. On background startup, notchkey checks once for a pending `nk-backup.json` (and retries after a failed restore). If `storage.local` already holds a complete healthy account, OPFS errors never hide it. Backups are tied to their originating `gen`, `epoch`, and `deviceId`, so older backups are ignored and deleted. When `signingOut` is set, notchkey never restores a backup and only attempts deletion. Sign-out and reset always clear `storage.local` even if a backup cannot be deleted or OPFS cannot be opened, keeping `signingOut: true` and showing the unfinished sign-out note and "Sign out again" button (even without an account) so a signed-out account can never return. If restore fails for lack of space or the backup is unreadable with no complete account in `storage.local`, the popup shows the "notchkey can’t read its saved data" screen with Try again and Reset, never an empty setup screen. If the popup's reset fallback runs, it also deletes all OPFS files and checks they are gone.
  - **Known limits**: if Chrome is killed before notchkey catches the first full-disk error or finishes deleting `nk-clean`, the first write after restart can be lost before `nk-gen > storageGen` detects and heals on the following restart. After an OPFS timeout, nothing touches OPFS again in that background session (including deleting `nk-clean`), so a write on an already-damaged store during that session can be lost before healing. If deleting `nk-clean` fails transiently and the background part stops before another write, the in-memory suspect mark is cleared until the next write failure or mismatch. An upgrade from an older version whose Chrome store was already damaged cannot be detected until the next write error, sign-out, or restart counter mismatch. If the disk is too small for the backup during healing, nothing is cleared, the couldn't-save note is shown, and healing waits for a later user action (no timer or retry loop).
  - **Firefox**: keeps its existing storage path apart from using `storage.local.clear()` on sign-out and switch account; OPFS is not used.
- **Unreadable local storage**: If the popup's initial `getState` fails, it renders a recovery screen ("notchkey can’t read its saved data") with a Try again button and, if it keeps failing, a two-step local-only reset (focusing Cancel and ignoring a held Enter). The reset goes through the background (`resetLocal` inside `enqueueWrite`), which clears the session key first, cancels running sign-ins, clears local storage, verifies the data is gone, and keeps a monotonic `stateEpoch`. If clearing fails, `resetLocal` marks `signingOut: true` so unlocking stays blocked until removal finishes. Only if the background does not answer at all does the popup fall back to clearing session and local storage (and Chrome OPFS files) itself, verifying empty, and writing a fresh `stateEpoch` so a background waking up later cannot restore old data. If clearing storage fails, the screen switches to remove-and-reinstall guidance instead of offering a broken button.
