# notchkey

A fast, good-looking browser extension for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden).

> **Status: pre-release (v1 personal testing).** No public store release yet. Don't use with a production vault until security review is complete.

<p>
  <img src="docs/images/popup-light.png" width="260" alt="Popup showing logins for the current site, light theme">
  <img src="docs/images/note-dark.png" width="260" alt="Secure note, dark theme">
  <img src="docs/images/favourites-light.png" width="260" alt="Favourites list, light theme">
</p>

## The idea

Every site gets its own cut key: a colour and a notch pattern made from its domain, never from your password. You recognise the site before you read it.

## What works now

- Connect to a self-hosted Vaultwarden server (HTTPS only, except localhost). Self-signed HTTPS certificates must be trusted by your browser (Chrome blocks extension background requests to untrusted certificates even after clicking past the tab warning).
- Unlock V2 (COSE/XAES-256-GCM) and V1 (AES-256-CBC + HMAC-SHA256) accounts, with PBKDF2 or Argon2id
- Authenticator app (TOTP) two-step verification at sign-in; other two-step methods (WebAuthn/passkeys, email, Duo, YubiKey) return “not supported yet”
- Stay unlocked across Chrome service worker and Firefox event page restarts, with exact auto-lock deadlines (4 hours, 12 hours, 7 days, or until browser closes)
- Open the cached encrypted vault when the server is unreachable
- Light and dark themes across popup, detail, generator, fill, and save screens
- Blood WebAssembly core (`notchkey_core.wasm`) for memory-only site matching (with the bundled Public Suffix List) and multi-word Unicode search, built reproducibly from source with zero host imports
- Popup home view with current-site matching (`activeTab` only), key-cut site plate, HTTP downgrade warning, and scrolling for sites with more than 3 logins
- Instant multi-word Unicode search with escaped highlighting, request ordering, and full keyboard navigation (arrows, Enter, Escape, `/`, tab arrows; in Firefox, Escape always closes the popup)
- Browsing tabs for Recent (newest first, up to 20, encrypted on this device with the vault key), Logins (with letter headings), Favourites (read-only), Cards, Notes, and Other (identity/SSH keys when present)
- Full login detail view: username, password on request (auto-hides after 30 s, distinguishes letters, digits, symbols, and leading/trailing spaces), live 2FA codes (WebCrypto HMAC TOTP, key stays in background), addresses (with missing-HTTPS badge), notes, custom fields (hidden fields revealed one at a time), passkey notice, master password reprompt verified locally, and `viewPassword: false` enforcement
- Shared organisation logins can be opened, viewed, filled, and copied (respecting `viewPassword: false`); editing shared logins is not built yet
- Fill logins into the active page from the popup (`activeTab` and `scripting` only, no broad host permissions); suggestions on the page itself are not built yet
- Add and edit personal logins in the popup with encrypted session drafts; automatic save and update prompts on web form submit are not built yet
- 400 px popup layout with short-window scrolling rules (`@media (max-height: 480px)`) for Chrome at 200% zoom
- One-press copy buttons on the home plate (username, password, 2FA code) and item page (username, password, 2FA code without middle space, hidden fields, addresses, notes) using `navigator.clipboard.writeText` with no extra clipboard permissions; copied values stay on the OS clipboard until you replace them (no auto-clear and never reads the clipboard)
- Password generator: random passwords (8 to 64 characters) or word phrases (3 to 8 words), made in the background and kept only in popup memory until you leave the screen

See [docs/architecture.md](docs/architecture.md) for details and [SECURITY.md](SECURITY.md) for known limits.

## Build and test

Requires Node.js 20+ and Blood `0.0.23` (version, download URL, and SHA-256 checksum are pinned in `core/toolchain.json`).

```sh
npm ci
npm run typecheck
npm test
npm run build
```

If Blood is not installed, `npm run build` exits with a plain message showing the exact download URL and checksum from `core/toolchain.json`. `npm run build` compiles `notchkey_core.wasm` and `psl.bin` and outputs loadable Manifest V3 extensions to:

- `dist/chrome/` (Chrome / Chromium: load unpacked via `chrome://extensions`)
- `dist/firefox/` (Firefox: load temporary add-on via `about:debugging`)

Tested with current Firefox and the current ESR. In Firefox 140 ESR, which Mozilla no longer supports, the popup sometimes opens without the cursor, and a click on the search box fixes it.

## Try the design mockup

Open `design/index.html` in a browser to browse the full clickable UI mockup (invented data only).

## Plan

- [x] Design: popup, on-page suggestions, save prompt, unlock, import
- [x] Feasibility tests: staying unlocked, Vaultwarden sync, V2 encryption
- [x] Step 1: project setup, connect to server, unlock, stay unlocked, sync
- [x] Step 2: popup home, search, login detail, copy, 2FA codes, generator, shared login viewing
- [ ] Step 3: filling from the popup (done); suggestions on the page (not built)
- [ ] Step 4: adding/editing personal logins in the popup (done); save and update prompts on web form submit (not built)
- [ ] Security review and public release

## Docs

- [Architecture](docs/architecture.md): what works, what doesn't, and where data lives
- [How we work](CONTRIBUTING.md): branches, commits and what must never be committed
- [Security](SECURITY.md)
- [Third-party licences](NOTICE) and [design assets](design/LICENSES.md)

## Licence

MIT, see [LICENSE](LICENSE). Fonts, icons, and third-party notices keep their own licences.

Not affiliated with Bitwarden, Inc. or the Vaultwarden project.
