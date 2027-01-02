# notchkey

A fast, good-looking browser extension for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden).

> **Status: 0.5.0-beta (ready for daily personal testing).** No public store release yet. External security review is still pending, so keep encrypted backups of any vault that matters.

<p>
  <img src="docs/images/popup-light.png" width="260" alt="Popup showing logins for the current site, light theme">
  <img src="docs/images/note-dark.png" width="260" alt="Secure note, dark theme">
  <img src="docs/images/favourites-light.png" width="260" alt="Favourites list, light theme">
</p>

## The idea

Every site gets its own cut key: a colour and a notch pattern made from its domain, never from your password. You recognise the site before you read it.

## What works now

- Opens a full-page onboarding tab (`popup.html?onboarding=1`) automatically on first install (never on update), centered cleanly at 400 px with your first setup screen
- Connect to a self-hosted Vaultwarden server (HTTPS by default; plain HTTP works directly for localhost and stops behind an explicit warning screen for other addresses). Manifests declare install-time `host_permissions` (`https://*/*`, `http://*/*`) so browsers show their standard site-access warning at install instead of a second popup when connecting. Self-signed HTTPS certificates must be trusted by your browser (Chrome blocks extension background requests to untrusted certificates even after clicking past the tab warning).
- Unlock V2 (COSE/XAES-256-GCM) and V1 (AES-256-CBC + HMAC-SHA256) accounts, with PBKDF2 or Argon2id
- Optional custom PIN unlock (5-character minimum, PBKDF2-SHA256 at 600,000 iterations, wiped after 5 wrong tries) alongside master password reprompt verified locally
- Authenticator app (TOTP) two-step verification at sign-in; other two-step methods (WebAuthn/passkeys, email, Duo, YubiKey) return "not supported yet"
- Expanded auto-lock presets (until browser closes, 15 minutes, 1 hour, 4 hours, 12 hours, 24 hours, 7 days, or custom minutes from 1 to 10080) with opt-in idle lock (`idle` permission), persisting across Chrome service worker and Firefox event page restarts
- Open the cached encrypted vault when the server is unreachable
- Light and dark themes across popup, detail, generator, tools, fill, and save screens
- Blood WebAssembly core (`notchkey_core.wasm`) for memory-only site matching (with the bundled Public Suffix List) and multi-word Unicode search, built reproducibly from source with zero host imports
- Popup home view with current-site matching (`activeTab` only), key-cut site plate, HTTP downgrade warning, and scrolling for sites with more than 3 logins
- Instant multi-word Unicode search with escaped highlighting, request ordering, exact-host-first ranking, persistent sort, and full keyboard navigation (arrows, Enter, Escape, `/`, tab arrows; in Firefox, Escape always closes the popup)
- Browsing tabs for Recent (newest first, up to 20, encrypted on this device with the vault key), Logins (with letter headings), Favourites, Cards, Notes, and Other (identity/SSH keys when present)
- Inline autofill on web pages with the 3-notch field icon inside a closed Shadow DOM, plus click-from-popup fill (`activeTab` and `scripting`) and identifier choice support
- Automatic save and update prompts on web form submit using encrypted session drafts, plus personal login add/edit in the popup
- Secure Notes, Cards, and Identities create and edit flows, with non-blocking Luhn checks and click-only Card and Identity fill (CVV and government ID fields off unless explicitly enabled)
- Trash and Folders management (create, rename, delete folder, restore, and permanent delete with explicit confirmation)
- Custom fields (text, hidden, and boolean; hidden fields revealed one at a time) and per-URI match modes (default, domain, host, starts-with, exact, never; regex disabled)
- Shared organisation logins: open, view, fill, copy, and create or edit when permitted, respecting `viewPassword: false`
- Opt-in WebAuthn ES256 passkey creation and sign-in (off by default in Settings, with per-site exclusions and fallback to device/browser passkeys when locked or declined)
- Full-tab desktop dashboard (`tab.html`) opened from the popup for browsing, search, item editing, trash, folders, tools, and settings
- Vault Health audit run locally with zero plaintext passwords in output and opt-in HIBP prefix-only breach checks
- Masked email aliases generated locally with opt-in provider integration
- Encrypted JSON export plus CSV and JSON import with preview and deduplication
- Vault Hygiene: duplicate detection, safe non-destructive merge preview and execution, local archiving, and SSO login classification badges
- Local custom icons (PNG and WebP, stored locally with zero network fetches)
- Full item detail view: username, password on request (auto-hides after 30 s, distinguishes letters, digits, symbols, and leading/trailing spaces), live 2FA codes (WebCrypto HMAC TOTP, key stays in background), addresses (with missing-HTTPS badge), notes, custom fields, and master password reprompt
- Keyboard shortcuts (`Ctrl+Shift+L` / `Command+Shift+L` to autofill, `Alt+Shift+K` to lock), opt-in context menus (`contextMenus` permission), and opt-in clipboard auto-clear (`clipboardWrite` permission; Chrome uses an offscreen document)
- 400 px popup layout with short-window scrolling rules (`@media (max-height: 480px)`) for Chrome at 200% zoom
- One-press copy buttons on the home plate and item detail (username, password, 2FA code without middle space, hidden fields, addresses, notes)
- Password generator: random passwords (8 to 64 characters) or word phrases (3 to 8 words), made in the background and kept only in popup memory until you leave the screen

See [docs/architecture.md](docs/architecture.md) for details and [SECURITY.md](SECURITY.md) for known limits.

## Build and test

Requires Node.js 20+ and Blood `0.0.23` (version, download URL, and SHA-256 checksum are pinned in `core/toolchain.json`).

```sh
npm ci
npm run typecheck
npm test
npm run build
npm run package
```

If Blood is not installed, `npm run build` exits with a plain message showing the exact download URL and checksum from `core/toolchain.json`. `npm run build` compiles `notchkey_core.wasm`, `psl.bin`, and `wordlist.bin` and outputs loadable Manifest V3 extensions to:

- `dist/chrome/` (Chrome / Chromium: load unpacked via `chrome://extensions`)
- `dist/firefox/` (Firefox: load temporary add-on via `about:debugging`)
- `dist/release/` (from `npm run package`: `notchkey-<version>-chrome.zip`, `notchkey-<version>-firefox.zip`, and `SHA256SUMS.txt` with `manifest.json` at each archive root, using the version in `package.json`)

Tested with current Firefox and the current ESR. In Firefox 140 ESR, which Mozilla no longer supports, the popup sometimes opens without the cursor, and a click on the search box fixes it.

## Try the design mockup

Open `design/index.html` in a browser to browse the full clickable UI mockup (invented data only).

## Releases

Tagged builds and checksums are published on [GitHub Releases](https://github.com/samonide/notchkey/releases).

- **0.5.0-beta**: inline autofill (3-notch icon, closed Shadow DOM), auto-save prompts, custom PIN unlock, opt-in ES256 passkeys, full-tab desktop dashboard (`tab.html`), Secure Notes / Cards / Identities CRUD with click-only fill, Vault Health (opt-in HIBP), masked email aliases, encrypted JSON export and CSV/JSON import, Vault Hygiene (duplicates, safe merge, local archive, SSO badges), local custom icons, Trash and Folders, custom fields, URI match modes (regex disabled), shared organisation logins (open/view/fill/copy/create/edit), keyboard shortcuts, opt-in context menus and clipboard auto-clear, and expanded auto-lock presets.
- **v1.0.0**: initial milestone with connect, unlock, stay unlocked, sync, popup home, search, login detail, copy, 2FA codes, generator, shared login viewing, popup fill, personal login add/edit, onboarding tab, install-time host permissions, and release ZIP packaging.

## Plan

- [x] Design: popup, on-page suggestions, save prompt, unlock, import
- [x] Feasibility tests: staying unlocked, Vaultwarden sync, V2 encryption
- [x] Core Vaultwarden connect, unlock, search, detail, copy, 2FA, generator, popup fill, and packaging
- [x] Autofill, auto-save, PIN unlock, opt-in ES256 passkeys, full-tab desktop dashboard, Notes/Cards/Identities with click-only fill, Tools (Health, Aliases, Import/Export, Hygiene, Custom Icons), Vault Ops (Trash, Folders, Custom Fields, URI match modes, Shared Org logins), shortcuts/context menus/clipboard auto-clear, and expanded auto-lock presets
- [ ] External security review and public store release

### Still planned

- Additional sign-in 2FA methods (WebAuthn/passkeys, email, Duo, YubiKey)
- Dedicated AMO add-on ID for Firefox store publishing

## Docs

- [Architecture](docs/architecture.md): what works, what doesn't, and where data lives
- [How we work](CONTRIBUTING.md): branches, commits and what must never be committed
- [Security](SECURITY.md)
- [Third-party licences](NOTICE) and [design assets](design/LICENSES.md)

## Licence

MIT, see [LICENSE](LICENSE). Fonts, icons, and third-party notices keep their own licences.

Not affiliated with Bitwarden, Inc. or the Vaultwarden project.
