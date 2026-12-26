# notchkey

A fast, good-looking browser extension for self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden).

> **Status: design stage.** There is no working extension yet. This repo has a clickable mockup with invented data. Don't put real passwords in it. "notchkey" is a working name; the mockup still says "Vault".

<p>
  <img src="docs/images/popup-light.png" width="260" alt="Popup showing logins for the current site, light theme">
  <img src="docs/images/note-dark.png" width="260" alt="Secure note, dark theme">
  <img src="docs/images/favourites-light.png" width="260" alt="Favourites list, light theme">
</p>

## The idea

Every site gets its own cut key: a colour and a notch pattern made from its domain, never from your password. You recognise the site before you read it.

## What it should do

- Suggest the right login under the field, on Chrome and Firefox
- Offer to save new logins, and keep the offer when the page changes
- Stay unlocked for as long as you choose
- Warn you before filling a login that belongs to another site

## Try the mockup

Clone the repo and open `design/index.html` in a browser. There is nothing to build or install.

## Plan

- [x] Design: popup, on-page suggestions, save prompt, unlock, import
- [ ] Feasibility tests: staying unlocked, Vaultwarden sync, newer account encryption
- [ ] Extension for personal testing
- [ ] Security review
- [ ] Public release, then Android

## Docs

- [How we work](CONTRIBUTING.md): branches, commits and what must never be committed
- [Security](SECURITY.md)
- [Third-party fonts and icons](design/LICENSES.md)

## Licence

MIT, see [LICENSE](LICENSE). Fonts and icons keep their own licences.

Not affiliated with Bitwarden, Inc. or the Vaultwarden project.
