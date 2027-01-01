# Wave 6A Isolated Passkeys Spike (`T2 #4`)

This directory is an **isolated spike** with **zero edits** to `src/`, `scripts/`, or extension manifests. Do not wire any module here into `src/` until security review and browser hardware-key QA pass.

## Modules

- `rp-id.ts`: Strict WebAuthn Level 2/3 RP ID and origin validation (`https:` only, plus `http://localhost` / `http://127.0.0.1` / `http://[::1]` loopback; rejects IP literals as RP IDs; rejects single-label and PSL public suffixes; enforces dot-bounded suffix match against the origin host).
- `cbor-webauthn.ts`: WebCrypto ES256 (P-256) key generation, COSE EC2 public key encoding (`kty: 2, alg: -7, crv: 1`), `authenticatorData`, `clientDataJSON`, `attestationObject` (`none` and self-signed `packed`), and ASN.1 DER ECDSA signing.
- `fido2-record.ts`: Bitwarden/Vaultwarden `fido2Credentials` schema validation/serialization (`credentialId`, `keyType: 'public-key'`, `keyAlgorithm: 'ECDSA'`, `keyCurve: 'P-256'`, PKCS#8 base64url `keyValue`, `rpId`, `userHandle`, `userName`, `counter`, `rpName`, `userDisplayName`, `discoverable`, `creationDate`), secret-free `toPublicFido2Summary()`, and end-to-end `createPasskeyCredentialRecord()` / `createPasskeyAssertion()`.
- `fallback-bridge.ts`: Opt-in (default OFF) fallback-safe bridge contract reusing `inlineSiteKeyFromUrl` / `isSitePaused` / `normalizeRawSiteKey` from `src/background/inline.ts`. Immediately delegates to native `navigator.credentials.create/get` when disabled, site excluded, RP ID invalid, vault locked, `excludeCredentials` matches, zero matching credentials (including `mediation: 'conditional'`), user chooses native/cancels, or `FallbackRequestedError` is thrown. Never swallows errors from the native authenticator.

## Browser & MV3 Main-World Injection Risks (Open Safety Questions)

1. **Untrusted MAIN-world execution:** Intercepting `navigator.credentials.create/get` requires running in the page's `MAIN` world. Malicious page JS can inspect, wrap, or spoof `window.postMessage` traffic, tamper with prototypes (`ArrayBuffer`, `Uint8Array`, `Promise`), or race `document_start` injection. Any future bridge must keep private keys (`keyValue`) strictly inside the background service worker and treat every MAIN-world payload as untrusted.
2. **No standard WebExtension Passkey Provider API:** Chrome and Firefox MV3 do not expose an OS-level Credential Provider API to extensions (unlike macOS/iOS/Android/Windows). Monkey-patching `navigator.credentials` can conflict with browser-native passkey prompts, conditional UI (`mediation: 'conditional'`), and competing password managers.
3. **Cross-origin iframes & `allow="publickey-credentials-get"`:** Top-frame-only scripts miss legitimate RP iframes, while `allFrames: true` expands attack surface and complicates trusted user-gesture verification.
4. **Hardware-key / YubiKey safety:** Any bug in the interceptor must never swallow `FallbackRequestedError`, suppress `NotAllowedError`, or prevent fallback to CTAP2 security keys / platform authenticators.
5. **Counter & sync races:** Synced passkeys use `counter: '0'` or incrementing counters across devices; concurrent logins without server-side counter merge can trip strict RP clone detection.

## Recommendation for Wave 6B Gate

Keep this spike **unwired and default OFF** until:
- Independent security review approves a MAIN <-> ISOLATED <-> background message authentication design (origin/frame/nonce/rate-limit parity with `inline.ts`).
- Cloud/manual QA tests real YubiKey/CTAP2 + virtual WebAuthn fallback flows across Chrome and Firefox without breaking conditional UI or hardware keys.
