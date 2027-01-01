# notchkey Benchmark Harness

Deterministic, zero-browser micro-benchmark and bundle-footprint CLI for measuring core runtime performance and shipped extension size.

## Usage

```bash
# Build Chrome & Firefox bundles first to include bundle + WASM measurements
BLOOD_BIN=/path/to/blood npm run build

# Emit JSON report (default 1000 synthetic .example.test items, 20 runs)
node scripts/bench/run-bench.mjs --items 1000 --runs 20 --json

# Emit GitHub-Flavored Markdown report
node scripts/bench/run-bench.mjs --items 1000 --runs 20 --md --out /tmp/bench.md
```

## What It Measures

1. **Bundle footprint (`dist/chrome`, `dist/firefox`)** — uncompressed and level-9 gzip byte sizes for `background.js`, `popup.js`, `content-inline.js`, `content-autosave.js`, `notchkey_core.wasm`, `psl.bin`, `wordlist.bin`, and total package size.
2. **Blood WASM core latency** (`p50`, `p95`, `p99`, `max`) — cold instantiate + index build, site-match query, and live search query over a deterministic synthetic `.example.test` vault (zero real user data).
3. **Generator & hygiene latency** — random password (20 chars), word phrase (5 words), local password health audit, and duplicate hygiene scan.
4. **Memory delta** — Node process RSS and heapUsed baseline vs peak during index + search.

If `dist/` has not been built, bundle footprint entries cleanly report `available: false` (`_Not built_`), and WASM timings are omitted until `notchkey_core.wasm` / `psl.bin` / `wordlist.bin` exist.

## Cloud Browser Metrics (GitHub Actions)

Local browser launches are intentionally excluded from this harness. Real browser popup-latency and page-load numbers are measured in **GitHub Actions cloud CI** via:

- `scripts/test-toolbar-popup.mjs` — cold/warm popup open latency and early-typing capture across Chromium and Firefox ESR.
- `scripts/test-browsers.mjs` — install/update permission checks, big-vault UI responsiveness (`__gap`), and end-to-end fill checks.

Final Wave 7B release numbers will be recorded in `docs/benchmarks.md` from cloud CI artifacts after UI wiring lands.
