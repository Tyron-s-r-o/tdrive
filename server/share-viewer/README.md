# Share viewer

The browser side of share links: static files the share listener serves.
It opens `https://<host>/p/<id>#<secret>` or `/f/<id>#<secret>`, derives the access token in
`tshare.wasm`, fetches ciphertext from the public API (§11.3) and decrypts in the browser.
Plain ES modules, no build step, no third-party code, no storage, no cookies.

| Path | Served as | What |
|---|---|---|
| `index.html` | `/p/{id}`, `/f/{id}` | the same bytes for every id |
| `sw.js` | `/sw.js` (module worker, scope `/`) | answers `/_v/<random handle>`: video/audio ranges (`206`) and downloads, decrypting block by block |
| `assets/viewer.js` | `/assets/viewer.js` | page: states, photo grid and lightbox, file list and single file, report form |
| `assets/tshare.js`, `objstream.js`, `sha256.js` | `/assets/…` | wasm glue, ranged/whole object reads, streaming SHA-256 (page and worker) |
| `assets/zip.js` | `/assets/zip.js` | "Download all": streaming store-only ZIP writer (CRC-32, data descriptors, ZIP64 when needed, safe unique names), used by the worker (streamed `/_v/<handle>` download) and by the page (in memory up to 512 MiB without a worker) |
| `assets/download.js` | `/assets/download.js` | safe download names and the `Content-Disposition: attachment` header (page and worker) |
| `assets/i18n.js`, `viewer.css`, `icon.svg` | `/assets/…` | EN + SK strings, styles, tab icon |
| `wasm/tshare.wasm` | `/assets/tshare.wasm` | built by `make share-wasm` (the server also looks it up in `wasm/`) |

Rules the code keeps (shares.md §2, §6.6, §11): the fragment is read once into the wasm module;
keys reach the worker only by `postMessage`; virtual URLs carry a random handle, answered only
for the page that registered it (downloads are navigations without a client id, so their handle
is single-use and expires after 60 s); only the §6.6 media types are shown inline, everything
else downloads; nothing a sender wrote is rendered as markup (`textContent`, `<bdi dir=auto>`,
bidirectional controls shown as `_`); downloads go through the worker by navigation (no frames,
CSP `frame-src 'none'`) and a whole-object download completes only after every segment's pinned
SHA-256 matched. Without a Service Worker (e.g. private windows), media and downloads up to
512 MiB are decrypted into a verified `Blob`.

## Test

`make test-viewer` runs the tests that need only Node.js.
`core/crates/tcore-app/tests/shares_viewer_e2e.rs` opens links made by the real core, served by the
real server, with the scripts in `test/e2e/`; set `TDRIVE_E2E_BROWSERS` to run them in Chrome and
Firefox as well (see the head of `test/e2e/browser.mjs`).
