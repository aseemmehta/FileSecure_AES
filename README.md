# filesecure-web

Browser-based file encryption. AES-128 / AES-256 in GCM mode, chunked, using only the Web Crypto API.
The file, the password and the key never leave the user's computer.

Status: **Phase 4** (core + chunked file I/O + Web Worker + tool page UI).
Next: Phase 5 (landing page, GA4, cookie banner), Phase 6 (hardening, deploy).

## Try it on your computer

    python3 -m http.server 8000        # any static file server works; run it in this folder
    # open  http://localhost:8000/app/  in Chrome or Edge

`localhost` counts as a secure page, so Web Crypto works. Opened over plain `http` on any other address it will not.
Opening `app/index.html` straight from disk (`file://`) does not work, because modules and workers need a server.

## Layout

| Path | What |
|---|---|
| `app/` | The tool page: `index.html`, `style.css`, `js/` (UI logic: `main.js`, plus small pure modules) |
| `src/core/` | Crypto core: header, keys, chunks, `Encryptor` / `Decryptor`, in-memory helpers |
| `src/io/` | Chunked reading and writing: `FileSource`, `FileSystemSink` (disk), `MemorySink` (fallback), `encryptStream`, `prepareDecrypt` |
| `src/worker/`, `src/client.js` | Web Worker and `CryptoClient`, the only thing the UI talks to |
| `vendor/zxcvbn-ts/` | Password strength library, one file, served from our own site (see its README) |
| `vendor/eff-diceware/` | EFF wordlist for the passphrase button (see NOTICE.md) |
| `docs/FORMAT_SPEC.md` | The `.fsec` file format (version 1) |
| `reference/fsec_ref.py` | Independent Python implementation of the spec |
| `tests/*.test.js` | Node tests: core, vectors, Python cross-check, pipeline, worker, UI logic |
| `tests/browser/` | Real-Chromium tests: `run.mjs` (core + worker), `ui.mjs` (the page), `memprobe.mjs` (memory probe) |

## Tests

Needs Node 20+ (tested on 22). The Python cross-checks need `python3` and `pip install cryptography`
(they are skipped if these are missing).

    npm test               # Node tests
    npm run bench          # speed test of the core (Node)
    npm i                  # once, for the browser tests (puppeteer-core, a bundled Chromium, axe-core)
    npm run test:browser   # core + worker in real Chromium, real file handles (OPFS), Python cross-check
    npm run test:ui        # the page: scripted clicks, accessibility audit, layout, cancel, limits
    SHOTS_DIR=./shots npm run test:ui    # also save screenshots

## The tool page

- Screens: Home, Encrypt, Decrypt, progress, done. Light and dark follow the system setting. English only.
- Encrypt: AES-256 (default) or AES-128. Password (zxcvbn rating Good or better, at least 14 characters, local checks only)
  or a random key (shown once, with Copy and Download, and a "I saved it" box before the button works).
- Decrypt: reads the header to ask for a password or a key, checks it first (`Check`), shows the real file name and size,
  then `Decrypt and save`. The Save dialog opens from the button click (browsers require this).
- Chromium: the result is written to the chosen file. Other browsers: the result is kept in memory (limit 200 MiB,
  `src/io/capabilities.js`) and offered as a download.
- Big files: warning from 10 GiB, wake lock and a "leave page?" prompt while a job runs, Cancel at any time.
- Password fields are cleared after a successful job and when leaving a screen. No cookies, no local storage.
- Ready for a strict Content Security Policy: no inline scripts, no inline styles, no external requests
  (the tests check that every request goes to our own files).

## Use the library without the page

See the examples in the top of `src/client.js`, or:

```js
import { CryptoClient, detectCapabilities } from './src/index.js';
const client = CryptoClient.create();
const job = client.encrypt({ file, handle, alg: 256, mode: 'password', secret: password }, { onProgress });
const { outName, bytes, blob } = await job.promise;
```

## Behaviour to rely on

- **Disk path (Chromium):** output goes to a hidden swap file and replaces the real file only when everything succeeded.
  A cancelled or failed job leaves the target as it was.
- **Wrong password** is reported in the first decrypt step, before any output is written. A cut-off or extended file is
  also caught there. Changed data in the middle is caught while decrypting, and each chunk is checked before it is written.
- Secrets sent to the worker as `Uint8Array` (random key mode) are wiped there after use.
  A password string cannot be wiped in JavaScript.
- The MIME type stored inside a file is not trusted. Decrypted downloads always use `application/octet-stream`.
