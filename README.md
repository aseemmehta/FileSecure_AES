# filesecure-web

Browser-based file encryption. AES-128 / AES-256 in GCM mode, chunked, using only the Web Crypto API.
The file, the password and the key never leave the user's computer.

Status: **Phase 5** (core, chunked file I/O, Web Worker, tool page, landing page, privacy page, consent banner + GA4).
Next: **Phase 6** (hardening, final checks, deploy). See "Before you publish" below.

## Try it on your computer

    python3 -m http.server 8000        # any static file server works; run it in this folder
    # open  http://localhost:8000/      the landing page
    #       http://localhost:8000/app/  the tool

`localhost` counts as a secure page, so Web Crypto works. Opened over plain `http` on any other address it will not.
Opening the files straight from disk (`file://`) does not work, because modules and workers need a server.
Use Chrome or Edge for the full experience (big files, Save dialog).

## Run with Docker

    docker compose up --build
    # open http://localhost:8080/

This serves the same static site with nginx (no build step, no backend).

## Layout

| Path | What |
|---|---|
| `index.html`, `privacy.html` | Landing page and privacy page. Plain HTML, own security policy, no inline scripts or styles |
| `app/` | The tool page (`index.html`, `style.css`, `js/`). `js/boot.js` refuses to run inside a frame, then calls `start()` in `js/main.js` |
| `assets/css/` | `tokens.css` (colors, light/dark), `fonts.css`, `site.css` (landing and privacy) |
| `assets/js/` | `config.js` (**your settings**), `site.js`, `theme-init.js`, `theme.js`, `analytics.js`, `consent.js` |
| `assets/fonts/` | Hanken Grotesk (SIL Open Font License, see `OFL-LICENSE.txt`), served from our own site |
| `src/core/`, `src/io/`, `src/worker/`, `src/client.js` | Crypto core, chunked file I/O, Web Worker, `CryptoClient` |
| `vendor/` | `zxcvbn-ts` (password strength) and the EFF wordlist, each with its own README / NOTICE |
| `docs/FORMAT_SPEC.md` | The `.fsec` file format (version 1) |
| `reference/fsec_ref.py` | Independent Python implementation of the spec |
| `tests/` | Node tests (`*.test.js`) and real-Chromium tests (`tests/browser/`) |

All links in the pages are relative, so the site works at the top level and under a sub-folder such as `/repo-name/`
(GitHub project pages). Renaming the repo does not break anything inside the site.

## Settings: `assets/js/config.js`

Three values. Empty means the feature is off.

| Value | Example | If empty |
|---|---|---|
| `GA_ID` | `'G-ABCD123456'` | No analytics at all: no banner, no footer link, nothing from Google. The privacy page says so |
| `REPO_URL` | `'https://github.com/USER/REPO'` | "Source code" and "read the spec" links stay hidden. The spec link assumes the default branch is `main` |
| `ISSUES_URL` | `'https://github.com/USER/REPO/issues'` | "Report a problem" stays hidden. The privacy page shows "A contact link will be added here." |

Only `https://` links are accepted.

## Analytics and the consent banner

- Nothing is loaded from Google until the visitor presses **Allow**. Allow and Decline look the same on purpose.
- With Allow: ad storage, ad user data, ad personalization and Google signals stay **off**; automatic page views are off;
  page paths are sent without query or hash. **Decline** (or no answer) loads nothing, and Decline removes the analytics cookies.
- The choice is saved under its own key, `filesecure-consent-ga`, not the portfolio's key.
- Only the landing and privacy pages can use analytics. The tool page never does. Clicks on "Open the tool" are counted on
  the landing page as the event `open_tool_click` with `location` = `hero`, `nav` or `footer`.
- GA cookies (`_ga`, `_ga_*`) belong to the whole `github.io` address, so they are shared with other sites on the same address.
  A separate GA4 property for FileSecure is recommended.

## Tests

Needs Node 20+ (tested on 22). The Python cross-checks need `python3` and `pip install cryptography` (skipped if missing).

    npm test               # Node tests (core, vectors, Python cross-check, pipeline, worker, UI logic, static site checks)
    npm run bench          # speed test of the core (Node)
    npm i                  # once, for the browser tests (puppeteer-core, a bundled Chromium, axe-core, pngjs)
    npm run test:browser   # core + worker in real Chromium, real file handles (OPFS), Python cross-check
    npm run test:ui        # the tool page: scripted clicks, accessibility, layout, cancel, limits
    npm run test:site      # landing + privacy pages: consent, GA (mocked), theme, frame guard, sub-folder, accessibility
    SHOTS_DIR=./shots npm run test:ui     # also save screenshots (works for test:site too)

## Before you publish (Phase 6 checklist)

1. **Rename the repo first**, then fill in `assets/js/config.js` (`REPO_URL`, `ISSUES_URL`, and `GA_ID` when you have it).
2. Add absolute page addresses once the final name is known: `<link rel="canonical">`, `og:url`, `og:image`
   (left out for now because they need the final address).
3. Google Analytics account: use a separate GA4 property, turn Google signals off in the account settings, and choose the
   shortest data retention. The privacy page does not state a retention period, so it stays correct either way.
4. Check the EFF wordlist license wording and keep the credit (`vendor/eff-diceware/NOTICE.md`).
5. The privacy page assumes hosting on GitHub Pages. Change the "Hosting" paragraph if that changes.
6. Phase 6 adds a strict security policy to the tool page and re-runs every test.
7. Try it on real devices: the real Save dialog (Chrome, Edge), Firefox, Safari, a phone, and a screen reader.
8. This site shares the `github.io` address with other sites on the same account. The tool refuses to run in a frame
   (tested), but a separate address (own GitHub organization or a domain) remains the safest choice.

## The tool page

- Screens: Home, Encrypt, Decrypt, progress, done. The tool uses the same banner and theme as the landing page (stored choice `theme`, otherwise the system setting).
- Encrypt: AES-256 (default) or AES-128. Password (zxcvbn rating Good or better, at least 14 characters, local checks only)
  or a random key (shown once, Copy and Download, "I saved it" box). Passphrase button: 6 words from 7,776 (about 77 bits).
- Decrypt: reads the header to ask for a password or a key, checks it first, shows the real file name and size, then saves.
  The Save dialog opens from the button click (browsers require this).
- Chromium: the result is written to the chosen file. Other browsers: kept in memory (limit 200 MiB, `src/io/capabilities.js`).
- Big files: warning from 10 GiB, wake lock and a "leave page?" prompt while a job runs, Cancel at any time.
- No cookies. The tool page only reads the theme choice and writes nothing.

## Use the library without the page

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
- Secrets sent to the worker as `Uint8Array` (random key mode) are wiped there after use. A password string cannot be wiped.
- The MIME type stored inside a file is not trusted. Decrypted downloads always use `application/octet-stream`.
