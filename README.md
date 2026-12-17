# filesecure-web

Browser-based file encryption. AES-128 / AES-256 in GCM mode, chunked, using only the Web Crypto API.
The file, the password and the key never leave the user's computer.

Status: **Phase 2** (crypto core + tests). No UI yet.

## Layout

| Path | What |
|---|---|
| `docs/FORMAT_SPEC.md` | The `.fsec` file format (version 1) |
| `src/core/` | Crypto core. Plain ES modules, no dependencies, no build step |
| `tests/` | 40 tests: round trips, tampering, vectors, Python cross-check |
| `reference/fsec_ref.py` | Independent Python implementation of the spec |

## Run the tests

Needs Node 20+ (tested on 22). The cross-check tests also need `python3` and `pip install cryptography`
(they are skipped if these are missing).

    npm test          # all tests
    npm run bench     # speed test (Node, 128 MiB)

## Use the core (in Node or a browser)

```js
import { encryptBytes, decryptBytes, generateMasterKey, formatMasterKey, parseMasterKey } from './src/index.js';

// password mode
const file = await encryptBytes(bytes, { alg: 256, mode: 'password', secret: 'a long passphrase', name: 'a.pdf', type: 'application/pdf' });
const { data, meta } = await decryptBytes(file, 'a long passphrase');   // meta.name is safe to use as a download name

// random key mode
const key  = generateMasterKey(256);          // Uint8Array(32)
const text = await formatMasterKey(key);      // show this to the user once
const { key: k } = await parseMasterKey(text); // user types it back later
```

For big files, Phase 3 will use `Encryptor` and `Decryptor` (already in `src/core/core.js`) chunk by chunk,
so that the whole file is never held in memory.
