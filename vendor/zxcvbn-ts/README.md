# Vendored: zxcvbn-ts (password strength)

Why vendored: the tool page must not load scripts from other sites. This is one file served from our own site,
loaded only when the user opens the password screen.

| Package | Version | License (from its package.json) |
|---|---|---|
| @zxcvbn-ts/core | 4.3.0 (published 2026-11-14) | MIT |
| @zxcvbn-ts/language-common | 4.2.0 (published 2026-11-14) | MIT |
| @zxcvbn-ts/language-en | 4.1.2 (published 2026-11-14) | MIT |
| esbuild (build tool only) | see below | MIT |

`zxcvbn.bundle.js`: 1,684,152 bytes (about 857 KB gzip). SHA-256:
`a18da0970db76aac30220f2e159fda1d2a3560a2db43a1a17077ce9c14fb3845`

## How it was made

`entry.js` (in this folder) is the only source we wrote. Rebuild:

    mkdir build && cd build && npm init -y
    npm i --save-exact @zxcvbn-ts/core@4.3.0 @zxcvbn-ts/language-common@4.2.0 @zxcvbn-ts/language-en@4.1.2 esbuild
    cp ../entry.js .
    npx esbuild entry.js --bundle --format=esm --minify --target=es2020 --outfile=zxcvbn.bundle.js

The output may differ in a few bytes between esbuild versions. To update the library: change the versions,
rebuild, run `npm test`, and update this file. Use only releases that are at least two weeks old.
