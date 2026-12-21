import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { encryptBytes, decryptBytes, parseMasterKey } from '../src/index.js';
import { pattern, sha256hex, hex, eq } from './helpers.js';

// These vectors were made by the PYTHON reference code (reference/fsec_ref.py).
// If JavaScript makes the exact same bytes, both programs follow the same spec.
const { cases } = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url)));

for (const c of cases) {
  test(`vector: ${c.name}`, async () => {
    const plain = c.plain_hex !== null ? Uint8Array.from(Buffer.from(c.plain_hex, 'hex')) : pattern(c.plain_pattern);
    assert.equal(sha256hex(plain), c.plain_sha256);

    const secret = c.mode === 'key' ? (await parseMasterKey(c.secret)).key : c.secret;
    const salt = Uint8Array.from(Buffer.from(c.salt_hex, 'hex'));
    const file = await encryptBytes(plain, {
      alg: c.alg, mode: c.mode, secret, salt, chunkLog2: c.chunk_log2,
      name: c.meta.name, type: c.meta.type, modified: c.meta.modified ?? undefined,
      ...(c.mode === 'password' ? { iterations: c.iterations } : {}),
    });

    assert.equal(file.length, c.file_len, 'file length');
    assert.equal(sha256hex(file), c.file_sha256, 'file bytes (sha-256)');
    if (c.file_hex !== null) assert.equal(hex(file), c.file_hex, 'file bytes (hex)');

    // and decrypt works
    const { data, meta } = await decryptBytes(file, secret);
    assert.ok(eq(data, plain));
    assert.equal(meta.originalName, c.meta.name);
  });
}
