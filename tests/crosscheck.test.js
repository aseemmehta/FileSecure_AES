import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { encryptBytes, decryptBytes, generateMasterKey, formatMasterKey } from '../src/index.js';
import { pattern, eq } from './helpers.js';

// JavaScript encrypts -> Python decrypts, and Python encrypts -> JavaScript decrypts.
const REF = new URL('../reference/fsec_ref.py', import.meta.url).pathname;
const py = (...args) => spawnSync('python3', [REF, ...args], { encoding: 'utf8' });
const probe = spawnSync('python3', ['-c', 'import cryptography']);
const skip = probe.status !== 0 && 'python3 with the "cryptography" package is needed (pip install cryptography)';

const dir = mkdtempSync(join(tmpdir(), 'fsec-'));
const sizes = [0, 1, 65535, 65536, 65537, 3 * 65536 + 7];

for (const alg of [128, 256]) {
  test(`cross-check key mode AES-${alg}: JS -> Python and Python -> JS`, { skip }, async () => {
    const key = generateMasterKey(alg);
    const keyText = await formatMasterKey(key);
    for (const n of sizes) {
      const plain = pattern(n);
      const tag = `k${alg}-${n}`;

      // JS -> Python
      const f = await encryptBytes(plain, { alg, mode: 'key', secret: key, name: 'a.bin', chunkLog2: 16 });
      writeFileSync(join(dir, tag + '.js.fsec'), f);
      let r = py('decrypt', join(dir, tag + '.js.fsec'), join(dir, tag + '.js.out'), '--key', keyText);
      assert.equal(r.status, 0, r.stderr);
      assert.ok(eq(readFileSync(join(dir, tag + '.js.out')), plain), `JS->Py size ${n}`);

      // Python -> JS
      writeFileSync(join(dir, tag + '.in'), plain);
      r = py('encrypt', join(dir, tag + '.in'), join(dir, tag + '.py.fsec'), '--alg', String(alg), '--key', keyText, '--chunk-log2', '16');
      assert.equal(r.status, 0, r.stderr);
      const { data, meta } = await decryptBytes(new Uint8Array(readFileSync(join(dir, tag + '.py.fsec'))), key);
      assert.ok(eq(data, plain), `Py->JS size ${n}`);
      assert.equal(meta.name, tag + '.in');
    }
  });

  test(`cross-check password mode AES-${alg}: JS -> Python and Python -> JS`, { skip }, async () => {
    const pw = 'pässwörd – ünïcode 文件 passphrase';
    const plain = pattern(70000);

    const f = await encryptBytes(plain, { alg, mode: 'password', secret: pw, name: 'a.bin', chunkLog2: 16 });
    writeFileSync(join(dir, `p${alg}.js.fsec`), f);
    let r = py('decrypt', join(dir, `p${alg}.js.fsec`), join(dir, `p${alg}.js.out`), '--password', pw);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(eq(readFileSync(join(dir, `p${alg}.js.out`)), plain));

    writeFileSync(join(dir, `p${alg}.in`), plain);
    r = py('encrypt', join(dir, `p${alg}.in`), join(dir, `p${alg}.py.fsec`), '--alg', String(alg), '--password', pw, '--chunk-log2', '16');
    assert.equal(r.status, 0, r.stderr);
    const { data } = await decryptBytes(new Uint8Array(readFileSync(join(dir, `p${alg}.py.fsec`))), pw);
    assert.ok(eq(data, plain));
  });
}

test('cross-check: Python also rejects a file changed by one byte', { skip }, async () => {
  const key = generateMasterKey(256);
  const f = await encryptBytes(pattern(1000), { alg: 256, mode: 'key', secret: key, name: 'a.bin' });
  f[f.length - 1] ^= 1;
  writeFileSync(join(dir, 'bad.fsec'), f);
  const r = py('decrypt', join(dir, 'bad.fsec'), join(dir, 'bad.out'), '--key', await formatMasterKey(key));
  assert.equal(r.status, 2);
});
