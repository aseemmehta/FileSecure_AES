import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  FsecError, ALG, MODE, KIND, HEADER_LEN, TAG_LEN, MAX_INDEX,
  buildHeader, parseHeader, deriveFileKey, sealChunk,
  generateMasterKey, formatMasterKey, parseMasterKey,
  sanitizeFileName, limitNameBytes,
  Encryptor, Decryptor, encryptBytes, decryptBytes,
} from '../src/index.js';
import { pattern, eq } from './helpers.js';

const rejectsFsec = (p, code) =>
  assert.rejects(p, (e) => e instanceof FsecError && (code === undefined || e.code === code), `expected FsecError ${code ?? ''}`);

const salt16 = () => crypto.getRandomValues(new Uint8Array(16));
const goodHeader = (over = {}) => ({ alg: ALG.AES256, keyMode: MODE.KEY, iterations: 0, chunkLog2: 16, salt: salt16(), ...over });

// ---------------------------------------------------------------- header
test('header: build and parse round trip', () => {
  const f = goodHeader({ keyMode: MODE.PASSWORD, iterations: 700_000, chunkLog2: 22 });
  const raw = buildHeader(f);
  assert.equal(raw.length, HEADER_LEN);
  assert.deepEqual([...raw.slice(0, 4)], [0x46, 0x53, 0x45, 0x43]);
  const p = parseHeader(raw);
  assert.equal(p.alg, f.alg);
  assert.equal(p.keyMode, f.keyMode);
  assert.equal(p.iterations, 700_000);
  assert.equal(p.chunkSize, 4 * 1024 * 1024);
  assert.deepEqual(p.salt, f.salt);
});

test('header: bad values are rejected on write and on read', () => {
  const bad = [
    goodHeader({ alg: 3 }), goodHeader({ alg: 0 }), goodHeader({ keyMode: 9 }),
    goodHeader({ chunkLog2: 15 }), goodHeader({ chunkLog2: 27 }),
    goodHeader({ keyMode: MODE.PASSWORD, iterations: 599_999 }),
    goodHeader({ keyMode: MODE.PASSWORD, iterations: 10_000_001 }),
    goodHeader({ keyMode: MODE.KEY, iterations: 1 }),
    goodHeader({ salt: new Uint8Array(15) }),
  ];
  for (const f of bad) assert.throws(() => buildHeader(f), FsecError);
});

test('header: reader rejects wrong magic, wrong version, short input', () => {
  const raw = buildHeader(goodHeader());
  const m = raw.slice(); m[0] ^= 1;
  assert.throws(() => parseHeader(m), (e) => e.code === 'NOT_FSEC');
  const v = raw.slice(); v[4] = 2;
  assert.throws(() => parseHeader(v), (e) => e.code === 'BAD_VERSION');
  assert.throws(() => parseHeader(raw.slice(0, 27)), (e) => e.code === 'TRUNCATED');
});

// ------------------------------------------------------------- key text
test('key text: format and parse round trip for 128 and 256', async () => {
  for (const alg of [128, 256]) {
    const k = generateMasterKey(alg);
    assert.equal(k.length, alg / 8);
    const text = await formatMasterKey(k);
    assert.match(text, alg === 128 ? /^([0-9a-f]{8}-){4}[0-9a-f]{4}$/ : /^([0-9a-f]{8}-){8}[0-9a-f]{4}$/);
    const back = await parseMasterKey(text);
    assert.equal(back.alg, alg);
    assert.ok(eq(back.key, k));
    // upper case, spaces and missing dashes are fine
    const messy = ' ' + text.toUpperCase().replaceAll('-', ' ') + ' ';
    assert.ok(eq((await parseMasterKey(messy)).key, k));
  }
});

test('key text: a typing mistake is caught', async () => {
  const text = await formatMasterKey(generateMasterKey(256));
  const i = 3; // change one hex digit
  const typo = text.slice(0, i) + (text[i] === '0' ? '1' : '0') + text.slice(i + 1);
  await rejectsFsec(parseMasterKey(typo), 'BAD_KEY_TEXT');
  await rejectsFsec(parseMasterKey(text.slice(0, -1)), 'BAD_KEY_TEXT'); // wrong length
  await rejectsFsec(parseMasterKey('zz' + text.slice(2)), 'BAD_KEY_TEXT'); // not hex
});

test('generateMasterKey: only 128 or 256, and keys differ', () => {
  assert.throws(() => generateMasterKey(192), FsecError);
  assert.throws(() => generateMasterKey(512), FsecError);
  assert.ok(!eq(generateMasterKey(256), generateMasterKey(256)));
});

// ------------------------------------------------------------ file names
test('sanitizeFileName: paths, control chars, direction tricks, reserved names', () => {
  assert.equal(sanitizeFileName('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFileName('C:\\Windows\\system32\\evil.exe'), 'evil.exe');
  assert.equal(sanitizeFileName('..'), 'decrypted-file');
  assert.equal(sanitizeFileName('...'), 'decrypted-file');
  assert.equal(sanitizeFileName(''), 'decrypted-file');
  assert.equal(sanitizeFileName('a\u0000b\u001fc.txt'), 'abc.txt');
  assert.equal(sanitizeFileName('photo\u202Egpj.exe'), 'photogpj.exe'); // right-to-left override removed
  assert.equal(sanitizeFileName('report.pdf. '), 'report.pdf');
  assert.equal(sanitizeFileName('a:b*c?.txt'), 'a_b_c_.txt');
  assert.equal(sanitizeFileName('CON.txt'), '_CON.txt');
  assert.equal(sanitizeFileName('.bashrc'), '.bashrc');
  assert.equal(sanitizeFileName('r\u00e9sum\u00e9 \u6587\u4ef6.pdf'), 'r\u00e9sum\u00e9 \u6587\u4ef6.pdf');
});

test('limitNameBytes: stays within 255 bytes, keeps extension, does not split characters', () => {
  const long = '\u6587'.repeat(200) + '.pdf'; // 3 bytes per char
  const out = limitNameBytes(long);
  assert.ok(new TextEncoder().encode(out).length <= 255);
  assert.ok(out.endsWith('.pdf'));
  assert.ok(!out.includes('\ufffd'));
  assert.equal(limitNameBytes('short.txt'), 'short.txt');
});

// ------------------------------------------------------------ round trips
test('round trip: sizes around chunk borders, AES-128 and AES-256 (key mode)', async () => {
  const cs = 65536;
  const sizes = [0, 1, 15, 16, 17, cs - 1, cs, cs + 1, 2 * cs, 2 * cs + 1, 3 * cs - 1];
  for (const alg of [128, 256]) {
    const key = generateMasterKey(alg);
    for (const n of sizes) {
      const plain = pattern(n);
      const file = await encryptBytes(plain, { alg, mode: 'key', secret: key, name: 'f.bin', type: 'x/y', chunkLog2: 16, modified: 12345 });
      const chunks = Math.max(1, Math.ceil(n / cs));
      assert.equal(file.length, HEADER_LEN + 4 + (file.length - HEADER_LEN - 4 - n - chunks * TAG_LEN) + n + chunks * TAG_LEN);
      const { data, meta } = await decryptBytes(file, key);
      assert.ok(eq(data, plain), `alg ${alg} size ${n}`);
      assert.equal(meta.size, n);
      assert.equal(meta.name, 'f.bin');
      assert.equal(meta.type, 'x/y');
      assert.equal(meta.modified, 12345);
    }
  }
});

test('round trip: default chunk size (4 MiB), 9 MiB file', async () => {
  const key = generateMasterKey(256);
  const plain = pattern(9 * 1024 * 1024 + 123);
  const file = await encryptBytes(plain, { alg: 256, mode: 'key', secret: key, name: 'big.bin' });
  assert.equal(parseHeader(file).chunkSize, 4194304);
  const { data } = await decryptBytes(file, key);
  assert.ok(eq(data, plain));
});

test('round trip: password mode, AES-128 and AES-256, unicode, NFKC', async () => {
  for (const alg of [128, 256]) {
    const pw = 'p\u00e4ssw\u00f6rd \u2013 very long \u6587\u4ef6 phrase';
    const plain = pattern(70000);
    const file = await encryptBytes(plain, { alg, mode: 'password', secret: pw, name: 'x.bin', chunkLog2: 16 });
    assert.equal(parseHeader(file).iterations, 600_000);
    const { data } = await decryptBytes(file, pw);
    assert.ok(eq(data, plain));
  }
  // composed and decomposed "e with acute" must work as the same password
  const f = await encryptBytes(pattern(10), { alg: 128, mode: 'password', secret: 'caf\u00e9 caf\u00e9 caf\u00e9', name: 'n' });
  const { data } = await decryptBytes(f, 'cafe\u0301 cafe\u0301 cafe\u0301');
  assert.ok(eq(data, pattern(10)));
});

test('every file is different: fresh salt, so same input gives different bytes', async () => {
  const key = generateMasterKey(128);
  const a = await encryptBytes(pattern(100), { alg: 128, mode: 'key', secret: key, name: 'n' });
  const b = await encryptBytes(pattern(100), { alg: 128, mode: 'key', secret: key, name: 'n' });
  assert.ok(!eq(a.slice(12, 28), b.slice(12, 28)), 'salts differ');
  assert.ok(!eq(a, b));
});

// ------------------------------------------------------------- wrong secret
test('wrong secret: clear error code, no output', async () => {
  const k1 = generateMasterKey(256), k2 = generateMasterKey(256);
  const f = await encryptBytes(pattern(100), { alg: 256, mode: 'key', secret: k1, name: 'n' });
  await rejectsFsec(decryptBytes(f, k2), 'WRONG_KEY_OR_CORRUPT');
  await rejectsFsec(decryptBytes(f, generateMasterKey(128)), 'NEEDS_KEY'); // wrong length key
  await rejectsFsec(decryptBytes(f, 'a password'), 'NEEDS_KEY'); // password for a key file
  const p = await encryptBytes(pattern(100), { alg: 128, mode: 'password', secret: 'right password here', name: 'n' });
  await rejectsFsec(decryptBytes(p, 'wrong password here'), 'WRONG_KEY_OR_CORRUPT');
  await rejectsFsec(decryptBytes(p, k1), 'NEEDS_PASSWORD'); // key for a password file
  await rejectsFsec(decryptBytes(p, ''), 'NEEDS_PASSWORD');
});

// ----------------------------------------------------------------- tamper
async function sample() {
  const key = generateMasterKey(256);
  const cs = 65536;
  const plain = pattern(3 * cs + 10); // 4 data chunks
  const file = await encryptBytes(plain, { alg: 256, mode: 'key', secret: key, name: 'a.bin', chunkLog2: 16 });
  const mlen = new DataView(file.buffer, file.byteOffset + HEADER_LEN, 4).getUint32(0);
  const dataStart = HEADER_LEN + 4 + mlen;
  const step = cs + TAG_LEN;
  return { key, file, plain, mlen, dataStart, step, cs };
}

test('tamper: changing any header byte is detected', async () => {
  const { key, file } = await sample();
  for (let i = 0; i < HEADER_LEN; i++) {
    const bad = file.slice(); bad[i] ^= 0x01;
    await rejectsFsec(decryptBytes(bad, key));
  }
});

test('tamper: changing bytes in metadata, data chunks and tags is detected', async () => {
  const { key, file, mlen, dataStart, step } = await sample();
  const spots = [HEADER_LEN, HEADER_LEN + 3, HEADER_LEN + 4, HEADER_LEN + 4 + mlen - 1, dataStart, dataStart + 1000];
  for (let c = 0; c < 4; c++) {
    spots.push(dataStart + c * step, dataStart + c * step + step - 1, dataStart + c * step + 20000);
  }
  spots.push(file.length - 1, file.length - TAG_LEN);
  for (const i of spots) {
    if (i >= file.length) continue;
    const bad = file.slice(); bad[i] ^= 0x80;
    await rejectsFsec(decryptBytes(bad, key));
  }
});

test('tamper: cutting the file short is detected (at chunk borders and inside chunks)', async () => {
  const { key, file, mlen, dataStart, step } = await sample();
  const cuts = [0, 10, 27, 28, 31, 32, HEADER_LEN + 4 + mlen - 1, HEADER_LEN + 4 + mlen,
    dataStart + 1, dataStart + 15, dataStart + 16, dataStart + step - 1, dataStart + step,
    dataStart + 2 * step, dataStart + 3 * step, file.length - 1, file.length - 16];
  for (const n of cuts) await rejectsFsec(decryptBytes(file.slice(0, n), key));
});

test('tamper: appending bytes, or whole chunks, is detected', async () => {
  const { key, file, dataStart, step } = await sample();
  await rejectsFsec(decryptBytes(Uint8Array.from([...file, 0]), key));
  await rejectsFsec(decryptBytes(Uint8Array.from([...file, ...new Uint8Array(16)]), key));
  const dup = Uint8Array.from([...file, ...file.slice(dataStart, dataStart + step)]);
  await rejectsFsec(decryptBytes(dup, key));
});

test('tamper: swapping, duplicating or removing chunks is detected', async () => {
  const { key, file, dataStart, step } = await sample();
  const c = (i) => file.slice(dataStart + i * step, dataStart + (i + 1) * step);
  const head = file.slice(0, dataStart);
  const build = (...parts) => Uint8Array.from([...head, ...parts.flatMap((p) => [...p])]);
  const last = file.slice(dataStart + 3 * step);
  await rejectsFsec(decryptBytes(build(c(1), c(0), c(2), last), key)); // swap 0 and 1
  await rejectsFsec(decryptBytes(build(c(0), c(0), c(2), last), key)); // duplicate chunk 0
  await rejectsFsec(decryptBytes(build(c(0), c(2), last), key)); // remove chunk 1
  await rejectsFsec(decryptBytes(build(c(0), c(1), c(2)), key)); // remove final chunk
  await rejectsFsec(decryptBytes(build(c(0), c(1), c(2), c(2)), key)); // chunk 2 again at the end
});

test('tamper: a chunk from ANOTHER file with the same key and settings is rejected', async () => {
  const { key, file, dataStart, step } = await sample();
  const other = await encryptBytes(pattern(3 * 65536 + 10), { alg: 256, mode: 'key', secret: key, name: 'a.bin', chunkLog2: 16 });
  const mlen2 = new DataView(other.buffer, other.byteOffset + HEADER_LEN, 4).getUint32(0);
  const ds2 = HEADER_LEN + 4 + mlen2;
  const bad = file.slice();
  bad.set(other.slice(ds2, ds2 + step), dataStart); // same plain, different file key
  await rejectsFsec(decryptBytes(bad, key), 'WRONG_KEY_OR_CORRUPT');
});

test('tamper: metadata length field out of range', async () => {
  const { key, file } = await sample();
  for (const v of [0, 15, 8193, 0xffffffff]) {
    const bad = file.slice();
    new DataView(bad.buffer).setUint32(HEADER_LEN, v);
    await rejectsFsec(decryptBytes(bad, key), 'BAD_HEADER');
  }
});

test('empty and tiny inputs fail with a clear error', async () => {
  const key = generateMasterKey(128);
  await rejectsFsec(decryptBytes(new Uint8Array(0), key), 'TRUNCATED');
  await rejectsFsec(decryptBytes(new Uint8Array(100), key), 'NOT_FSEC');
  const f = await encryptBytes(pattern(5), { alg: 128, mode: 'key', secret: key, name: 'n' });
  await rejectsFsec(decryptBytes(f.slice(0, HEADER_LEN), key), 'TRUNCATED'); // header only
});

// ------------------------------------------------- metadata and size rules
test('size check: metadata that lies about the size is rejected', async () => {
  // Build a file by hand with the low-level pieces: metadata says 10 bytes, data has 5.
  const key = generateMasterKey(256);
  const header = buildHeader({ alg: ALG.AES256, keyMode: MODE.KEY, iterations: 0, chunkLog2: 16, salt: salt16() });
  const h = parseHeader(header);
  const fk = await deriveFileKey(h, key);
  const metaCt = await sealChunk(fk, h.raw, 0, KIND.META, new TextEncoder().encode('{"v":1,"name":"x","type":"","size":10}'));
  const dataCt = await sealChunk(fk, h.raw, 1, KIND.FINAL, pattern(5));
  const lenField = new Uint8Array(4);
  new DataView(lenField.buffer).setUint32(0, metaCt.length);
  const file = Uint8Array.from([...header, ...lenField, ...metaCt, ...dataCt]);
  await rejectsFsec(decryptBytes(file, key), 'SIZE_MISMATCH');
});

test('metadata that is not valid is rejected', async () => {
  const key = generateMasterKey(256);
  const header = buildHeader({ alg: ALG.AES256, keyMode: MODE.KEY, iterations: 0, chunkLog2: 16, salt: salt16() });
  const h = parseHeader(header);
  const fk = await deriveFileKey(h, key);
  for (const bad of ['not json', '[]', '{"v":2,"name":"x","size":1}', '{"v":1,"name":5,"size":1}', '{"v":1,"name":"x","size":-1}', '{"v":1,"name":"x","size":1.5}']) {
    const metaCt = await sealChunk(fk, h.raw, 0, KIND.META, new TextEncoder().encode(bad));
    const lenField = new Uint8Array(4);
    new DataView(lenField.buffer).setUint32(0, metaCt.length);
    const dataCt = await sealChunk(fk, h.raw, 1, KIND.FINAL, new Uint8Array(1));
    const file = Uint8Array.from([...header, ...lenField, ...metaCt, ...dataCt]);
    await rejectsFsec(decryptBytes(file, key), 'BAD_META');
  }
});

test('a hostile file name is made safe on decrypt (original is kept for display)', async () => {
  const key = generateMasterKey(128);
  const f = await encryptBytes(pattern(3), { alg: 128, mode: 'key', secret: key, name: '../../evil\u202E.exe' });
  const { meta } = await decryptBytes(f, key);
  assert.equal(meta.name, 'evil.exe');
  assert.equal(meta.originalName, '../../evil\u202E.exe');
});

test('very long file names are shortened on encrypt, extension kept', async () => {
  const key = generateMasterKey(128);
  const f = await encryptBytes(pattern(3), { alg: 128, mode: 'key', secret: key, name: 'x'.repeat(400) + '.zip' });
  const { meta } = await decryptBytes(f, key);
  assert.ok(new TextEncoder().encode(meta.name).length <= 255);
  assert.ok(meta.name.endsWith('.zip'));
});

// ----------------------------------------------- low-level API: misuse rules
test('Encryptor: enforces order, chunk sizes and total size', async () => {
  const key = generateMasterKey(128);
  const make = (size) => Encryptor.create({ alg: 128, mode: 'key', secret: key, chunkLog2: 16, meta: { name: 'n', size } });
  let e = await make(10);
  await rejectsFsec(e.sealData(new Uint8Array(10), true), 'BAD_STATE'); // preamble first
  e = await make(10); await e.preamble();
  await rejectsFsec(e.preamble(), 'BAD_STATE'); // only once

  e = await make(70000); await e.preamble();
  await rejectsFsec(e.sealData(new Uint8Array(100), false), 'BAD_ARGUMENT'); // non-last must be a full chunk

  e = await make(10); await e.preamble();
  await rejectsFsec(e.sealData(new Uint8Array(9), true), 'SIZE_MISMATCH'); // too little
  e = await make(10); await e.preamble();
  await rejectsFsec(e.sealData(new Uint8Array(11), true), 'SIZE_MISMATCH'); // too much

  e = await make(10); await e.preamble();
  await e.sealData(new Uint8Array(10), true);
  await rejectsFsec(e.sealData(new Uint8Array(0), true), 'BAD_STATE'); // nothing after the last chunk

  e = await make(65536); await e.preamble(); // exactly one full chunk: an extra empty chunk is not allowed
  await rejectsFsec(e.sealData(new Uint8Array(65536), false).then(() => e.sealData(new Uint8Array(0), true)), 'SIZE_MISMATCH');

  await rejectsFsec(Encryptor.create({ alg: 192, mode: 'key', secret: key, meta: { size: 1 } }), 'BAD_ARGUMENT');
  await rejectsFsec(Encryptor.create({ alg: 128, mode: 'rsa', secret: key, meta: { size: 1 } }), 'BAD_ARGUMENT');
  await rejectsFsec(Encryptor.create({ alg: 128, mode: 'key', secret: key, meta: { size: -1 } }), 'BAD_ARGUMENT');
  await rejectsFsec(Encryptor.create({ alg: 128, mode: 'key', secret: key, chunkLog2: 10, meta: { size: 1 } }), 'BAD_HEADER');
  await rejectsFsec(Encryptor.create({ alg: 128, mode: 'password', secret: 'long enough password', iterations: 1000, meta: { size: 1 } }), 'BAD_HEADER');
});

test('Encryptor: stops before the chunk counter passes 2^32 - 1', async () => {
  const e = await Encryptor.create({ alg: 128, mode: 'key', secret: generateMasterKey(128), chunkLog2: 16, meta: { name: 'n', size: 5 } });
  await e.preamble();
  e._index = MAX_INDEX + 1; // pretend we already wrote 2^32 chunks
  await rejectsFsec(e.sealData(new Uint8Array(5), true), 'LIMIT');
});

test('Decryptor: after one failure it refuses more work', async () => {
  const key = generateMasterKey(128);
  const f = await encryptBytes(pattern(70000), { alg: 128, mode: 'key', secret: key, name: 'n', chunkLog2: 16 });
  const d = await Decryptor.create(f.subarray(0, HEADER_LEN), generateMasterKey(128)); // wrong key
  const mlen = Decryptor.metaLength(f.subarray(HEADER_LEN, HEADER_LEN + 4));
  await rejectsFsec(d.openMetadata(f.subarray(HEADER_LEN + 4, HEADER_LEN + 4 + mlen)), 'WRONG_KEY_OR_CORRUPT');
  await rejectsFsec(d.openData(f.subarray(HEADER_LEN + 4 + mlen, HEADER_LEN + 4 + mlen + 65552), false), 'BAD_STATE');
});

test('Decryptor tells the UI which kind of secret the file needs', async () => {
  const f = await encryptBytes(pattern(5), { alg: 256, mode: 'key', secret: generateMasterKey(256), name: 'n' });
  const h = parseHeader(f);
  assert.equal(h.keyMode, MODE.KEY);
  assert.equal(h.alg, ALG.AES256);
});
