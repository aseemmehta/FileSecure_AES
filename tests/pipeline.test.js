import { test } from 'node:test';
import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdtempSync, statSync, existsSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import {
  FsecError, HEADER_LEN, TAG_LEN, BytesSource, MemorySink, FileSystemSink,
  encryptStream, prepareDecrypt, encryptBytes, decryptBytes, generateMasterKey, tooBigMessage,
} from '../src/index.js';
import { pattern, eq } from './helpers.js';
import { PatternSource, NodeFileSource, NodeFileSink, RecordingSink, FakeHandle } from './io-helpers.js';

const CS = 65536;
const rejectsFsec = (p, code) =>
  assert.rejects(p, (e) => e instanceof FsecError && (code === undefined || e.code === code), `expected FsecError ${code ?? ''}`);

async function encryptToBytes(plain, key, extra = {}) {
  const sink = new RecordingSink();
  await encryptStream({ source: new BytesSource(plain), sink, alg: 256, mode: 'key', secret: key, name: 'a.bin', chunkLog2: 16, ...extra });
  return sink.bytes();
}

test('pipeline output is byte-identical to the core (same salt)', async () => {
  const key = generateMasterKey(256);
  const salt = new Uint8Array(16).fill(7);
  for (const n of [0, 1, CS - 1, CS, CS + 1, 3 * CS + 5]) {
    const plain = pattern(n);
    const viaPipe = await encryptToBytes(plain, key, { salt, modified: 5, type: 't' });
    const viaCore = await encryptBytes(plain, { alg: 256, mode: 'key', secret: key, name: 'a.bin', chunkLog2: 16, salt, modified: 5, type: 't' });
    assert.ok(eq(viaPipe, viaCore), `size ${n}`);
  }
});

test('round trip through the pipeline, many sizes, both AES sizes', async () => {
  for (const alg of [128, 256]) {
    const key = generateMasterKey(alg);
    for (const n of [0, 1, 100, CS, CS + 1, 2 * CS, 5 * CS + 17]) {
      const plain = pattern(n);
      const encSink = new RecordingSink();
      await encryptStream({ source: new BytesSource(plain), sink: encSink, alg, mode: 'key', secret: key, name: 'x.bin', chunkLog2: 16 });
      assert.ok(encSink.opened && encSink.closed && !encSink.aborted);
      const s = await prepareDecrypt(new BytesSource(encSink.bytes()), key);
      assert.equal(s.meta.size, n);
      assert.equal(s.alg, alg);
      assert.equal(s.keyMode, 'key');
      const outSink = new RecordingSink();
      await s.run(outSink);
      assert.ok(eq(outSink.bytes(), plain), `alg ${alg} size ${n}`);
      assert.ok(outSink.closed && !outSink.aborted);
    }
  }
});

test('output of the pipeline can be read by the in-memory decryptor, and the reverse', async () => {
  const key = generateMasterKey(256);
  const plain = pattern(3 * CS + 9);
  const f1 = await encryptToBytes(plain, key);
  assert.ok(eq((await decryptBytes(f1, key)).data, plain));
  const f2 = await encryptBytes(plain, { alg: 256, mode: 'key', secret: key, name: 'n', chunkLog2: 16 });
  const out = new RecordingSink();
  await (await prepareDecrypt(new BytesSource(f2), key)).run(out);
  assert.ok(eq(out.bytes(), plain));
});

test('password mode through the pipeline', async () => {
  const plain = pattern(CS + 100);
  const sink = new RecordingSink();
  await encryptStream({ source: new BytesSource(plain), sink, alg: 128, mode: 'password', secret: 'a long test passphrase', name: 'p.bin', chunkLog2: 16 });
  const s = await prepareDecrypt(new BytesSource(sink.bytes()), 'a long test passphrase');
  assert.equal(s.keyMode, 'password');
  const out = new RecordingSink();
  await s.run(out);
  assert.ok(eq(out.bytes(), plain));
});

test('progress: grows only, ends at the total', async () => {
  const key = generateMasterKey(256);
  const plain = pattern(4 * CS + 3);
  const seen = [];
  const sink = new RecordingSink();
  await encryptStream({ source: new BytesSource(plain), sink, alg: 256, mode: 'key', secret: key, name: 'n', chunkLog2: 16, onProgress: (d, t) => seen.push([d, t]) });
  assert.equal(seen.length, 5);
  assert.deepEqual(seen.at(-1), [plain.length, plain.length]);
  for (let i = 1; i < seen.length; i++) assert.ok(seen[i][0] > seen[i - 1][0]);

  const dseen = [];
  const s = await prepareDecrypt(new BytesSource(sink.bytes()), key);
  await s.run(new RecordingSink(), { onProgress: (d, t) => dseen.push([d, t]) });
  assert.deepEqual(dseen.at(-1), [plain.length, plain.length]);
  assert.equal(dseen.length, 5);
});

test('cancel during encrypt: stops, sink is aborted and never closed', async () => {
  const key = generateMasterKey(256);
  const ctl = new AbortController();
  const sink = new RecordingSink();
  await rejectsFsec(encryptStream({
    source: new BytesSource(pattern(10 * CS)), sink, alg: 256, mode: 'key', secret: key, name: 'n', chunkLog2: 16,
    signal: ctl.signal, onProgress: (d) => { if (d >= 2 * CS) ctl.abort(); },
  }), 'CANCELLED');
  assert.ok(sink.aborted && !sink.closed);
  assert.ok(sink.parts.length < 11, 'it stopped early');
});

test('cancel before start: sink never opened', async () => {
  const ctl = new AbortController(); ctl.abort();
  const sink = new RecordingSink();
  await rejectsFsec(encryptStream({ source: new BytesSource(pattern(10)), sink, alg: 128, mode: 'key', secret: generateMasterKey(128), name: 'n', signal: ctl.signal }), 'CANCELLED');
  assert.ok(!sink.touched);
});

test('cancel during decrypt: sink is aborted', async () => {
  const key = generateMasterKey(256);
  const file = await encryptToBytes(pattern(10 * CS), key);
  const s = await prepareDecrypt(new BytesSource(file), key);
  const ctl = new AbortController();
  const sink = new RecordingSink();
  await rejectsFsec(s.run(sink, { signal: ctl.signal, onProgress: (d) => { if (d >= CS) ctl.abort(); } }), 'CANCELLED');
  assert.ok(sink.aborted && !sink.closed);
});

test('write failure: error is passed on and the sink is aborted', async () => {
  const key = generateMasterKey(256);
  const sink = new RecordingSink({ failOnWrite: 3 });
  await rejectsFsec(encryptStream({ source: new BytesSource(pattern(10 * CS)), sink, alg: 256, mode: 'key', secret: key, name: 'n', chunkLog2: 16 }), 'WRITE_ERROR');
  assert.ok(sink.aborted && !sink.closed);
});

test('read failure and short reads are reported as READ_ERROR', async () => {
  const key = generateMasterKey(256);
  const broken = { size: 3 * CS, async read() { throw new Error('boom'); } };
  await rejectsFsec(encryptStream({ source: broken, sink: new RecordingSink(), alg: 256, mode: 'key', secret: key, name: 'n', chunkLog2: 16 }), 'READ_ERROR');
  const short = { size: 3 * CS, async read(o, l) { return new Uint8Array(l - 1); } };
  const sink = new RecordingSink();
  await rejectsFsec(encryptStream({ source: short, sink, alg: 256, mode: 'key', secret: key, name: 'n', chunkLog2: 16 }), 'READ_ERROR');
  assert.ok(sink.aborted);
});

test('wrong password or key: found in the first step, nothing is written', async () => {
  const file = await encryptToBytes(pattern(3 * CS), generateMasterKey(256));
  await rejectsFsec(prepareDecrypt(new BytesSource(file), generateMasterKey(256)), 'WRONG_KEY_OR_CORRUPT');
  await rejectsFsec(prepareDecrypt(new BytesSource(file), 'text'), 'NEEDS_KEY');
});

test('cut-off file: found in the first step (before anything is written)', async () => {
  const key = generateMasterKey(256);
  const file = await encryptToBytes(pattern(3 * CS + 50), key);
  const mlen = new DataView(file.buffer, file.byteOffset + HEADER_LEN, 4).getUint32(0);
  const dataStart = HEADER_LEN + 4 + mlen;
  const step = CS + TAG_LEN;
  const cuts = [0, 20, 30, HEADER_LEN + 4 + 5, dataStart, dataStart + 1, dataStart + 16, dataStart + step, dataStart + step + 1, dataStart + 3 * step, file.length - 1];
  for (const n of cuts) {
    await rejectsFsec(prepareDecrypt(new BytesSource(file.slice(0, n)), key));
  }
  // extra bytes at the end
  await rejectsFsec(prepareDecrypt(new BytesSource(Uint8Array.from([...file, 1, 2, 3])), key));
});

test('changed byte in a middle chunk: found while decrypting, output is aborted, never closed', async () => {
  const key = generateMasterKey(256);
  const file = await encryptToBytes(pattern(6 * CS), key);
  const mlen = new DataView(file.buffer, file.byteOffset + HEADER_LEN, 4).getUint32(0);
  const dataStart = HEADER_LEN + 4 + mlen;
  const bad = file.slice();
  bad[dataStart + 3 * (CS + TAG_LEN) + 100] ^= 1; // inside chunk 4 of 6
  const s = await prepareDecrypt(new BytesSource(bad), key); // the first step cannot see this
  const sink = new RecordingSink();
  await rejectsFsec(s.run(sink), 'WRONG_KEY_OR_CORRUPT');
  assert.ok(sink.aborted && !sink.closed);
  assert.equal(sink.parts.length, 3, 'only the 3 good chunks were written, then it stopped');
});

test('a session can be used only once', async () => {
  const key = generateMasterKey(128);
  const file = await encryptToBytes(pattern(100), key, { alg: 128 });
  const s = await prepareDecrypt(new BytesSource(file), key);
  await s.run(new RecordingSink());
  await rejectsFsec(s.run(new RecordingSink()), 'BAD_STATE');
});

test('MemorySink: cap is enforced and result is a Blob', async () => {
  const sink = new MemorySink(100);
  await sink.write(new Uint8Array(60));
  await assert.rejects(sink.write(new Uint8Array(60)), (e) => e.code === 'TOO_BIG_FOR_BROWSER');
  const ok = new MemorySink(100);
  await ok.write(Uint8Array.of(1, 2, 3));
  const blob = ok.toBlob('x/y');
  assert.equal(blob.size, 3);
  assert.equal(blob.type, 'x/y');
  assert.match(tooBigMessage(200 * 1024 * 1024), /200 MB/);
});

test('FileSystemSink: the file changes only when closed; abort keeps the old file', async () => {
  const key = generateMasterKey(256);
  const plain = pattern(3 * CS);
  // success
  const h1 = new FakeHandle(Uint8Array.of(9, 9, 9));
  await encryptStream({ source: new BytesSource(plain), sink: new FileSystemSink(h1), alg: 256, mode: 'key', secret: key, name: 'n', chunkLog2: 16 });
  assert.ok((await decryptBytes(h1.content, key)).data.length === plain.length);
  // failure half way: old content is untouched
  const h2 = new FakeHandle(Uint8Array.of(9, 9, 9));
  const ctl = new AbortController();
  await rejectsFsec(encryptStream({
    source: new BytesSource(plain), sink: new FileSystemSink(h2), alg: 256, mode: 'key', secret: key, name: 'n', chunkLog2: 16,
    signal: ctl.signal, onProgress: (d) => { if (d >= CS) ctl.abort(); },
  }), 'CANCELLED');
  assert.deepEqual([...h2.content], [9, 9, 9]);
});

test('FileSystemSink maps a full disk to DISK_FULL', async () => {
  const handle = { async createWritable() { return { async write() { const e = new Error('x'); e.name = 'QuotaExceededError'; throw e; }, async close() {}, async abort() {} }; } };
  await rejectsFsec(encryptStream({ source: new BytesSource(pattern(10)), sink: new FileSystemSink(handle), alg: 128, mode: 'key', secret: generateMasterKey(128), name: 'n' }), 'DISK_FULL');
});

// ------------------------------------------------------------ big file, small memory
test('big file (320 MiB) encrypts and decrypts with small memory, using real files', { timeout: 120_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'fsec-big-'));
  try {
    const SIZE = 320 * 1024 * 1024;
    const key = generateMasterKey(256);
    const encPath = join(dir, 'big.fsec');
    const outPath = join(dir, 'big.out');

    globalThis.gc?.();
    const base = process.memoryUsage().rss;
    let peak = base;
    const timer = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 20);

    const t0 = performance.now();
    const src = new PatternSource(SIZE);
    const encSink = new NodeFileSink(encPath);
    await encryptStream({ source: src, sink: encSink, alg: 256, mode: 'key', secret: key, name: 'big.bin' });
    const tEnc = (performance.now() - t0) / 1000;
    const encSize = statSync(encPath).size;
    assert.ok(encSize > SIZE && encSize < SIZE + 4096, 'encrypted file is only a little bigger than the input');

    const fileSrc = new NodeFileSource(encPath, encSize);
    const t1 = performance.now();
    const session = await prepareDecrypt(fileSrc, key);
    assert.equal(session.meta.size, SIZE);
    const outSink = new NodeFileSink(outPath);
    await session.run(outSink);
    const tDec = (performance.now() - t1) / 1000;
    await fileSrc.done();
    clearInterval(timer);

    // the decrypted bytes are exactly the pattern: compare the hash with a streamed hash of the pattern
    const h = createHash('sha256');
    const ref = new PatternSource(SIZE);
    for (let o = 0; o < SIZE; o += 4 * 1024 * 1024) h.update(await ref.read(o, Math.min(4 * 1024 * 1024, SIZE - o)));
    assert.equal(outSink.digest(), h.digest('hex'));
    assert.equal(statSync(outPath).size, SIZE);

    const growthMiB = (peak - base) / 1024 / 1024;
    console.log(`    320 MiB: encrypt ${(SIZE / 1048576 / tEnc).toFixed(0)} MiB/s, decrypt ${(SIZE / 1048576 / tDec).toFixed(0)} MiB/s, peak memory growth ${growthMiB.toFixed(0)} MiB`);
    assert.ok(growthMiB < 160, `memory grew by ${growthMiB.toFixed(0)} MiB, expected well under the 320 MiB file size`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
