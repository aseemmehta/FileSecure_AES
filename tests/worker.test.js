import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHandler, CryptoClient, FsecError, generateMasterKey, formatMasterKey, parseMasterKey, decryptBytes, describeError } from '../src/index.js';
import { pattern, eq } from './helpers.js';
import { LoopbackWorker, FakeHandle } from './io-helpers.js';

const rejectsFsec = (p, code) =>
  assert.rejects(p, (e) => e instanceof FsecError && e.code === code, `expected FsecError ${code}`);
const fileOf = (bytes, name = 'doc.bin', type = 'application/x-test') => new File([bytes], name, { type, lastModified: 1700000000000 });
const bytesOf = async (blob) => new Uint8Array(await blob.arrayBuffer());

// ---------------------------------------------------------------- handler alone
function harness(opts) {
  const out = [];
  const handler = createHandler((m) => out.push(m), opts);
  const of = (type, jobId) => out.filter((m) => m.type === type && (jobId === undefined || m.jobId === jobId));
  return { out, handler, of };
}

test('handler: encrypt in memory, then open + decrypt', async () => {
  const { handler, of } = harness();
  const key = generateMasterKey(256);
  const plain = pattern(150000);
  await handler({ cmd: 'encrypt', jobId: 1, file: fileOf(plain, 'my file.pdf', 'application/pdf'), alg: 256, mode: 'key', secret: key.slice() });
  const done = of('done', 1)[0];
  assert.equal(done.outName, 'my file.pdf.fsec');
  assert.ok(done.blob instanceof Blob);
  assert.ok(of('progress', 1).length >= 1);

  const enc = await bytesOf(done.blob);
  await handler({ cmd: 'open', jobId: 2, file: fileOf(enc, 'x.fsec'), secret: key.slice() });
  const opened = of('opened', 2)[0];
  assert.equal(opened.meta.name, 'my file.pdf');
  assert.equal(opened.meta.type, 'application/pdf');
  assert.equal(opened.meta.size, plain.length);
  assert.equal(opened.alg, 256);
  assert.equal(opened.keyMode, 'key');

  await handler({ cmd: 'decrypt', jobId: 2 });
  const d = of('done', 2)[0];
  assert.equal(d.outName, 'my file.pdf');
  assert.ok(eq(await bytesOf(d.blob), plain));
  assert.equal(d.blob.type, 'application/octet-stream', 'stored type is not trusted for the download');
});

test('handler: encrypt and decrypt straight to a file handle (disk path), blob is null', async () => {
  const { handler, of } = harness();
  const key = generateMasterKey(128);
  const plain = pattern(70000);
  const outHandle = new FakeHandle();
  await handler({ cmd: 'encrypt', jobId: 1, file: fileOf(plain), handle: outHandle, alg: 128, mode: 'key', secret: key.slice() });
  assert.equal(of('done', 1)[0].blob, null);
  await handler({ cmd: 'open', jobId: 2, file: fileOf(outHandle.content), secret: key.slice() });
  const plainHandle = new FakeHandle();
  await handler({ cmd: 'decrypt', jobId: 2, handle: plainHandle });
  assert.equal(of('done', 2)[0].blob, null);
  assert.ok(eq(plainHandle.content, plain));
});

test('handler: wrong password gives an error and no decrypt is possible', async () => {
  const { handler, of } = harness();
  await handler({ cmd: 'encrypt', jobId: 1, file: fileOf(pattern(1000)), alg: 128, mode: 'password', secret: 'the right long passphrase' });
  const enc = await bytesOf(of('done', 1)[0].blob);
  await handler({ cmd: 'open', jobId: 2, file: fileOf(enc), secret: 'a wrong long passphrase!' });
  const err = of('error', 2)[0];
  assert.equal(err.code, 'WRONG_KEY_OR_CORRUPT');
  assert.match(err.message, /Wrong password or key/);
  await handler({ cmd: 'decrypt', jobId: 2 });
  assert.equal(of('error', 2).at(-1).code, 'BAD_STATE');
});

test('handler: memory cap stops big files early, on both encrypt and decrypt', async () => {
  const { handler, of } = harness({ memoryCap: 1000 });
  const key = generateMasterKey(128);
  await handler({ cmd: 'encrypt', jobId: 1, file: fileOf(pattern(5000)), alg: 128, mode: 'key', secret: key.slice() });
  assert.equal(of('error', 1)[0].code, 'TOO_BIG_FOR_BROWSER');
  assert.equal(of('progress', 1).length, 0, 'failed before any work');

  // a file made without cap, opened with a small cap
  const big = harness();
  await big.handler({ cmd: 'encrypt', jobId: 1, file: fileOf(pattern(5000)), alg: 128, mode: 'key', secret: key.slice() });
  const enc = await bytesOf(big.of('done', 1)[0].blob);
  await handler({ cmd: 'open', jobId: 2, file: fileOf(enc), secret: key.slice() });
  await handler({ cmd: 'decrypt', jobId: 2 });
  assert.equal(of('error', 2).at(-1).code, 'TOO_BIG_FOR_BROWSER');
});

test('handler: a file handle is not subject to the memory cap', async () => {
  const { handler, of } = harness({ memoryCap: 1000 });
  await handler({ cmd: 'encrypt', jobId: 1, file: fileOf(pattern(5000)), handle: new FakeHandle(), alg: 128, mode: 'key', secret: generateMasterKey(128) });
  assert.equal(of('done', 1)[0].kind, 'encrypt');
});

test('handler: cancel stops the job', async () => {
  const { handler, of, out } = harness();
  const key = generateMasterKey(256);
  const file = fileOf(pattern(12 * 1024 * 1024)); // 3 default chunks
  const p = handler({ cmd: 'encrypt', jobId: 7, file, alg: 256, mode: 'key', secret: key });
  // cancel as soon as the first progress message arrives
  const poll = setInterval(() => { if (of('progress', 7).length) { handler({ cmd: 'cancel', jobId: 7 }); clearInterval(poll); } }, 1);
  await p; clearInterval(poll);
  assert.equal(of('cancelled', 7).length, 1);
  assert.equal(of('done', 7).length, 0);
  assert.equal(out.filter((m) => m.type === 'error').length, 0);
});

test('handler: key secret bytes are wiped after use', async () => {
  const { handler } = harness();
  const key = generateMasterKey(128);
  await handler({ cmd: 'encrypt', jobId: 1, file: fileOf(pattern(10)), alg: 128, mode: 'key', secret: key });
  assert.ok(key.every((b) => b === 0));
});

test('handler: bad input gives clear errors, never a crash', async () => {
  const { handler, of } = harness();
  await handler({ cmd: 'nope', jobId: 1 });
  assert.equal(of('error', 1)[0].code, 'BAD_ARGUMENT');
  await handler({ cmd: 'toString', jobId: 2 }); // inherited property names must not run
  assert.equal(of('error', 2)[0].code, 'BAD_ARGUMENT');
  await handler(null);
  await handler({ cmd: 'encrypt', jobId: 3, file: null, alg: 128, mode: 'key', secret: generateMasterKey(128) });
  assert.equal(of('error', 3)[0].code, 'BAD_ARGUMENT');
  await handler({ cmd: 'encrypt', jobId: 4, file: fileOf(pattern(5)), alg: 192, mode: 'key', secret: generateMasterKey(128) });
  assert.equal(of('error', 4)[0].code, 'BAD_ARGUMENT');
  await handler({ cmd: 'open', jobId: 5, file: fileOf(pattern(500)), secret: 'x' });
  assert.equal(of('error', 5)[0].code, 'NOT_FSEC');
  await handler({ cmd: 'open', jobId: 6, file: fileOf(new Uint8Array(0)), secret: 'x' });
  assert.equal(of('error', 6)[0].code, 'TRUNCATED');
});

test('describeError: unknown errors never leak details', () => {
  const d = describeError(new Error('secret path /home/me/passwords.txt'));
  assert.equal(d.code, 'UNEXPECTED');
  assert.ok(!d.message.includes('passwords'));
  assert.equal(describeError(Object.assign(new Error('x'), { name: 'QuotaExceededError' })).code, 'DISK_FULL');
  assert.equal(describeError(Object.assign(new Error('x'), { name: 'NotReadableError' })).code, 'READ_ERROR');
});

// ----------------------------------------------------------- client + (fake) worker
test('client: full flow with progress, as the UI will use it', async () => {
  const client = new CryptoClient(new LoopbackWorker());
  const key = generateMasterKey(256);
  const keyText = await formatMasterKey(key);
  const plain = pattern(9 * 1024 * 1024 + 11);

  const progress = [];
  const enc = client.encrypt({ file: fileOf(plain, 'big.bin'), alg: 256, mode: 'key', secret: key }, { onProgress: (d, t) => progress.push([d, t]) });
  const encDone = await enc.promise;
  assert.equal(encDone.outName, 'big.bin.fsec');
  assert.deepEqual(progress.at(-1), [plain.length, plain.length]);
  assert.equal(progress.length, 3);

  const { key: parsed } = await parseMasterKey(keyText);
  const opened = await client.open({ file: fileOf(await bytesOf(encDone.blob), 'big.bin.fsec'), secret: parsed }).promise;
  assert.equal(opened.meta.name, 'big.bin');
  assert.equal(opened.meta.size, plain.length);

  const dprog = [];
  const dec = await client.decrypt(opened.jobId, {}, { onProgress: (d, t) => dprog.push(d) }).promise;
  assert.ok(eq(await bytesOf(dec.blob), plain));
  assert.equal(dprog.at(-1), plain.length);
});

test('client: errors arrive as FsecError with the right code', async () => {
  const client = new CryptoClient(new LoopbackWorker());
  await rejectsFsec(client.open({ file: fileOf(pattern(100)), secret: 'x' }).promise, 'NOT_FSEC');
  const enc = await client.encrypt({ file: fileOf(pattern(100)), alg: 128, mode: 'password', secret: 'good long passphrase 1' }).promise;
  await rejectsFsec(client.open({ file: fileOf(await bytesOf(enc.blob)), secret: 'bad long passphrase 22' }).promise, 'WRONG_KEY_OR_CORRUPT');
});

test('client: cancel rejects with CANCELLED', async () => {
  const worker = new LoopbackWorker();
  const client = new CryptoClient(worker);
  const job = client.encrypt({ file: fileOf(pattern(20 * 1024 * 1024)), alg: 256, mode: 'key', secret: generateMasterKey(256) },
    { onProgress: () => job.cancel() });
  await rejectsFsec(job.promise, 'CANCELLED');
});

test('client: discard forgets an opened file, then decrypt is refused', async () => {
  const client = new CryptoClient(new LoopbackWorker());
  const key = generateMasterKey(128);
  const enc = await client.encrypt({ file: fileOf(pattern(100)), alg: 128, mode: 'key', secret: key.slice() }).promise;
  const opened = await client.open({ file: fileOf(await bytesOf(enc.blob)), secret: key.slice() }).promise;
  client.discard(opened.jobId);
  await new Promise((r) => setTimeout(r, 5));
  await rejectsFsec(client.decrypt(opened.jobId).promise, 'BAD_STATE');
});

test('client: if the worker dies, waiting jobs fail with a clear error', async () => {
  const worker = { postMessage() {}, terminate() {} };
  const client = new CryptoClient(worker);
  const job = client.open({ file: fileOf(pattern(10)), secret: 'x' });
  worker.onerror(new Error('crash'));
  await rejectsFsec(job.promise, 'UNEXPECTED');
});

test('client + core: password file made through the worker path opens with the plain core too', async () => {
  const client = new CryptoClient(new LoopbackWorker());
  const plain = pattern(1234);
  const enc = await client.encrypt({ file: fileOf(plain, 'n.bin'), alg: 128, mode: 'password', secret: 'the shared long passphrase' }).promise;
  const { data, meta } = await decryptBytes(await bytesOf(enc.blob), 'the shared long passphrase');
  assert.ok(eq(data, plain));
  assert.equal(meta.name, 'n.bin');
  assert.equal(meta.modified, 1700000000000);
});
