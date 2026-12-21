// Runs inside a real browser. Driven by run.mjs. Development only.
import { CryptoClient, generateMasterKey, formatMasterKey, parseMasterKey, detectCapabilities } from '/src/index.js';

const MiB = 1024 * 1024;
const PASSWORD = 'browser test long passphrase';

// 1 MiB of random bytes, repeated to make big test files without using big memory.
const block = new Uint8Array(MiB);
for (let o = 0; o < MiB; o += 65536) crypto.getRandomValues(block.subarray(o, o + 65536));
const repeatedFile = (mib, name) => new File(Array(mib).fill(block), name, { type: 'application/x-test' });

async function equalsRepeated(blob, mib) {
  if (blob.size !== mib * MiB) return false;
  const ref = new Uint32Array(block.buffer);
  for (let i = 0; i < mib; i++) {
    const got = new Uint32Array(await blob.slice(i * MiB, (i + 1) * MiB).arrayBuffer());
    for (let j = 0; j < ref.length; j++) if (got[j] !== ref[j]) return false;
  }
  return true;
}
const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha256 = async (u8) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', u8)));
const pattern = (n) => Uint8Array.from({ length: n }, (_, i) => i % 251);
const toB64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 32768) s += String.fromCharCode(...u8.subarray(i, i + 32768)); return btoa(s); };
const fromB64 = (b) => Uint8Array.from(atob(b), (c) => c.charCodeAt(0));
const secretFor = async (mode, alg, keyText) => mode === 'password' ? PASSWORD : keyText ? (await parseMasterKey(keyText)).key : generateMasterKey(alg);
const root = () => navigator.storage.getDirectory();
const fresh = async (name, content) => {
  const h = await (await root()).getFileHandle(name, { create: true });
  const w = await h.createWritable(); await w.write(content ?? new Uint8Array(0)); await w.close();
  return h;
};
const errInfo = (e) => ({ code: e.code, message: e.message });
const newClient = () => CryptoClient.create(new URL('/src/worker/crypto-worker.js', location.href));

window.smoke = {
  async caps() {
    return {
      ...detectCapabilities(),
      opfs: !!navigator.storage?.getDirectory,
      userAgent: navigator.userAgent,
    };
  },

  // Whole flow with the result kept in memory (the path for Firefox and Safari).
  async memoryFlow(alg, mode, mib) {
    const client = newClient();
    try {
      const secret = await secretFor(mode, alg);
      const copy = () => (secret instanceof Uint8Array ? secret.slice() : secret);
      const t = performance.now();
      const enc = await client.encrypt({ file: repeatedFile(mib, 'mem.bin'), alg, mode, secret: copy() }).promise;
      const opened = await client.open({ file: new File([enc.blob], 'x.fsec'), secret: copy() }).promise;
      const dec = await client.decrypt(opened.jobId).promise;
      return { ok: (await equalsRepeated(dec.blob, mib)) && opened.meta.name === 'mem.bin' && opened.alg === alg, encSize: enc.blob.size, ms: Math.round(performance.now() - t), blobIsNull: enc.blob === null };
    } finally { client.terminate(); }
  },

  // Whole flow writing to disk-like file handles (the path for Chromium). OPFS handles behave like picker handles.
  async diskFlow(alg, mib) {
    const client = newClient();
    try {
      const key = generateMasterKey(alg);
      const encH = await fresh('flow.fsec'), outH = await fresh('flow.out');
      const t = performance.now();
      let lastDone = 0, calls = 0;
      const enc = await client.encrypt({ file: repeatedFile(mib, 'disk.bin'), handle: encH, alg, mode: 'key', secret: key.slice() }, { onProgress: (d) => { lastDone = d; calls++; } }).promise;
      const encFile = await encH.getFile();
      const opened = await client.open({ file: encFile, secret: key.slice() }).promise;
      const dec = await client.decrypt(opened.jobId, { handle: outH }).promise;
      const out = await outH.getFile();
      const ok = (await equalsRepeated(out, mib)) && enc.blob === null && dec.blob === null && lastDone === mib * MiB;
      const r = { ok, encSize: encFile.size, ms: Math.round(performance.now() - t), progressCalls: calls };
      const rt = await root(); await rt.removeEntry('flow.fsec'); await rt.removeEntry('flow.out');
      return r;
    } finally { client.terminate(); }
  },

  // Cancel a big encrypt: the target file must stay as it was.
  async cancelFlow() {
    const client = newClient();
    try {
      const old = Uint8Array.of(1, 2, 3, 4);
      const h = await fresh('cancel.fsec', old);
      const job = client.encrypt({ file: repeatedFile(200, 'c.bin'), handle: h, alg: 256, mode: 'key', secret: generateMasterKey(256) }, { onProgress: () => job.cancel() });
      let code = null;
      try { await job.promise; } catch (e) { code = e.code; }
      const after = new Uint8Array(await (await h.getFile()).arrayBuffer());
      await (await root()).removeEntry('cancel.fsec');
      return { code, oldContentKept: after.length === 4 && after[0] === 1 && after[3] === 4 };
    } finally { client.terminate(); }
  },

  // One changed byte in a middle chunk: decrypt must fail and the output file must keep its old content.
  async tamperFlow() {
    const client = newClient();
    try {
      const key = generateMasterKey(256);
      const encH = await fresh('t.fsec');
      await client.encrypt({ file: repeatedFile(12, 't.bin'), handle: encH, alg: 256, mode: 'key', secret: key.slice() }).promise;
      const bytes = new Uint8Array(await (await encH.getFile()).arrayBuffer());
      bytes[6 * MiB] ^= 1; // inside the 2nd data chunk of 3
      const opened = await client.open({ file: new File([bytes], 'bad.fsec'), secret: key.slice() }).promise; // first step cannot see it
      const outH = await fresh('t.out', new TextEncoder().encode('OLD'));
      let err = null;
      try { await client.decrypt(opened.jobId, { handle: outH }).promise; } catch (e) { err = errInfo(e); }
      const kept = new TextDecoder().decode(await (await outH.getFile()).arrayBuffer());
      const rt = await root(); await rt.removeEntry('t.fsec'); await rt.removeEntry('t.out');
      return { err, outputKept: kept === 'OLD' };
    } finally { client.terminate(); }
  },

  async wrongSecret() {
    const client = newClient();
    try {
      const enc = await client.encrypt({ file: repeatedFile(1, 'w.bin'), alg: 128, mode: 'password', secret: PASSWORD }).promise;
      try { await client.open({ file: new File([enc.blob], 'w.fsec'), secret: PASSWORD + 'x' }).promise; return { err: null }; }
      catch (e) { return { err: errInfo(e) }; }
    } finally { client.terminate(); }
  },

  // For the Python cross-check: make a file in the browser from the known pattern.
  async produce(alg, mode, via, size, keyText) {
    const client = newClient();
    try {
      const secret = await secretFor(mode, alg, keyText);
      const file = new File([pattern(size)], 'pattern.bin', { type: 'application/octet-stream' });
      const handle = via === 'disk' ? await fresh('prod.fsec') : null;
      const enc = await client.encrypt({ file, handle, alg, mode, secret: secret instanceof Uint8Array ? secret.slice() : secret }).promise;
      const blob = via === 'disk' ? await handle.getFile() : enc.blob;
      const bytes = new Uint8Array(await blob.arrayBuffer()); // read BEFORE removing the file
      if (via === 'disk') await (await root()).removeEntry('prod.fsec');
      return toB64(bytes);
    } finally { client.terminate(); }
  },

  // For the Python cross-check: open a file that Python made.
  async consume(b64, mode, keyText) {
    const client = newClient();
    try {
      const secret = await secretFor(mode, 0, keyText);
      const opened = await client.open({ file: new File([fromB64(b64)], 'py.fsec'), secret }).promise;
      const dec = await client.decrypt(opened.jobId).promise;
      return { sha: await sha256(new Uint8Array(await dec.blob.arrayBuffer())), name: opened.meta.name, size: opened.meta.size };
    } finally { client.terminate(); }
  },
  async newKeyText(alg) { return formatMasterKey(generateMasterKey(alg)); },
};
window.smokeReady = true;

// ---- memory probes (development only) ----
import { encryptStream, prepareDecrypt, FileSource, FileSystemSink } from '/src/index.js';
const nullSink = { async write() {}, async close() {}, async abort() {} };
window.probe = {
  // read + encrypt only, output thrown away (main thread)
  async nullEncrypt(mib) {
    await encryptStream({ source: new FileSource(repeatedFile(mib, 'p.bin')), sink: nullSink, alg: 256, mode: 'key', secret: generateMasterKey(256), name: 'p' });
    return true;
  },
  // read + encrypt + write to OPFS (main thread)
  async opfsEncrypt(mib) {
    const h = await fresh('probe.fsec');
    await encryptStream({ source: new FileSource(repeatedFile(mib, 'p.bin')), sink: new FileSystemSink(h), alg: 256, mode: 'key', secret: generateMasterKey(256), name: 'p' });
    await (await root()).removeEntry('probe.fsec');
    return true;
  },
  // only write 4 MiB pieces to OPFS, no crypto, no reading
  async opfsWriteOnly(mib) {
    const h = await fresh('probe.raw');
    const w = await h.createWritable();
    const piece = new Uint8Array(4 * MiB);
    for (let i = 0; i < mib / 4; i++) await w.write(piece.slice());
    await w.close();
    await (await root()).removeEntry('probe.raw');
    return true;
  },
};

// A source file that lives on disk (OPFS), like a file the user picked. Made BEFORE measuring.
window.probe.prepareSource = async (mib) => {
  const h = await fresh('src.bin');
  const w = await h.createWritable();
  for (let i = 0; i < mib; i += 4) await w.write(block.length ? new Uint8Array(4 * MiB).fill(i & 255) : null);
  await w.close();
  return true;
};
window.probe.encryptFromDisk = async (toDisk) => {
  const src = await (await (await root()).getFileHandle('src.bin')).getFile();
  const h = toDisk ? await fresh('probe.fsec') : null;
  await encryptStream({ source: new FileSource(src), sink: toDisk ? new FileSystemSink(h) : nullSink, alg: 256, mode: 'key', secret: generateMasterKey(256), name: 'p' });
  if (toDisk) await (await root()).removeEntry('probe.fsec');
  return true;
};
window.probe.dropSource = async () => { await (await root()).removeEntry('src.bin'); return true; };

// Big end-to-end run through the REAL worker with disk-backed source, encrypted file and output.
// Call probe.prepareSource(mib) first (not measured). Compares by hashing 4 MiB slices of both files.
window.smoke.bigDiskFlow = async () => {
  const client = newClient();
  try {
    const rt = await root();
    const src = await (await rt.getFileHandle('src.bin')).getFile();
    const key = generateMasterKey(256);
    const encH = await fresh('big.fsec'), outH = await fresh('big.out');
    let last = 0;
    await client.encrypt({ file: src, handle: encH, alg: 256, mode: 'key', secret: key.slice() }, { onProgress: (d) => { last = d; } }).promise;
    const opened = await client.open({ file: await encH.getFile(), secret: key.slice() }).promise;
    await client.decrypt(opened.jobId, { handle: outH }).promise;
    const out = await outH.getFile();
    let same = out.size === src.size && opened.meta.size === src.size;
    const step = 4 * MiB;
    for (let o = 0; same && o < src.size; o += step) {
      const a = await crypto.subtle.digest('SHA-256', await src.slice(o, o + step).arrayBuffer());
      const b = await crypto.subtle.digest('SHA-256', await out.slice(o, o + step).arrayBuffer());
      same = hex(new Uint8Array(a)) === hex(new Uint8Array(b));
    }
    for (const n of ['big.fsec', 'big.out', 'src.bin']) await rt.removeEntry(n);
    return { ok: same && last === src.size, size: src.size };
  } finally { client.terminate(); }
};
