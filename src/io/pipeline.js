// Chunked encrypt and decrypt between a Source and a Sink.
// Memory use stays small: at most a few chunks at a time, whatever the file size.

import { HEADER_LEN, TAG_LEN } from '../core/constants.js';
import { FsecError } from '../core/errors.js';
import { Encryptor, Decryptor } from '../core/core.js';

function checkSignal(signal) {
  if (signal?.aborted) throw new FsecError('CANCELLED', 'Cancelled.');
}

async function safeAbort(sink) {
  try { await sink.abort?.(); } catch { /* ignore */ }
}

// Read from the source. Any failure becomes a clear READ_ERROR.
async function safeRead(source, offset, length) {
  try {
    return await source.read(offset, length);
  } catch (e) {
    if (e instanceof FsecError) throw e;
    throw new FsecError('READ_ERROR', 'The file could not be read. It may have been moved, changed or deleted.');
  }
}

// Start reading a chunk now; the caller awaits it later.
// The no-op catch stops "unhandled rejection" noise if we never await it (cancel / error).
function prefetch(source, offset, length) {
  const p = safeRead(source, offset, length);
  p.catch(() => {});
  return p;
}

async function readExact(source, offset, length) {
  const buf = await safeRead(source, offset, length);
  if (!(buf instanceof Uint8Array) || buf.length !== length) {
    throw new FsecError('READ_ERROR', 'The file could not be read completely. It may have changed while we were reading it.');
  }
  return buf;
}

// opts: { source, sink, alg: 128|256, mode: 'password'|'key', secret, name, type, modified,
//         chunkLog2, iterations, salt (tests only), onProgress(done, total), signal }
// Returns { bytesIn, bytesOut }.
export async function encryptStream(opts) {
  const { source, sink, onProgress, signal } = opts;
  let opened = false;
  try {
    checkSignal(signal);
    const enc = await Encryptor.create({
      alg: opts.alg, mode: opts.mode, secret: opts.secret,
      chunkLog2: opts.chunkLog2, iterations: opts.iterations, salt: opts.salt,
      meta: { name: opts.name, type: opts.type, modified: opts.modified, size: source.size },
    });
    checkSignal(signal);
    await sink.open?.();
    opened = true;
    const preamble = await enc.preamble();
    await sink.write(preamble);
    let bytesOut = preamble.length;

    const cs = enc.chunkSize;
    const size = source.size;
    const n = Math.max(1, Math.ceil(size / cs));
    const lenOf = (i) => Math.min(cs, size - i * cs);
    let next = prefetch(source, 0, lenOf(0));
    for (let i = 0; i < n; i++) {
      checkSignal(signal);
      const want = lenOf(i);
      const buf = await next;
      if (!(buf instanceof Uint8Array) || buf.length !== want) {
        throw new FsecError('READ_ERROR', 'The file could not be read completely. It may have changed while we were reading it.');
      }
      if (i + 1 < n) next = prefetch(source, (i + 1) * cs, lenOf(i + 1)); // read ahead while we encrypt
      const ct = await enc.sealData(buf, i === n - 1);
      await sink.write(ct);
      bytesOut += ct.length;
      onProgress?.(Math.min(size, (i + 1) * cs), size);
    }
    checkSignal(signal);
    await sink.close();
    return { bytesIn: size, bytesOut };
  } catch (e) {
    if (opened) await safeAbort(sink);
    throw e;
  }
}

// Step 1 of decrypting: read the header and metadata, check the password or key, and check that the
// file size fits what the metadata says. NOTHING is written anywhere yet.
// Returns a session: { meta, alg, keyMode, chunkSize, run(sink, { onProgress, signal }) }.
export async function prepareDecrypt(source, secret) {
  const size = source.size;
  if (size < HEADER_LEN + 4) throw new FsecError('TRUNCATED', 'The file is too short to be a .fsec file.');
  const first = await readExact(source, 0, HEADER_LEN + 4);
  const dec = await Decryptor.create(first.subarray(0, HEADER_LEN), secret); // slow for password files
  const mlen = Decryptor.metaLength(first.subarray(HEADER_LEN, HEADER_LEN + 4));
  const dataStart = HEADER_LEN + 4 + mlen;
  if (size < dataStart + TAG_LEN) throw new FsecError('TRUNCATED', 'The file is cut off.');
  const meta = await dec.openMetadata(await readExact(source, HEADER_LEN + 4, mlen));

  // Cheap early check: the stored size tells us exactly how long the file must be.
  const step = dec.chunkSize + TAG_LEN;
  const remaining = size - dataStart;
  const chunks = Math.ceil(remaining / step);
  if (remaining - chunks * TAG_LEN !== meta.size) {
    throw new FsecError('SIZE_MISMATCH', 'The file is cut off or has extra bytes at the end.');
  }

  let used = false;
  return {
    meta,
    alg: dec.alg,
    keyMode: dec.keyMode,
    chunkSize: dec.chunkSize,
    async run(sink, { onProgress, signal } = {}) {
      if (used) throw new FsecError('BAD_STATE', 'This file was already decrypted from this session.');
      used = true;
      let opened = false;
      try {
        checkSignal(signal);
        await sink.open?.();
        opened = true;
        let pos = dataStart;
        let done = 0;
        const lenAt = (p) => Math.min(step, size - p);
        let next = prefetch(source, pos, lenAt(pos));
        while (pos < size) {
          checkSignal(signal);
          const want = lenAt(pos);
          const ct = await next;
          if (!(ct instanceof Uint8Array) || ct.length !== want) {
            throw new FsecError('READ_ERROR', 'The file could not be read completely. It may have changed while we were reading it.');
          }
          const end = pos + want;
          const isLast = end === size;
          if (!isLast) next = prefetch(source, end, lenAt(end));
          const plain = await dec.openData(ct, isLast); // checks the tag BEFORE we write anything
          await sink.write(plain);
          done += plain.length;
          pos = end;
          onProgress?.(done, meta.size);
        }
        checkSignal(signal);
        await sink.close();
        return { bytesOut: done };
      } catch (e) {
        if (opened) await safeAbort(sink);
        throw e;
      }
    },
  };
}
