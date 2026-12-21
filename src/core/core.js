import {
  HEADER_LEN, TAG_LEN, SALT_LEN, ALG, MODE, KIND, MAX_META_BLOCK, MAX_INDEX,
  CHUNK_LOG2_DEFAULT, DEFAULT_ITERATIONS,
} from './constants.js';
import { FsecError } from './errors.js';
import { buildHeader, parseHeader } from './header.js';
import { deriveFileKey } from './keys.js';
import { sealChunk, openChunk } from './chunks.js';
import { limitNameBytes, sanitizeFileName } from './names.js';

const textEnc = new TextEncoder();
const textDec = new TextDecoder('utf-8', { fatal: true });

const isSafeInt = (n) => Number.isSafeInteger(n) && n >= 0;

// ---------------------------------------------------------------------------
// Encryptor: low-level, chunk by chunk. Phase 3 (file reading/writing) uses this.
//
//   const enc = await Encryptor.create({ alg: 256, mode: 'password', secret: 'pw', meta: {...} });
//   write(await enc.preamble());                 // header + metadata chunk
//   write(await enc.sealData(chunk, false));     // every chunk except the last: exactly chunkSize bytes
//   write(await enc.sealData(lastChunk, true));  // last chunk: 1..chunkSize bytes (0 only for an empty file)
// ---------------------------------------------------------------------------
export class Encryptor {
  static async create(opts) {
    const alg = opts.alg === 128 ? ALG.AES128 : opts.alg === 256 ? ALG.AES256 : null;
    if (alg === null) throw new FsecError('BAD_ARGUMENT', 'alg must be 128 or 256.');
    const keyMode = { password: MODE.PASSWORD, key: MODE.KEY }[opts.mode];
    if (!keyMode) throw new FsecError('BAD_ARGUMENT', "mode must be 'password' or 'key'.");

    const chunkLog2 = opts.chunkLog2 ?? CHUNK_LOG2_DEFAULT;
    const iterations = keyMode === MODE.PASSWORD ? (opts.iterations ?? DEFAULT_ITERATIONS) : 0;
    // opts.salt exists only for test vectors. Real use always gets a fresh random salt.
    const salt = opts.salt ?? globalThis.crypto.getRandomValues(new Uint8Array(SALT_LEN));

    const m = opts.meta ?? {};
    if (!isSafeInt(m.size)) throw new FsecError('BAD_ARGUMENT', 'meta.size must be a whole number of bytes.');
    const meta = { v: 1, name: limitNameBytes(String(m.name ?? 'file')), type: String(m.type ?? ''), size: m.size };
    if (m.modified !== undefined) {
      if (!isSafeInt(m.modified)) throw new FsecError('BAD_ARGUMENT', 'meta.modified must be a whole number.');
      meta.modified = m.modified;
    }

    const header = buildHeader({ alg, keyMode, iterations, chunkLog2, salt });
    const h = parseHeader(header);
    const key = await deriveFileKey(h, opts.secret);
    return new Encryptor(h, key, meta);
  }

  constructor(h, key, meta) {
    this.h = h;
    this.key = key;
    this.meta = meta;
    this.chunkSize = h.chunkSize;
    this.header = h.raw.slice();
    this._state = 0; // 0 = new, 1 = metadata written, 2 = finished, 3 = failed
    this._index = 0;
    this._written = 0;
  }

  // header (28 bytes) || metadata_length (4 bytes) || encrypted metadata
  async preamble() {
    if (this._state !== 0) throw new FsecError('BAD_STATE', 'preamble() was already called.');
    const plain = textEnc.encode(JSON.stringify(this.meta)); // key order: v, name, type, size, modified
    const ct = await sealChunk(this.key, this.h.raw, 0, KIND.META, plain);
    if (ct.length > MAX_META_BLOCK) throw new FsecError('LIMIT', 'File metadata is too large.');
    const out = new Uint8Array(HEADER_LEN + 4 + ct.length);
    out.set(this.header, 0);
    new DataView(out.buffer).setUint32(HEADER_LEN, ct.length);
    out.set(ct, HEADER_LEN + 4);
    this._state = 1;
    this._index = 1;
    return out;
  }

  async sealData(plain, isLast) {
    if (this._state !== 1) throw new FsecError('BAD_STATE', 'Call preamble() first, and do not seal after the last chunk.');
    try {
      const cs = this.chunkSize;
      const size = this.meta.size;
      if (isLast ? plain.length > cs : plain.length !== cs) {
        throw new FsecError('BAD_ARGUMENT', 'Every chunk except the last must be exactly chunkSize bytes.');
      }
      const total = this._written + plain.length;
      if (total > size) throw new FsecError('SIZE_MISMATCH', 'More data than meta.size says.');
      if (!isLast && total >= size) {
        throw new FsecError('SIZE_MISMATCH', 'This chunk already holds all the data, so it must be the last chunk.');
      }
      if (isLast) {
        if (total !== size) throw new FsecError('SIZE_MISMATCH', 'Less data than meta.size says.');
        if (plain.length === 0 && size > 0) throw new FsecError('BAD_ARGUMENT', 'An empty last chunk is only allowed for an empty file.');
      }
      if (this._index > MAX_INDEX) throw new FsecError('LIMIT', 'Too many chunks in this file.');
      const ct = await sealChunk(this.key, this.h.raw, this._index, isLast ? KIND.FINAL : KIND.DATA, plain);
      this._index++;
      this._written = total;
      if (isLast) this._state = 2;
      return ct;
    } catch (e) {
      this._state = 3;
      throw e;
    }
  }
}

// ---------------------------------------------------------------------------
// Decryptor: low-level, chunk by chunk.
//
//   const dec = await Decryptor.create(first28Bytes, secret);
//   const n = Decryptor.metaLength(next4Bytes);
//   const meta = await dec.openMetadata(nextNBytes);
//   // then read chunkSize + 16 bytes at a time. A chunk is the last one when NO bytes remain after it.
//   const plain = await dec.openData(cipherChunk, isLast);
// ---------------------------------------------------------------------------
export class Decryptor {
  static async create(headerBytes, secret) {
    const h = parseHeader(headerBytes);
    const key = await deriveFileKey(h, secret);
    return new Decryptor(h, key);
  }

  static metaLength(bytes4) {
    if (!(bytes4 instanceof Uint8Array) || bytes4.length < 4) {
      throw new FsecError('TRUNCATED', 'The file is cut off.');
    }
    const n = new DataView(bytes4.buffer, bytes4.byteOffset, 4).getUint32(0);
    if (n < TAG_LEN || n > MAX_META_BLOCK) {
      throw new FsecError('BAD_HEADER', 'Metadata length is out of range.');
    }
    return n;
  }

  constructor(h, key) {
    this.h = h;
    this.key = key;
    this.chunkSize = h.chunkSize;
    this.keyMode = h.keyMode === MODE.PASSWORD ? 'password' : 'key';
    this.alg = h.alg === ALG.AES128 ? 128 : 256;
    this.meta = null;
    this._state = 0; // 0 = new, 1 = metadata read, 2 = finished, 3 = failed
    this._index = 0;
    this._total = 0;
  }

  async openMetadata(cipher) {
    if (this._state !== 0) throw new FsecError('BAD_STATE', 'Metadata was already read.');
    try {
      if (cipher.length < TAG_LEN || cipher.length > MAX_META_BLOCK) {
        throw new FsecError('BAD_HEADER', 'Metadata length is out of range.');
      }
      const plain = await openChunk(this.key, this.h.raw, 0, KIND.META, cipher);
      let o;
      try { o = JSON.parse(textDec.decode(plain)); } catch { o = null; }
      if (!o || typeof o !== 'object' || Array.isArray(o) || o.v !== 1 ||
          typeof o.name !== 'string' || !isSafeInt(o.size) ||
          (o.type !== undefined && typeof o.type !== 'string') ||
          (o.modified !== undefined && !isSafeInt(o.modified))) {
        throw new FsecError('BAD_META', 'The file metadata is not valid.');
      }
      this.meta = {
        name: sanitizeFileName(o.name), // safe to use as a download name
        originalName: o.name,
        type: o.type ?? '',
        size: o.size,
        modified: o.modified,
      };
      this._state = 1;
      this._index = 1;
      return this.meta;
    } catch (e) {
      this._state = 3;
      throw e;
    }
  }

  async openData(cipher, isLast) {
    if (this._state !== 1) throw new FsecError('BAD_STATE', 'Read the metadata first, and do not open after the last chunk.');
    try {
      const cs = this.chunkSize;
      if (cipher.length < TAG_LEN) throw new FsecError('TRUNCATED', 'The file is cut off.');
      if (isLast ? cipher.length > cs + TAG_LEN : cipher.length !== cs + TAG_LEN) {
        throw new FsecError('BAD_ARGUMENT', 'Chunk has the wrong length.');
      }
      if (this._index > MAX_INDEX) throw new FsecError('LIMIT', 'Too many chunks in this file.');
      const plain = await openChunk(this.key, this.h.raw, this._index, isLast ? KIND.FINAL : KIND.DATA, cipher);
      this._index++;
      this._total += plain.length;
      const size = this.meta.size;
      if (this._total > size) throw new FsecError('SIZE_MISMATCH', 'The file has more data than its metadata says.');
      if (!isLast && this._total >= size) {
        throw new FsecError('SIZE_MISMATCH', 'The file has extra chunks after all of its data.');
      }
      if (isLast) {
        if (this._total !== size || (plain.length === 0 && size > 0)) {
          throw new FsecError('SIZE_MISMATCH', 'The file size does not match its metadata.');
        }
        this._state = 2;
      }
      return plain;
    } catch (e) {
      this._state = 3;
      throw e;
    }
  }
}

// ---------------------------------------------------------------------------
// Simple in-memory helpers. Good for small files and for tests.
// Phase 3 adds the chunked file reader/writer for big files.
// ---------------------------------------------------------------------------
function concat(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

// opts: { alg: 128|256, mode: 'password'|'key', secret, name, type, modified, chunkLog2, iterations }
export async function encryptBytes(plain, opts) {
  const enc = await Encryptor.create({
    ...opts,
    meta: { name: opts.name, type: opts.type, modified: opts.modified, size: plain.length },
  });
  const cs = enc.chunkSize;
  const n = Math.max(1, Math.ceil(plain.length / cs));
  const parts = [await enc.preamble()];
  for (let i = 0; i < n; i++) {
    parts.push(await enc.sealData(plain.subarray(i * cs, (i + 1) * cs), i === n - 1));
  }
  return concat(parts);
}

// Returns { data: Uint8Array, meta }. Throws FsecError on any problem.
export async function decryptBytes(bytes, secret) {
  const dec = await Decryptor.create(bytes.subarray(0, HEADER_LEN), secret);
  if (bytes.length < HEADER_LEN + 4) throw new FsecError('TRUNCATED', 'The file is cut off.');
  const mlen = Decryptor.metaLength(bytes.subarray(HEADER_LEN, HEADER_LEN + 4));
  let pos = HEADER_LEN + 4 + mlen;
  if (bytes.length < pos) throw new FsecError('TRUNCATED', 'The file is cut off.');
  const meta = await dec.openMetadata(bytes.subarray(HEADER_LEN + 4, pos));
  if (pos >= bytes.length) throw new FsecError('TRUNCATED', 'The file is cut off.');
  const step = dec.chunkSize + TAG_LEN;
  const parts = [];
  while (pos < bytes.length) {
    const end = Math.min(pos + step, bytes.length);
    parts.push(await dec.openData(bytes.subarray(pos, end), end === bytes.length));
    pos = end;
  }
  return { data: concat(parts), meta };
}
