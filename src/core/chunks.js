import { HEADER_LEN, MAX_INDEX } from './constants.js';
import { FsecError, MSG_WRONG_KEY } from './errors.js';

const subtle = () => globalThis.crypto.subtle;

// Nonce (12 bytes) = 00 00 00 00 || chunk_index as 8-byte big-endian.
// The index is at most 2^32-1, so the last 4 bytes hold the whole number.
export function makeNonce(index) {
  if (!Number.isInteger(index) || index < 0 || index > MAX_INDEX) {
    throw new FsecError('LIMIT', 'Too many chunks in this file.');
  }
  const n = new Uint8Array(12);
  new DataView(n.buffer).setUint32(8, index);
  return n;
}

// AAD = header (28 bytes) || kind (1 byte)
export function makeAad(headerRaw, kind) {
  const a = new Uint8Array(HEADER_LEN + 1);
  a.set(headerRaw, 0);
  a[HEADER_LEN] = kind;
  return a;
}

export async function sealChunk(key, headerRaw, index, kind, plain) {
  const ct = await subtle().encrypt(
    { name: 'AES-GCM', iv: makeNonce(index), additionalData: makeAad(headerRaw, kind), tagLength: 128 },
    key, plain);
  return new Uint8Array(ct);
}

export async function openChunk(key, headerRaw, index, kind, cipher) {
  try {
    const pt = await subtle().decrypt(
      { name: 'AES-GCM', iv: makeNonce(index), additionalData: makeAad(headerRaw, kind), tagLength: 128 },
      key, cipher);
    return new Uint8Array(pt);
  } catch (e) {
    if (e instanceof FsecError) throw e;
    throw new FsecError('WRONG_KEY_OR_CORRUPT', MSG_WRONG_KEY);
  }
}
