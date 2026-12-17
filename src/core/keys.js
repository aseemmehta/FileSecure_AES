import { MODE, HKDF_INFO, keyBytes } from './constants.js';
import { FsecError } from './errors.js';

const subtle = () => globalThis.crypto.subtle;

// Make the per-file AES key. The key stays non-extractable inside Web Crypto.
//   password mode: secret is a string
//   key mode:      secret is a Uint8Array (16 bytes for AES-128, 32 for AES-256)
export async function deriveFileKey(h, secret) {
  const bits = keyBytes(h.alg) * 8;
  const usages = ['encrypt', 'decrypt'];

  if (h.keyMode === MODE.PASSWORD) {
    if (typeof secret !== 'string' || secret.length === 0) {
      throw new FsecError('NEEDS_PASSWORD', 'This file needs a password.');
    }
    const pw = new TextEncoder().encode(secret.normalize('NFKC'));
    const base = await subtle().importKey('raw', pw, 'PBKDF2', false, ['deriveKey']);
    return subtle().deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: h.salt, iterations: h.iterations },
      base, { name: 'AES-GCM', length: bits }, false, usages);
  }

  if (!(secret instanceof Uint8Array) || secret.length !== keyBytes(h.alg)) {
    throw new FsecError('NEEDS_KEY', `This file needs a ${keyBytes(h.alg) * 8}-bit key.`);
  }
  const base = await subtle().importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return subtle().deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: h.salt, info: new TextEncoder().encode(HKDF_INFO) },
    base, { name: 'AES-GCM', length: bits }, false, usages);
}

// ---- Random master key (key mode) ----

export function generateMasterKey(alg) {
  if (alg !== 128 && alg !== 256) throw new FsecError('BAD_ARGUMENT', 'alg must be 128 or 256.');
  return globalThis.crypto.getRandomValues(new Uint8Array(alg / 8));
}

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

async function checkBytes(key) {
  const d = new Uint8Array(await subtle().digest('SHA-256', key));
  return d.slice(0, 2);
}

// "xxxxxxxx-xxxxxxxx-xxxxxxxx-xxxxxxxx-cccc"  (128-bit)  or 8 groups + check (256-bit)
export async function formatMasterKey(key) {
  if (!(key instanceof Uint8Array) || (key.length !== 16 && key.length !== 32)) {
    throw new FsecError('BAD_ARGUMENT', 'Key must be 16 or 32 bytes.');
  }
  const hex = toHex(key);
  const groups = hex.match(/.{8}/g);
  groups.push(toHex(await checkBytes(key)));
  return groups.join('-');
}

// Returns { key: Uint8Array, alg: 128 | 256 }. Throws BAD_KEY_TEXT on typos.
export async function parseMasterKey(text) {
  const clean = String(text).replace(/[\s-]/g, '').toLowerCase();
  if (!/^[0-9a-f]+$/.test(clean)) {
    throw new FsecError('BAD_KEY_TEXT', 'The key has characters that are not 0-9 or a-f.');
  }
  let alg;
  if (clean.length === 32 + 4) alg = 128;
  else if (clean.length === 64 + 4) alg = 256;
  else throw new FsecError('BAD_KEY_TEXT', 'The key has the wrong length.');
  const n = alg / 8;
  const key = Uint8Array.from(clean.slice(0, n * 2).match(/../g), (h) => parseInt(h, 16));
  if (toHex(await checkBytes(key)) !== clean.slice(n * 2)) {
    throw new FsecError('BAD_KEY_TEXT', 'The key has a typing mistake (check characters do not match).');
  }
  return { key, alg };
}
