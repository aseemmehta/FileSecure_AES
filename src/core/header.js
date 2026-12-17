import {
  MAGIC, VERSION, HEADER_LEN, SALT_LEN, ALG, MODE,
  MIN_ITERATIONS, MAX_ITERATIONS, CHUNK_LOG2_MIN, CHUNK_LOG2_MAX,
} from './constants.js';
import { FsecError } from './errors.js';

// Check every field. Used by both the writer and the reader,
// so we can never write a header that we would refuse to read.
function checkFields(f) {
  if (f.alg !== ALG.AES128 && f.alg !== ALG.AES256) {
    throw new FsecError('BAD_HEADER', 'Unknown AES size in file header.');
  }
  if (f.keyMode !== MODE.PASSWORD && f.keyMode !== MODE.KEY) {
    throw new FsecError('BAD_HEADER', 'Unknown key mode in file header.');
  }
  if (f.keyMode === MODE.PASSWORD) {
    if (!(f.iterations >= MIN_ITERATIONS && f.iterations <= MAX_ITERATIONS)) {
      throw new FsecError('BAD_HEADER', 'Password iteration count is out of the allowed range.');
    }
  } else if (f.iterations !== 0) {
    throw new FsecError('BAD_HEADER', 'Iteration count must be 0 in random key mode.');
  }
  if (!(Number.isInteger(f.chunkLog2) && f.chunkLog2 >= CHUNK_LOG2_MIN && f.chunkLog2 <= CHUNK_LOG2_MAX)) {
    throw new FsecError('BAD_HEADER', 'Chunk size in file header is out of range.');
  }
  if (!(f.salt instanceof Uint8Array) || f.salt.length !== SALT_LEN) {
    throw new FsecError('BAD_HEADER', 'Salt must be 16 bytes.');
  }
}

export function buildHeader({ alg, keyMode, iterations, chunkLog2, salt }) {
  checkFields({ alg, keyMode, iterations, chunkLog2, salt });
  const h = new Uint8Array(HEADER_LEN);
  const dv = new DataView(h.buffer);
  h.set(MAGIC, 0);
  h[4] = VERSION;
  h[5] = alg;
  h[6] = keyMode;
  dv.setUint32(7, iterations); // big-endian by default
  h[11] = chunkLog2;
  h.set(salt, 12);
  return h;
}

export function parseHeader(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < HEADER_LEN) {
    throw new FsecError('TRUNCATED', 'The file is too short to be a .fsec file.');
  }
  for (let i = 0; i < MAGIC.length; i++) {
    if (bytes[i] !== MAGIC[i]) throw new FsecError('NOT_FSEC', 'This is not a .fsec file.');
  }
  if (bytes[4] !== VERSION) {
    throw new FsecError('BAD_VERSION', `Unsupported file version ${bytes[4]}.`);
  }
  const raw = bytes.slice(0, HEADER_LEN); // our own copy
  const dv = new DataView(raw.buffer);
  const f = {
    alg: raw[5],
    keyMode: raw[6],
    iterations: dv.getUint32(7),
    chunkLog2: raw[11],
    salt: raw.slice(12, 12 + SALT_LEN),
  };
  checkFields(f);
  return { ...f, chunkSize: 2 ** f.chunkLog2, raw };
}
