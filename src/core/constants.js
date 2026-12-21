// Constants for the FSEC v1 file format. See docs/FORMAT_SPEC.md.

export const MAGIC = Uint8Array.of(0x46, 0x53, 0x45, 0x43); // "FSEC"
export const VERSION = 1;
export const HEADER_LEN = 28;
export const TAG_LEN = 16;
export const SALT_LEN = 16;

export const ALG = Object.freeze({ AES128: 1, AES256: 2 });
export const MODE = Object.freeze({ PASSWORD: 1, KEY: 2 });
export const KIND = Object.freeze({ META: 0, DATA: 1, FINAL: 2 });

export const MIN_ITERATIONS = 600_000;
export const MAX_ITERATIONS = 10_000_000;
export const DEFAULT_ITERATIONS = 600_000;

export const CHUNK_LOG2_MIN = 16; // 64 KiB
export const CHUNK_LOG2_MAX = 26; // 64 MiB
export const CHUNK_LOG2_DEFAULT = 22; // 4 MiB

export const MAX_META_BLOCK = 8192; // encrypted metadata, including the tag
export const MAX_INDEX = 0xffffffff; // 2^32 - 1
export const MAX_NAME_BYTES = 255;
export const HKDF_INFO = 'FSEC v1 file key';

export function keyBytes(alg) {
  return alg === ALG.AES128 ? 16 : 32;
}
