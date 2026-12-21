import { createHash } from 'node:crypto';

export const pattern = (n) => Uint8Array.from({ length: n }, (_, i) => i % 251);
export const sha256hex = (b) => createHash('sha256').update(b).digest('hex');
export const hex = (b) => Buffer.from(b).toString('hex');
export const eq = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
