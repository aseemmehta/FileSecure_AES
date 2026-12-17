import { encryptBytes, decryptBytes, generateMasterKey } from '../src/index.js';
const MB = 1024 * 1024;
const size = 128 * MB;
const plain = new Uint8Array(size); // zeros are fine for speed
for (let o = 0; o < size; o += 65536) crypto.getRandomValues(plain.subarray(o, o + 65536));
const key = generateMasterKey(256);
let t = performance.now();
const f = await encryptBytes(plain, { alg: 256, mode: 'key', secret: key, name: 'bench.bin' });
const te = (performance.now() - t) / 1000;
t = performance.now();
await decryptBytes(f, key);
const td = (performance.now() - t) / 1000;
console.log(`AES-256-GCM, 4 MiB chunks, ${size / MB} MiB:  encrypt ${(size / MB / te).toFixed(0)} MiB/s,  decrypt ${(size / MB / td).toFixed(0)} MiB/s`);
console.log('(old Python app: about 0.03 MiB/s per core)');
