import { open, rm } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { FsecError } from '../src/index.js';

// Source that makes data on the fly (nothing stored). Byte i = i % 251.
export class PatternSource {
  constructor(size) { this.size = size; }
  async read(offset, length) {
    const out = new Uint8Array(length);
    const base = offset % 251;
    for (let i = 0; i < length; i++) out[i] = (base + i) % 251;
    return out;
  }
}

// Source on a file on disk (Node).
export class NodeFileSource {
  constructor(path, size) { this.path = path; this.size = size; this.fh = null; }
  async read(offset, length) {
    this.fh ??= await open(this.path, 'r');
    const buf = new Uint8Array(length);
    const { bytesRead } = await this.fh.read(buf, 0, length, offset);
    return bytesRead === length ? buf : buf.subarray(0, bytesRead);
  }
  async done() { await this.fh?.close(); }
}

// Sink that writes to a file on disk (Node) and hashes what passes through.
export class NodeFileSink {
  constructor(path) { this.path = path; this.hash = createHash('sha256'); this.bytes = 0; this.fh = null; this.aborted = false; this.closed = false; }
  async open() { this.fh = await open(this.path, 'w'); }
  async write(chunk) { await this.fh.write(chunk); this.hash.update(chunk); this.bytes += chunk.length; }
  async close() { await this.fh.close(); this.closed = true; }
  async abort() { this.aborted = true; await this.fh?.close().catch(() => {}); await rm(this.path, { force: true }); }
  digest() { return this.hash.digest('hex'); }
}

// Sink that records what happens to it (for tests).
export class RecordingSink {
  constructor({ failOnWrite = -1 } = {}) { this.parts = []; this.opened = false; this.closed = false; this.aborted = false; this.failOnWrite = failOnWrite; }
  async open() { this.opened = true; }
  async write(chunk) {
    if (this.parts.length === this.failOnWrite) throw new FsecError('WRITE_ERROR', 'disk problem');
    this.parts.push(chunk.slice());
  }
  async close() { this.closed = true; }
  async abort() { this.aborted = true; }
  bytes() { return Uint8Array.from(this.parts.flatMap((p) => [...p])); }
  get touched() { return this.opened || this.parts.length > 0 || this.closed; }
}

// Fake of a browser FileSystemFileHandle: writes go to a swap buffer and replace the file only on close().
export class FakeHandle {
  constructor(initial = null) { this.content = initial; this.writers = 0; }
  async createWritable() {
    const h = this; const buf = []; let ended = false;
    h.writers++;
    return {
      async write(c) { if (ended) throw new Error('closed'); buf.push(c.slice()); },
      async close() { ended = true; h.content = Uint8Array.from(buf.flatMap((p) => [...p])); },
      async abort() { ended = true; },
    };
  }
}

// A stand-in for a Worker: connects CryptoClient and the handler in the same process.
// Byte arrays are copied (like postMessage does). Files and handles are passed as they are.
import { createHandler } from '../src/index.js';
const copy = (m) => Object.fromEntries(Object.entries(m).map(([k, v]) => [k, v instanceof Uint8Array ? v.slice() : v]));
export class LoopbackWorker {
  constructor(opts) {
    this.sent = [];
    this.handler = createHandler((m) => queueMicrotask(() => this.onmessage?.({ data: copy(m) })), opts);
  }
  postMessage(m) { this.sent.push(m); this.handler(copy(m)); }
  terminate() {}
}
