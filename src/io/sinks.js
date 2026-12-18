import { FsecError } from '../core/errors.js';
import { formatBytes } from './capabilities.js';

// A Sink is anything with:
//   open()   (optional)  called once before the first write
//   write(Uint8Array)    called in order; the pipeline waits for it to finish before the next chunk
//   close()              all data written: make the result final
//   abort()              something went wrong or the user cancelled: throw all output away

// Chromium: streams to a FileSystemFileHandle (from showSaveFilePicker, or OPFS).
// createWritable() writes into a hidden swap file. The real file changes ONLY when close() succeeds,
// so a failed or cancelled job never leaves half a file, and never destroys a file the user chose to overwrite.
export class FileSystemSink {
  constructor(handle) {
    this.handle = handle;
    this.writer = null;
    this.bytes = 0;
  }
  async open() {
    try {
      this.writer = await this.handle.createWritable();
    } catch {
      throw new FsecError('WRITE_ERROR', 'Could not open the output file for writing.');
    }
  }
  async write(chunk) {
    try {
      await this.writer.write(chunk);
      this.bytes += chunk.length;
    } catch (e) {
      if (e?.name === 'QuotaExceededError') throw new FsecError('DISK_FULL', 'There is not enough free disk space.');
      throw new FsecError('WRITE_ERROR', 'Writing to the output file failed.');
    }
  }
  async close() {
    try {
      await this.writer.close();
    } catch (e) {
      if (e?.name === 'QuotaExceededError') throw new FsecError('DISK_FULL', 'There is not enough free disk space.');
      throw new FsecError('WRITE_ERROR', 'Could not finish writing the output file.');
    }
    this.writer = null;
  }
  async abort() {
    const w = this.writer;
    this.writer = null;
    try { await w?.abort(); } catch { /* nothing to do */ }
  }
}

// Other browsers: collect the output in memory, then the page offers it as a download.
// `cap` is the biggest output we accept (bytes).
export class MemorySink {
  constructor(cap) {
    this.cap = cap;
    this.parts = [];
    this.bytes = 0;
  }
  async write(chunk) {
    this.bytes += chunk.length;
    if (this.cap !== undefined && this.bytes > this.cap) {
      this.parts = [];
      throw new FsecError('TOO_BIG_FOR_BROWSER', tooBigMessage(this.cap));
    }
    this.parts.push(chunk);
  }
  async close() {}
  async abort() { this.parts = []; this.bytes = 0; }
  toBlob(type = 'application/octet-stream') { return new Blob(this.parts, { type }); }
}

export function tooBigMessage(cap) {
  return `This browser can only handle files up to ${formatBytes(cap)}. ` +
    'Use Chrome or Edge on a computer for bigger files.';
}
