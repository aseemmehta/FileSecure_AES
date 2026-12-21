import { FsecError } from '../core/errors.js';

// A Source is anything with:  size (number)  and  read(offset, length) -> Promise<Uint8Array>.
// read() must return exactly `length` bytes (the pipeline always asks for bytes inside the file).

// Wraps a browser File or Blob. file.slice() reads from disk, only the part we ask for.
export class FileSource {
  constructor(blob) {
    this.blob = blob;
    this.size = blob.size;
  }
  async read(offset, length) {
    try {
      return new Uint8Array(await this.blob.slice(offset, offset + length).arrayBuffer());
    } catch {
      throw new FsecError('READ_ERROR', 'The file could not be read. It may have been moved, changed or deleted.');
    }
  }
}

// Wraps bytes that are already in memory (tests, small data).
export class BytesSource {
  constructor(bytes) {
    this.bytes = bytes;
    this.size = bytes.length;
  }
  async read(offset, length) {
    return this.bytes.subarray(offset, offset + length);
  }
}
