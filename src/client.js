// Page side of the worker. The UI (Phase 4) only talks to this class.
//
//   const client = CryptoClient.create();
//   const job = client.encrypt({ file, handle, alg: 256, mode: 'password', secret }, { onProgress });
//   await job.promise;       // { outName, bytes, blob }   (blob is null when written to disk)
//   job.cancel();
//
//   const opened = await client.open({ file, secret }).promise;   // { jobId, meta, alg, keyMode }
//   const done = await client.decrypt(opened.jobId, { handle }, { onProgress }).promise;
//   client.discard(opened.jobId);                                 // if the user does not continue

import { FsecError } from './core/errors.js';

export class CryptoClient {
  // `worker` is anything with postMessage() and onmessage (a real Worker, or a test double).
  constructor(worker) {
    this.worker = worker;
    this.jobs = new Map();
    this.nextId = 1;
    worker.onmessage = (e) => this._onMessage(e.data);
    worker.onerror = () => this._fatal();
  }

  static create(url = new URL('./worker/crypto-worker.js', import.meta.url)) {
    return new CryptoClient(new Worker(url, { type: 'module' }));
  }

  _start(jobId, message, onProgress) {
    const promise = new Promise((resolve, reject) => {
      this.jobs.set(jobId, { resolve, reject, onProgress });
    });
    this.worker.postMessage({ ...message, jobId });
    return { jobId, promise, cancel: () => this.worker.postMessage({ cmd: 'cancel', jobId }) };
  }

  encrypt({ file, handle = null, alg, mode, secret }, { onProgress } = {}) {
    return this._start(this.nextId++, { cmd: 'encrypt', file, handle, alg, mode, secret }, onProgress);
  }

  open({ file, secret }) {
    return this._start(this.nextId++, { cmd: 'open', file, secret });
  }

  decrypt(jobId, { handle = null } = {}, { onProgress } = {}) {
    return this._start(jobId, { cmd: 'decrypt', handle }, onProgress);
  }

  discard(jobId) {
    this.worker.postMessage({ cmd: 'discard', jobId });
  }

  terminate() {
    this.worker.terminate?.();
    this._fatal();
  }

  _onMessage(m) {
    const job = this.jobs.get(m.jobId);
    if (!job) return;
    switch (m.type) {
      case 'progress':
        job.onProgress?.(m.done, m.total);
        return;
      case 'opened':
        this.jobs.delete(m.jobId);
        job.resolve({ jobId: m.jobId, meta: m.meta, alg: m.alg, keyMode: m.keyMode });
        return;
      case 'done':
        this.jobs.delete(m.jobId);
        job.resolve({ outName: m.outName, bytes: m.bytes, blob: m.blob });
        return;
      case 'cancelled':
        this.jobs.delete(m.jobId);
        job.reject(new FsecError('CANCELLED', 'Cancelled.'));
        return;
      case 'error':
        this.jobs.delete(m.jobId);
        job.reject(new FsecError(m.code, m.message));
        return;
    }
  }

  _fatal() {
    for (const job of this.jobs.values()) {
      job.reject(new FsecError('UNEXPECTED', 'The encryption worker stopped unexpectedly. Please reload the page.'));
    }
    this.jobs.clear();
  }
}
