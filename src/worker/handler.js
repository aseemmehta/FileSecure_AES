// The logic that runs inside the Web Worker. It does not touch `self`, so Node can test it too.
//
// Messages IN  (page -> worker):
//   { cmd:'encrypt', jobId, file, handle?, alg, mode, secret }
//   { cmd:'open',    jobId, file, secret }        check password/key, read the file name and size
//   { cmd:'decrypt', jobId, handle? }             after 'open'
//   { cmd:'cancel',  jobId }
//   { cmd:'discard', jobId }                      forget an opened file
// Messages OUT (worker -> page):
//   { type:'progress', jobId, done, total }
//   { type:'opened',   jobId, meta, alg, keyMode }
//   { type:'done',     jobId, kind, outName, bytes, blob }   blob is null when written to disk
//   { type:'error',    jobId, code, message }
//   { type:'cancelled', jobId }
//
// `handle` is a FileSystemFileHandle (Chromium). Without it, the result is kept in memory (with a size cap).

import { FsecError } from '../core/errors.js';
import { FileSource } from '../io/source.js';
import { FileSystemSink, MemorySink, tooBigMessage } from '../io/sinks.js';
import { MEMORY_CAP_BYTES } from '../io/capabilities.js';
import { encryptStream, prepareDecrypt } from '../io/pipeline.js';

const OVERHEAD_ALLOWANCE = 1024 * 1024; // encrypted output is a little bigger than the input

// Turn any error into { code, message } that is safe to show. Never includes secrets or file contents.
export function describeError(e) {
  if (e instanceof FsecError) return { code: e.code, message: e.message };
  if (e?.name === 'QuotaExceededError') return { code: 'DISK_FULL', message: 'There is not enough free disk space.' };
  if (e?.name === 'NotReadableError') return { code: 'READ_ERROR', message: 'The file could not be read. It may have been moved, changed or deleted.' };
  return { code: 'UNEXPECTED', message: 'Something went wrong. Please try again.' };
}

const wipe = (secret) => { if (secret instanceof Uint8Array) secret.fill(0); };

export function createHandler(post, { memoryCap = MEMORY_CAP_BYTES } = {}) {
  const jobs = new Map(); // jobId -> { ctl, session, running }

  const fail = (jobId, e) => {
    const d = describeError(e);
    post(d.code === 'CANCELLED' ? { type: 'cancelled', jobId } : { type: 'error', jobId, ...d });
  };
  const progress = (jobId) => (done, total) => post({ type: 'progress', jobId, done, total });

  async function encrypt(m) {
    const { jobId, file, handle, alg, mode, secret } = m;
    const ctl = new AbortController();
    jobs.set(jobId, { ctl });
    try {
      if (!file || typeof file.size !== 'number') throw new FsecError('BAD_ARGUMENT', 'No file was given.');
      const cap = m.memoryCap ?? memoryCap;
      let sink;
      if (handle) {
        sink = new FileSystemSink(handle);
      } else {
        if (file.size > cap) throw new FsecError('TOO_BIG_FOR_BROWSER', tooBigMessage(cap));
        sink = new MemorySink(cap + OVERHEAD_ALLOWANCE);
      }
      const r = await encryptStream({
        source: new FileSource(file), sink, alg, mode, secret,
        name: file.name || 'file', type: file.type || '', modified: file.lastModified,
        signal: ctl.signal, onProgress: progress(jobId),
      });
      post({
        type: 'done', jobId, kind: 'encrypt', outName: (file.name || 'file') + '.fsec', bytes: r.bytesOut,
        blob: handle ? null : sink.toBlob('application/octet-stream'),
      });
    } catch (e) {
      fail(jobId, e);
    } finally {
      wipe(secret);
      jobs.delete(jobId);
    }
  }

  async function open(m) {
    const { jobId, file, secret } = m;
    try {
      if (!file || typeof file.size !== 'number') throw new FsecError('BAD_ARGUMENT', 'No file was given.');
      const session = await prepareDecrypt(new FileSource(file), secret);
      jobs.set(jobId, { session, ctl: null, running: false });
      const { name, originalName, type, size, modified } = session.meta;
      post({ type: 'opened', jobId, meta: { name, originalName, type, size, modified }, alg: session.alg, keyMode: session.keyMode });
    } catch (e) {
      fail(jobId, e);
    } finally {
      wipe(secret); // the derived key stays inside the session; the raw secret is not needed any more
    }
  }

  async function decrypt(m) {
    const { jobId, handle } = m;
    const job = jobs.get(jobId);
    if (!job?.session || job.running) {
      post({ type: 'error', jobId, code: 'BAD_STATE', message: 'Open the file first.' });
      return;
    }
    job.running = true;
    job.ctl = new AbortController();
    try {
      const session = job.session;
      let sink;
      if (handle) {
        sink = new FileSystemSink(handle);
      } else {
        const cap = m.memoryCap ?? memoryCap;
        if (session.meta.size > cap) throw new FsecError('TOO_BIG_FOR_BROWSER', tooBigMessage(cap));
        sink = new MemorySink(cap);
      }
      const r = await session.run(sink, { signal: job.ctl.signal, onProgress: progress(jobId) });
      post({
        type: 'done', jobId, kind: 'decrypt', outName: session.meta.name, bytes: r.bytesOut,
        // The stored MIME type comes from the file, so we do not trust it for the download.
        blob: handle ? null : sink.toBlob('application/octet-stream'),
      });
    } catch (e) {
      fail(jobId, e);
    } finally {
      jobs.delete(jobId);
    }
  }

  const commands = {
    encrypt,
    open,
    decrypt,
    cancel: async (m) => { jobs.get(m.jobId)?.ctl?.abort(); },
    discard: async (m) => { if (!jobs.get(m.jobId)?.running) jobs.delete(m.jobId); },
  };

  return function onMessage(m) {
    const fn = m && Object.hasOwn(commands, m.cmd) ? commands[m.cmd] : null;
    if (!fn) {
      post({ type: 'error', jobId: m?.jobId, code: 'BAD_ARGUMENT', message: 'Unknown command.' });
      return Promise.resolve();
    }
    return fn(m);
  };
}
