// Web Worker entry. Start it with:  new Worker(new URL('./crypto-worker.js', import.meta.url), { type: 'module' })
import { createHandler } from './handler.js';

const handle = createHandler((msg) => self.postMessage(msg));
self.onmessage = (e) => { handle(e.data); };
