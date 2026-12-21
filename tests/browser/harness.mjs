// Shared helpers for the browser tests: a tiny static server and a Chromium launcher.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import chromium from '@sparticuz/chromium';
import puppeteer from 'puppeteer-core';

export const ROOT = new URL('../../', import.meta.url).pathname;
const MIME = { '.js': 'text/javascript', '.html': 'text/html', '.css': 'text/css', '.json': 'application/json' };

export async function startServer({ prefix = '' } = {}) {
  const requests = [];
  const server = http.createServer(async (req, res) => {
    try {
      let p = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname));
      if (p.includes('..')) throw new Error('no');
      if (prefix) { // simulate a project site such as /repo-name/: nothing outside the prefix exists
        if (p !== prefix && !p.startsWith(prefix + '/')) throw new Error('outside prefix');
        p = p.slice(prefix.length) || '/';
      }
      if (p.endsWith('/')) p += 'index.html';
      const data = await readFile(join(ROOT, p));
      requests.push(p);
      res.writeHead(200, { 'content-type': MIME[extname(p)] ?? 'application/octet-stream' });
      res.end(data);
    } catch { res.writeHead(404); res.end('not found'); }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { url: `http://localhost:${server.address().port}`, requests, close: () => server.close() };
}

export async function launchBrowser() {
  const args = chromium.args.filter((a) => a !== '--single-process');
  return puppeteer.launch({ args: [...args, '--no-sandbox'], executablePath: await chromium.executablePath(), headless: 'shell', protocolTimeout: 900_000 });
}
