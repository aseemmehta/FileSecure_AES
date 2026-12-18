// Development tool: where does browser memory go? Run: node tests/browser/memprobe.mjs
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { spawnSync } from 'node:child_process';
import chromium from '@sparticuz/chromium';
import puppeteer from 'puppeteer-core';

const ROOT = new URL('../../', import.meta.url).pathname;
const MIME = { '.js': 'text/javascript', '.html': 'text/html' };
const server = http.createServer(async (req, res) => {
  try { const p = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)); const d = await readFile(join(ROOT, p)); res.writeHead(200, { 'content-type': MIME[extname(p)] ?? 'application/octet-stream' }); res.end(d); }
  catch { res.writeHead(404); res.end(); }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const browser = await puppeteer.launch({ args: [...chromium.args.filter((a) => a !== '--single-process'), '--no-sandbox'], executablePath: await chromium.executablePath(), headless: 'shell', protocolTimeout: 900_000 });
const page = await browser.newPage();
await page.goto(`http://localhost:${server.address().port}/tests/browser/smoke.html`);
await page.waitForFunction('window.smokeReady === true');

function byType() {
  const t = {};
  for (const l of spawnSync('ps', ['-eo', 'rss,args'], { encoding: 'utf8' }).stdout.split('\n')) {
    if (!l.includes('chromium')) continue;
    const m = l.match(/--type=(\w[\w-]*)/);
    const k = m ? m[1] : 'browser';
    t[k] = (t[k] ?? 0) + (parseInt(l, 10) || 0) / 1024;
  }
  return t;
}
async function measure(label, fn, mib) {
  await new Promise((r) => setTimeout(r, 1500));
  const base = byType(); const peak = { ...base };
  const timer = setInterval(() => { for (const [k, v] of Object.entries(byType())) peak[k] = Math.max(peak[k] ?? 0, v); }, 50);
  await page.evaluate((f, m) => window.probe[f](m), fn, mib);
  clearInterval(timer);
  const growth = Object.entries(peak).map(([k, v]) => [k, v - (base[k] ?? 0)]).filter(([, g]) => g > 5).map(([k, g]) => `${k} +${g.toFixed(0)}`).join(', ');
  console.log(`${label.padEnd(38)} ${growth || 'no process grew by more than 5 MiB'}`);
}
// Source files stored on disk (like a file the user picked), made BEFORE measuring.
for (const mib of [100, 500, 1000]) {
  await page.evaluate((m) => window.probe.prepareSource(m), mib);
  await measure('disk file -> encrypt -> discarded', 'encryptFromDisk', false);
  await measure('disk file -> encrypt -> OPFS file', 'encryptFromDisk', true);
  console.log(`   (source file above: ${mib} MiB)`);
  await page.evaluate(() => window.probe.dropSource());
}
await browser.close(); server.close();
