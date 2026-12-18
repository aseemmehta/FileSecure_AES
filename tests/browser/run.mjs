// Real-browser test: Chromium + real Web Worker + real file handles (OPFS).
// Needs:  npm i -D puppeteer-core @sparticuz/chromium      Run:  npm run test:browser
import http from 'node:http';
import { readFile, writeFile, mkdtemp } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import chromium from '@sparticuz/chromium';
import puppeteer from 'puppeteer-core';

const ROOT = new URL('../../', import.meta.url).pathname;
const MIME = { '.js': 'text/javascript', '.html': 'text/html', '.json': 'application/json' };
const server = http.createServer(async (req, res) => {
  try {
    const p = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname));
    if (p.includes('..')) throw new Error('no');
    const data = await readFile(join(ROOT, p));
    res.writeHead(200, { 'content-type': MIME[extname(p)] ?? 'application/octet-stream' });
    res.end(data);
  } catch { res.writeHead(404); res.end('not found'); }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const url = `http://localhost:${server.address().port}/tests/browser/smoke.html`;

const args = chromium.args.filter((a) => a !== '--single-process');
const browser = await puppeteer.launch({ args: [...args, '--no-sandbox'], executablePath: await chromium.executablePath(), headless: 'shell', protocolTimeout: 900_000 });
const page = await browser.newPage();
page.on('console', (m) => { if (m.type() === 'error') console.log('  [browser console error]', m.text()); });
page.on('pageerror', (e) => console.log('  [page error]', e.message));
await page.goto(url);
await page.waitForFunction('window.smokeReady === true', { timeout: 30_000 });

let failed = 0;
const check = (name, ok, extra = '') => { if (!ok) failed++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`); };
const run = (fn, ...a) => page.evaluate((f, args) => window.smoke[f](...args), fn, a);

// browser memory (all browser processes) while a job runs
const browserRss = () => {
  const out = spawnSync('ps', ['-eo', 'rss,args'], { encoding: 'utf8' }).stdout.split('\n');
  return out.filter((l) => l.includes('/tmp/chromium') || l.includes('chromium')).reduce((s, l) => s + (parseInt(l, 10) || 0), 0) / 1024;
};

const caps = await run('caps');
console.log('Browser:', caps.userAgent);
check('secure context + Web Crypto', caps.secureContext);
check('Web Workers available', caps.worker);
check('OPFS available (stands in for the file picker)', caps.opfs);
console.log(`      showSaveFilePicker in this headless build: ${caps.fileSystemAccess}`);

for (const alg of [128, 256]) {
  const r = await run('memoryFlow', alg, 'key', 9);
  check(`memory path, AES-${alg}, key, 9 MiB, real worker`, r.ok && r.blobIsNull === false, `(${r.ms} ms)`);
}
{
  const t = Date.now();
  const r = await run('memoryFlow', 256, 'password', 2);
  check('memory path, AES-256, password (600,000 iterations), 2 MiB', r.ok, `(${r.ms} ms total, encrypt + decrypt each derive the key)`);
}
for (const alg of [128, 256]) {
  const r = await run('diskFlow', alg, 20);
  check(`disk path (file handle in worker), AES-${alg}, 20 MiB`, r.ok, `(${r.ms} ms, ${r.progressCalls} progress updates)`);
}
// Big files. The source is stored on disk first (like a file the user picked), then we measure
// memory while the real worker encrypts and decrypts it with real file handles.
for (const mib of [100, 1000]) {
  await page.evaluate((m) => window.probe.prepareSource(m), mib);
  await new Promise((r) => setTimeout(r, 1500)); // let the browser settle
  const base = browserRss(); let peak = base;
  const timer = setInterval(() => { peak = Math.max(peak, browserRss()); }, 100);
  const t = Date.now();
  const r = await run('bigDiskFlow');
  clearInterval(timer);
  check(`disk file -> worker -> disk -> worker -> disk, AES-256, ${mib} MiB, content identical`, r.ok, `(${((Date.now() - t) / 1000).toFixed(1)} s)`);
  console.log(`      all browser processes: ${base.toFixed(0)} MiB before, ${peak.toFixed(0)} MiB peak, growth ${(peak - base).toFixed(0)} MiB`);
}
{
  const r = await run('cancelFlow');
  check('cancel a 200 MiB encrypt: CANCELLED, old file content kept', r.code === 'CANCELLED' && r.oldContentKept, JSON.stringify(r));
}
{
  const r = await run('tamperFlow');
  check('changed byte in a middle chunk: error, output file untouched', r.err?.code === 'WRONG_KEY_OR_CORRUPT' && r.outputKept, JSON.stringify(r.err));
}
{
  const r = await run('wrongSecret');
  check('wrong password: clear error', r.err?.code === 'WRONG_KEY_OR_CORRUPT', r.err?.message);
}

// ---- Python cross-check with files made by the REAL browser ----
const probe = spawnSync('python3', ['-c', 'import cryptography']);
if (probe.status !== 0) {
  console.log('SKIP  Python cross-check (needs python3 + cryptography)');
} else {
  const REF = join(ROOT, 'reference/fsec_ref.py');
  const dir = await mkdtemp(join(tmpdir(), 'fsec-br-'));
  const SIZE = 3 * 1024 * 1024 + 5;
  const pat = Buffer.from(Array.from({ length: SIZE }, (_, i) => i % 251));
  const patSha = createHash('sha256').update(pat).digest('hex');
  for (const alg of [128, 256]) for (const mode of ['key', 'password']) for (const via of ['memory', 'disk']) {
    const keyText = mode === 'key' ? await run('newKeyText', alg) : null;
    const b64 = await run('produce', alg, mode, via, SIZE, keyText);
    await writeFile(join(dir, 'b.fsec'), Buffer.from(b64, 'base64'));
    const secretArgs = mode === 'key' ? ['--key', keyText] : ['--password', 'browser test long passphrase'];
    const r = spawnSync('python3', [REF, 'decrypt', join(dir, 'b.fsec'), join(dir, 'b.out'), ...secretArgs], { encoding: 'utf8' });
    const got = r.status === 0 ? createHash('sha256').update(await readFile(join(dir, 'b.out'))).digest('hex') : r.stderr;
    check(`browser (${via}) -> Python, AES-${alg}, ${mode}`, got === patSha);
  }
  for (const alg of [128, 256]) for (const mode of ['key', 'password']) {
    const keyText = mode === 'key' ? await run('newKeyText', alg) : null;
    await writeFile(join(dir, 'p.in'), pat);
    const secretArgs = mode === 'key' ? ['--key', keyText] : ['--password', 'browser test long passphrase'];
    const e = spawnSync('python3', [REF, 'encrypt', join(dir, 'p.in'), join(dir, 'p.fsec'), '--alg', String(alg), ...secretArgs], { encoding: 'utf8' });
    const b64 = (await readFile(join(dir, 'p.fsec'))).toString('base64');
    const r = e.status === 0 ? await run('consume', b64, mode, keyText) : { sha: e.stderr };
    check(`Python -> browser, AES-${alg}, ${mode}`, r.sha === patSha && r.name === 'p.in');
  }
}

await browser.close();
server.close();
console.log(failed === 0 ? '\nAll browser checks passed.' : `\n${failed} browser check(s) FAILED.`);
process.exit(failed === 0 ? 0 : 1);
