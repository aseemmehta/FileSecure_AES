// Scripted UI test: real Chromium, real clicks, real worker. Development only.
// Needs:  npm i   (puppeteer-core, @sparticuz/chromium, axe-core)     Run:  npm run test:ui
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, rmSync, openSync, ftruncateSync, closeSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes, createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { startServer, launchBrowser, ROOT } from './harness.mjs';

const require = createRequire(import.meta.url);
const AXE = require.resolve('axe-core/axe.min.js');
const REF = join(ROOT, 'reference/fsec_ref.py');
const work = mkdtempSync(join(tmpdir(), 'fsec-ui-'));
const dl = join(work, 'downloads'); mkdirSync(dl);
const shots = process.env.SHOTS_DIR; if (shots) mkdirSync(shots, { recursive: true });
const sha = (b) => createHash('sha256').update(b).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pyOk = spawnSync('python3', ['-c', 'import cryptography']).status === 0;

const srv = await startServer();
const browser = await launchBrowser();
const cdp = await browser.target().createCDPSession();
await cdp.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: dl });

let failed = 0, passed = 0;
const info = [];
async function test(name, fn) {
  try { await fn(); passed++; console.log(`PASS  ${name}`); }
  catch (e) { failed++; console.log(`FAIL  ${name}\n      ${String(e.message ?? e).split('\n')[0]}`); }
}
const ok = (cond, msg) => { if (!cond) throw new Error(msg); };

// ---------------------------------------------------------------- page helpers
const consoleProblems = [];
async function openPage({ mode = 'memory', w = 1000, h = 900, scheme = 'light' } = {}) {
  const page = await browser.newPage();
  await page.setViewport({ width: w, height: h, deviceScaleFactor: 1 });
  await page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: scheme }]);
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') consoleProblems.push(m.text()); });
  page.on('pageerror', (e) => consoleProblems.push('pageerror: ' + e.message));
  await page.evaluateOnNewDocument((mode) => {
    if (mode === 'memory') {
      Object.defineProperty(window, 'showSaveFilePicker', { value: undefined, configurable: true });
    } else {
      window.__picks = [];
      window.showSaveFilePicker = async (opts) => {
        const root = await navigator.storage.getDirectory();
        const name = 'out-' + Math.random().toString(36).slice(2, 8) + '-' + opts.suggestedName.replace(/[^\w.-]/g, '_');
        window.__picks.push({ opts, name });
        return root.getFileHandle(name, { create: true });
      };
      window.__opfsRead = async (name) => {
        const root = await navigator.storage.getDirectory();
        const buf = new Uint8Array(await (await (await root.getFileHandle(name)).getFile()).arrayBuffer());
        let s = ''; for (let i = 0; i < buf.length; i += 32768) s += String.fromCharCode(...buf.subarray(i, i + 32768));
        return btoa(s);
      };
      window.__opfsSize = async (name) => (await (await (await navigator.storage.getDirectory()).getFileHandle(name)).getFile()).size;
    }
  }, mode);
  await page.goto(`${srv.url}/app/`);
  return page;
}
const text = (page, sel) => page.$eval(sel, (el) => el.textContent.trim());
const visible = (page, sel) => page.$eval(sel, (el) => !el.hidden && el.offsetParent !== null);
const waitShown = (page, sel, timeout = 60_000) => page.waitForFunction((s) => { const e = document.querySelector(s); return e && !e.hidden; }, { timeout }, sel);
const settle = async (page) => { await page.waitForFunction(() => !document.querySelector('#enc-start-hint').textContent.includes('Checking')); await sleep(150); };
const startDisabled = (page) => page.$eval('#enc-start', (b) => b.disabled);
const hint = (page) => text(page, '#enc-start-hint');
async function typeInto(page, sel, value) { await page.$eval(sel, (e) => { e.value = ''; }); await page.type(sel, value); }
async function screen(page) { return page.$$eval('[data-screen]', (els) => els.find((e) => !e.hidden)?.id); }

async function download(page, sel) {
  for (const f of readdirSync(dl)) rmSync(join(dl, f), { force: true });
  await page.click(sel);
  for (let i = 0; i < 200; i++) {
    const files = readdirSync(dl).filter((f) => !f.endsWith('.crdownload') && !f.startsWith('.'));
    if (files.length) { await sleep(150); return { name: files[0], data: readFileSync(join(dl, files[0])) }; }
    await sleep(100);
  }
  throw new Error('download did not arrive');
}
function mkFile(name, bytes) { const p = join(work, name); writeFileSync(p, bytes); return p; }
function mkSparse(name, size) { const p = join(work, name); const fd = openSync(p, 'w'); ftruncateSync(fd, size); closeSync(fd); return p; }
const upload = async (page, sel, path) => (await page.$(sel)).uploadFile(path);
const pyDecrypt = (src, dst, ...secretArgs) => spawnSync('python3', [REF, 'decrypt', src, dst, ...secretArgs], { encoding: 'utf8' });

async function axeAudit(page, label) {
  await page.evaluate(readFileSync(AXE, 'utf8')); // via the debug channel, so the page's security policy stays in force
  const v = await page.evaluate(async () => (await axe.run(document, { runOnly: ['wcag2a', 'wcag2aa', 'best-practice'] }))
    .violations.map((x) => ({ id: x.id, impact: x.impact, target: x.nodes.slice(0, 2).map((n) => n.target.join(' ')).join(' | ') })));
  const bad = v.filter((x) => x.impact === 'serious' || x.impact === 'critical');
  for (const x of v.filter((y) => !bad.includes(y))) info.push(`axe (${x.impact}) ${label}: ${x.id} at ${x.target}`);
  ok(bad.length === 0, `axe ${label}: ${bad.map((x) => `${x.id} [${x.impact}] ${x.target}`).join('; ')}`);
  const noOverflow = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
  ok(noOverflow, `horizontal overflow on ${label}`);
}
async function shot(page, name) { if (shots) await page.screenshot({ path: join(shots, name + '.png'), fullPage: true }); }

const STRONG = 'k9#Tz!qW2m@Lp7xR-ocean';
const PLAIN = randomBytes(3 * 1024 * 1024 + 7);
const plainPath = mkFile('data.bin', PLAIN);

// ================================================================ tests
await test('page loads: no console errors, only same-origin requests, no storage or cookies used', async () => {
  const page = await openPage();
  ok(await visible(page, '#screen-home'), 'home visible');
  ok((await page.title()).includes('FileSecure'), 'title');
  ok(srv.requests.every((p) => p.startsWith('/app/') || p.startsWith('/src/') || p.startsWith('/vendor/') || p.startsWith('/assets/')), 'unexpected files requested');
  const used = await page.evaluate(() => ({ ls: localStorage.length, ss: sessionStorage.length, cookie: document.cookie }));
  ok(used.ls === 0 && used.ss === 0 && used.cookie === '', JSON.stringify(used));
  await page.close();
});

await test('keyboard: focus moves to the new screen heading', async () => {
  const page = await openPage();
  await page.click('#btn-go-encrypt');
  ok((await page.evaluate(() => document.activeElement?.textContent)) === 'Encrypt a file', 'encrypt heading focused');
  await page.click('#enc-back');
  ok((await page.evaluate(() => document.activeElement?.tagName)) === 'H1', 'home heading focused');
  await page.close();
});

await test('theme follows the system setting (light and dark differ)', async () => {
  const a = await openPage({ scheme: 'light' }), b = await openPage({ scheme: 'dark' });
  const bg = (p) => p.evaluate(() => getComputedStyle(document.body).backgroundColor);
  const [x, y] = [await bg(a), await bg(b)];
  ok(x !== y, `same background ${x}`);
  await a.close(); await b.close();
});

let pwEncrypted; // the .fsec made by the UI in the password test
await test('encrypt with a password (memory path): rules enforced, result downloads, fields cleared', async () => {
  const page = await openPage();
  await page.click('#btn-go-encrypt');
  ok(await startDisabled(page), 'disabled before file');
  await upload(page, '#enc-file', plainPath);
  ok((await text(page, '#enc-file-info')).startsWith('data.bin'), 'file info');
  await typeInto(page, '#enc-pw', 'weak1'); await settle(page);
  ok(await startDisabled(page) && /at least 14/.test(await hint(page)), 'short password: ' + await hint(page));
  await typeInto(page, '#enc-pw', 'passwordpassword'); await typeInto(page, '#enc-pw2', 'passwordpassword'); await settle(page);
  ok(await startDisabled(page) && /stronger/.test(await hint(page)), 'common password: ' + await hint(page));
  await typeInto(page, '#enc-pw', STRONG); await typeInto(page, '#enc-pw2', STRONG + 'x'); await settle(page);
  ok(await startDisabled(page) && /match/.test(await hint(page)), 'mismatch: ' + await hint(page));
  await typeInto(page, '#enc-pw2', STRONG); await settle(page);
  ok(!(await startDisabled(page)), 'enabled with a good password: ' + await hint(page));
  await typeInto(page, '#enc-pw', STRONG); await typeInto(page, '#enc-pw2', STRONG); await settle(page);
  await page.click('#enc-start');
  await waitShown(page, '#screen-done');
  ok(/File encrypted/.test(await text(page, '#done-title')), 'done title');
  const pwLeft = await page.$$eval('#enc-pw, #enc-pw2', (els) => els.map((e) => e.value).join(''));
  ok(pwLeft === '', 'password fields not cleared');
  const f = await download(page, '#done-download');
  ok(f.name === 'data.bin.fsec' && f.data.subarray(0, 4).toString() === 'FSEC', `download ${f.name}`);
  ok(f.data.length > PLAIN.length && f.data.length < PLAIN.length + 1000, 'size');
  pwEncrypted = join(work, 'data.bin.fsec'); writeFileSync(pwEncrypted, f.data);
  if (pyOk) {
    const r = pyDecrypt(pwEncrypted, join(work, 'py1.out'), '--password', STRONG);
    ok(r.status === 0 && sha(readFileSync(join(work, 'py1.out'))) === sha(PLAIN), 'Python could not read the file made by the page: ' + r.stderr);
  }
  await shot(page, 'done-password');
  await page.close();
});

await test('decrypt with a password (memory path): header detected, wrong password refused, content identical', async () => {
  const page = await openPage();
  await page.click('#btn-go-decrypt');
  await upload(page, '#dec-file', pwEncrypted);
  await waitShown(page, '#dec-secret-card');
  const info1 = await text(page, '#dec-file-info');
  ok(/AES-256/.test(info1) && /password/.test(info1), info1);
  ok(await visible(page, '#dec-password-box') && !(await visible(page, '#dec-key-box')), 'password box only');
  await typeInto(page, '#dec-pw', 'a wrong password entirely');
  await page.click('#dec-check');
  await waitShown(page, '#dec-error');
  ok(/Wrong password or key/.test(await text(page, '#dec-error')), 'wrong password message');
  ok(!(await visible(page, '#dec-opened')), 'must not open');
  await typeInto(page, '#dec-pw', STRONG);
  await page.keyboard.press('Enter');
  await waitShown(page, '#dec-opened');
  ok((await text(page, '#dec-name')) === 'data.bin', 'name');
  ok(/3\.0 MB/.test(await text(page, '#dec-size')), 'size ' + await text(page, '#dec-size'));
  await page.click('#dec-save');
  await waitShown(page, '#screen-done');
  ok(/File decrypted/.test(await text(page, '#done-title')), 'title');
  const f = await download(page, '#done-download');
  ok(f.name === 'data.bin' && sha(f.data) === sha(PLAIN), 'decrypted bytes differ');
  ok((await page.$$eval('#dec-pw', (e) => e[0].value)) === '', 'password field not cleared');
  await page.close();
});

await test('random key flow on desktop light and phone dark: gating, typo/wrong-key/wrong-size errors, accessibility, layout', async () => {
  for (const v of [{ w: 1000, h: 900, scheme: 'light', tag: 'desktop-light' }, { w: 375, h: 700, scheme: 'dark', tag: 'phone-dark' }]) {
    const page = await openPage(v);
    const small = mkFile('note.txt', Buffer.from('a short secret note, ' + v.tag));
    await axeAudit(page, `${v.tag} home`); await shot(page, `${v.tag}-1-home`);
    await page.click('#btn-go-encrypt');
    await upload(page, '#enc-file', small);
    await typeInto(page, '#enc-pw', 'short');
    await settle(page);
    await axeAudit(page, `${v.tag} encrypt (weak password)`); await shot(page, `${v.tag}-2-encrypt-weak`);
    await page.click('input[name="enc-alg"][value="128"]');
    await page.click('input[name="enc-mode"][value="key"]');
    await page.waitForFunction(() => document.querySelector('#enc-key-text').textContent.length > 20);
    const keyText = await text(page, '#enc-key-text');
    ok(/^([0-9a-f]{8}-){4}[0-9a-f]{4}$/.test(keyText), 'AES-128 key text: ' + keyText);
    ok(await startDisabled(page) && /Save your key/.test(await hint(page)), 'gated until saved');
    await page.click('#enc-key-copy');
    await page.waitForFunction(() => document.querySelector('#enc-key-status').textContent.length > 0, { timeout: 8000 });
    const kf = await download(page, '#enc-key-download');
    ok(kf.name === 'note.txt.key.txt' && kf.data.toString().includes(keyText), 'key file');
    await axeAudit(page, `${v.tag} encrypt (key)`); await shot(page, `${v.tag}-3-encrypt-key`);
    await page.click('#enc-key-saved');
    ok(!(await startDisabled(page)), 'enabled after tick');
    // changing the AES size makes a new key and clears the tick
    await page.click('input[name="enc-alg"][value="256"]');
    await page.waitForFunction((old) => document.querySelector('#enc-key-text').textContent !== old && document.querySelector('#enc-key-text').textContent.length > 60, {}, keyText);
    ok(await startDisabled(page), 'tick must reset with a new key');
    await page.click('input[name="enc-alg"][value="128"]');
    await page.waitForFunction(() => /^([0-9a-f]{8}-){4}[0-9a-f]{4}$/.test(document.querySelector('#enc-key-text').textContent));
    const key128 = await text(page, '#enc-key-text');
    const kf2 = await download(page, '#enc-key-download'); // the key file for the FINAL key
    ok(kf2.data.toString().includes(key128), 'key file has the final key');
    await page.click('#enc-key-saved');
    await page.click('#enc-start');
    await waitShown(page, '#screen-done');
    ok((await text(page, '#done-key-text')) === key128, 'key shown again on the done screen');
    await axeAudit(page, `${v.tag} done`); await shot(page, `${v.tag}-4-done`);
    const f = await download(page, '#done-download');
    const encPath = mkFile(`note-${v.tag}.fsec`, f.data);
    if (pyOk) {
      const r = pyDecrypt(encPath, join(work, 'py2.out'), '--key', key128);
      ok(r.status === 0 && readFileSync(join(work, 'py2.out')).toString().includes(v.tag), 'Python could not read: ' + r.stderr);
    }

    await page.click('#done-home');
    await page.click('#btn-go-decrypt');
    await upload(page, '#dec-file', encPath);
    await waitShown(page, '#dec-secret-card');
    const info2 = await text(page, '#dec-file-info');
    ok(/AES-128/.test(info2) && /random key/.test(info2), info2);
    ok(await visible(page, '#dec-key-box') && !(await visible(page, '#dec-password-box')), 'key box only');
    const k256 = await page.evaluate(async () => { const m = await import('/src/index.js'); return m.formatMasterKey(m.generateMasterKey(256)); });
    const k128 = await page.evaluate(async () => { const m = await import('/src/index.js'); return m.formatMasterKey(m.generateMasterKey(128)); });
    const typo = key128.slice(0, 5) + (key128[5] === '0' ? '1' : '0') + key128.slice(6);
    for (const [bad, re, why] of [[typo, /typing mistake/, 'typo'], [k256, /AES-256, but the file uses AES-128/, 'wrong size'], [k128, /Wrong password or key/, 'wrong key'], ['nonsense', /wrong length|not 0-9/, 'garbage']]) {
      await typeInto(page, '#dec-key', bad);
      await page.click('#dec-check');
      await page.waitForFunction((r) => new RegExp(r).test(document.querySelector('#dec-error').textContent), {}, re.source);
      ok(!(await visible(page, '#dec-opened')), `${why}: must not open`);
    }
    await axeAudit(page, `${v.tag} decrypt (error shown)`); await shot(page, `${v.tag}-5-decrypt-error`);
    // paste the key together with other text (like the whole key file)
    await typeInto(page, '#dec-key', kf2.data.toString());
    await page.click('#dec-check');
    await waitShown(page, '#dec-opened');
    ok((await text(page, '#dec-name')) === 'note.txt', 'name');
    await axeAudit(page, `${v.tag} decrypt (opened)`); await shot(page, `${v.tag}-6-decrypt-opened`);
    await page.click('#dec-save');
    await waitShown(page, '#screen-done');
    const out = await download(page, '#done-download');
    ok(out.data.toString().includes(v.tag), 'decrypted content');
    await page.close();
  }
});

await test('empty file: encrypt and decrypt through the page', async () => {
  const page = await openPage();
  await page.click('#btn-go-encrypt');
  await upload(page, '#enc-file', mkFile('empty.txt', Buffer.alloc(0)));
  await typeInto(page, '#enc-pw', STRONG); await typeInto(page, '#enc-pw2', STRONG); await settle(page);
  await page.click('#enc-start'); await waitShown(page, '#screen-done');
  const f = await download(page, '#done-download');
  const p = mkFile('empty.txt.fsec', f.data);
  await page.click('#done-home'); await page.click('#btn-go-decrypt');
  await upload(page, '#dec-file', p); await waitShown(page, '#dec-secret-card');
  await typeInto(page, '#dec-pw', STRONG); await page.click('#dec-check'); await waitShown(page, '#dec-opened');
  await page.click('#dec-save'); await waitShown(page, '#screen-done');
  const out = await download(page, '#done-download');
  ok(out.name === 'empty.txt' && out.data.length === 0, `got ${out.name} ${out.data.length}`);
  await page.close();
});

await test('bad input to decrypt: not a .fsec file, too short, cut off', async () => {
  const page = await openPage();
  await page.click('#btn-go-decrypt');
  await upload(page, '#dec-file', mkFile('notes.txt', Buffer.from('this is just some plain text that is long enough to have a header '.repeat(3))));
  await waitShown(page, '#dec-file-error');
  ok(/not a FileSecure/.test(await text(page, '#dec-file-error')), await text(page, '#dec-file-error'));
  ok(!(await visible(page, '#dec-secret-card')), 'no password box for a bad file');
  await upload(page, '#dec-file', mkFile('tiny.txt', Buffer.from('hi')));
  await page.waitForFunction(() => /not a FileSecure/.test(document.querySelector('#dec-file-error').textContent));
  const full = readFileSync(pwEncrypted);
  await upload(page, '#dec-file', mkFile('cut.fsec', full.subarray(0, full.length - 100)));
  await waitShown(page, '#dec-secret-card');
  ok(await page.$eval('#dec-file-error', (e) => e.hidden), 'old file error must be cleared');
  await typeInto(page, '#dec-pw', STRONG); await page.click('#dec-check');
  await waitShown(page, '#dec-error');
  ok(/incomplete or damaged/.test(await text(page, '#dec-error')), await text(page, '#dec-error'));
  await page.close();
});

await test('memory limit: a file over 200 MB is refused at once in a browser without the Save dialog', async () => {
  const page = await openPage();
  await page.click('#btn-go-encrypt');
  await upload(page, '#enc-file', mkSparse('over-cap.bin', 210 * 1024 * 1024));
  await waitShown(page, '#enc-file-error');
  ok(/up to 200 MB/.test(await text(page, '#enc-file-error')), await text(page, '#enc-file-error'));
  ok(await startDisabled(page) && /Choose a file/.test(await hint(page)), 'start must stay disabled');
  ok(await visible(page, '#screen-encrypt'), 'stay on the screen');
  await page.close();
});

await test('home page tells Firefox/Safari-type browsers about the 200 MB limit', async () => {
  const page = await openPage();
  ok(/up to 200 MB/.test(await text(page, '#note-browser')), 'note');
  const chromium = await openPage({ mode: 'disk' });
  ok(!(await visible(chromium, '#note-browser')), 'no note when the Save dialog exists');
  await page.close(); await chromium.close();
});

await test('big-file warning appears for an 11 GB file (disk path)', async () => {
  const page = await openPage({ mode: 'disk' });
  await page.click('#btn-go-encrypt');
  await upload(page, '#enc-file', mkSparse('huge.bin', 11 * 1024 ** 3));
  await waitShown(page, '#enc-big-warning');
  const t = await text(page, '#enc-big-warning');
  ok(/11 GB/.test(t) && /free disk space/.test(t) && /awake/.test(t), t);
  await page.close();
});

await test('disk path (Save dialog): suggested names, result in the chosen file, round trip identical', async () => {
  const page = await openPage({ mode: 'disk' });
  const data = randomBytes(20 * 1024 * 1024 + 3);
  await page.click('#btn-go-encrypt');
  await upload(page, '#enc-file', mkFile('big.bin', data));
  await typeInto(page, '#enc-pw', STRONG); await typeInto(page, '#enc-pw2', STRONG); await settle(page);
  await page.click('#enc-start');
  await waitShown(page, '#screen-done');
  const picks = await page.evaluate(() => window.__picks);
  ok(picks[0].opts.suggestedName === 'big.bin.fsec' && picks[0].opts.types?.[0].accept['application/octet-stream'][0] === '.fsec', JSON.stringify(picks[0].opts));
  ok(/Saved as out-/.test(await text(page, '#done-text')), await text(page, '#done-text'));
  ok(!(await visible(page, '#done-download-box')), 'no download button on the disk path');
  const b64 = await page.evaluate((n) => window.__opfsRead(n), picks[0].name);
  const encPath = mkFile('big.bin.fsec', Buffer.from(b64, 'base64'));
  await page.click('#done-home'); await page.click('#btn-go-decrypt');
  await upload(page, '#dec-file', encPath); await waitShown(page, '#dec-secret-card');
  await typeInto(page, '#dec-pw', STRONG); await page.click('#dec-check'); await waitShown(page, '#dec-opened');
  await page.click('#dec-save'); await waitShown(page, '#screen-done');
  const picks2 = await page.evaluate(() => window.__picks);
  ok(picks2[1].opts.suggestedName === 'big.bin' && picks2[1].opts.types?.[0].accept['application/octet-stream'][0] === '.bin', JSON.stringify(picks2[1].opts));
  const out = Buffer.from(await page.evaluate((n) => window.__opfsRead(n), picks2[1].name), 'base64');
  ok(sha(out) === sha(data), 'decrypted file differs');
  await page.close();
});

await test('cancel a long job: progress screen works, Cancel returns to the form, nothing is written', async () => {
  const v = { mode: 'disk', w: 375, h: 700, scheme: 'dark' };
  const page = await openPage(v);
  await page.click('#btn-go-encrypt');
  await upload(page, '#enc-file', mkSparse('two-gib.bin', 2 * 1024 ** 3));
  await typeInto(page, '#enc-pw', STRONG); await typeInto(page, '#enc-pw2', STRONG); await settle(page);
  await page.click('#enc-start');
  await waitShown(page, '#screen-working');
  await page.waitForFunction(() => parseInt(document.querySelector('#work-percent').textContent, 10) >= 1, { timeout: 60_000 });
  ok(Number(await page.$eval('#work-bar', (e) => e.getAttribute('aria-valuenow'))) >= 1, 'aria-valuenow');
  ok(/MB\/s|KB\/s/.test(await text(page, '#work-speed')) || (await text(page, '#work-speed')) === '—', 'speed text');
  await axeAudit(page, 'phone-dark working'); await shot(page, 'phone-dark-7-working');
  await page.click('#work-cancel');
  await waitShown(page, '#screen-encrypt');
  ok(/Cancelled/.test(await text(page, '#enc-error')), await text(page, '#enc-error'));
  const name = (await page.evaluate(() => window.__picks))[0].name;
  ok((await page.evaluate((n) => window.__opfsSize(n), name)) === 0, 'cancelled job must leave the target empty');
  ok(!(await startDisabled(page)), 'user can try again right away (password kept)');
  await page.close();
});

await test('a failed Save dialog (user closes it) returns quietly to the form', async () => {
  const page = await openPage({ mode: 'disk' });
  await page.evaluateOnNewDocument(() => {});
  await page.evaluate(() => { window.showSaveFilePicker = async () => { throw new DOMException('closed', 'AbortError'); }; });
  await page.click('#btn-go-encrypt');
  await upload(page, '#enc-file', mkFile('x.txt', Buffer.from('x')));
  await typeInto(page, '#enc-pw', STRONG); await typeInto(page, '#enc-pw2', STRONG); await settle(page);
  await page.click('#enc-start'); await sleep(500);
  ok(await visible(page, '#screen-encrypt') && !(await visible(page, '#enc-error')), 'must stay on the form without an error');
  await page.close();
});

await test('no console errors or warnings in the whole run', async () => {
  ok(consoleProblems.length === 0, consoleProblems.slice(0, 3).join(' || '));
});

await browser.close(); srv.close();
rmSync(work, { recursive: true, force: true });
if (info.length) console.log('\nOther accessibility notes (not failures):\n  ' + [...new Set(info)].join('\n  '));
console.log(`\n${passed} passed, ${failed} failed.`);
process.exit(failed ? 1 : 0);
