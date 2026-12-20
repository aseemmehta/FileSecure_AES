// Landing page, privacy page, consent banner, theme, frame guard, sub-folder hosting. Real Chromium. Development only.
// Run:  npm run test:site        (SHOTS_DIR=./shots to save screenshots)
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, rmSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { PNG } from 'pngjs';
import { startServer, launchBrowser } from './harness.mjs';

const require = createRequire(import.meta.url);
const AXE = require.resolve('axe-core/axe.min.js');
const work = mkdtempSync(join(tmpdir(), 'fsec-site-'));
const dl = join(work, 'dl'); mkdirSync(dl);
const shots = process.env.SHOTS_DIR; if (shots) mkdirSync(shots, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const srv = await startServer();
const sub = await startServer({ prefix: '/filesecure' });
const browser = await launchBrowser();
const cdp = await browser.target().createCDPSession();
await cdp.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: dl });

let passed = 0, failed = 0; const notes = [];
async function test(name, fn) {
  try { await fn(); passed++; console.log(`PASS  ${name}`); }
  catch (e) { failed++; console.log(`FAIL  ${name}\n      ${String(e.message ?? e).split('\n')[0]}`); }
}
const ok = (c, m) => { if (!c) throw new Error(m); };

const GA = { GA_ID: 'G-TEST12345', REPO_URL: 'https://github.com/example-user/filesecure', ISSUES_URL: 'https://github.com/example-user/filesecure/issues' };
const consoleAll = [];

// Every page gets its own browser context, so storage and cookies from one test never leak into the next.
async function isolatedPage() {
  const ctx = await (browser.createBrowserContext ? browser.createBrowserContext() : browser.createIncognitoBrowserContext());
  const page = await ctx.newPage();
  const close = page.close.bind(page);
  page.close = async () => { await close().catch(() => {}); await ctx.close().catch(() => {}); };
  return page;
}

async function openSite(path, { server = srv, w = 1000, h = 900, scheme = 'light', reduced = false, config = null, storage = {}, noPicker = true } = {}) {
  const page = await isolatedPage();
  const rec = { google: [], outside: [], bad: [] };
  const ours = new Set([server.url, server.url.replace('localhost', '127.0.0.1')]);
  await page.setViewport({ width: w, height: h, deviceScaleFactor: 1 });
  await page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: scheme }, { name: 'prefers-reduced-motion', value: reduced ? 'reduce' : 'no-preference' }]);
  await page.setRequestInterception(true);
  page.on('request', (req) => {
    const u = new URL(req.url());
    if (/googletagmanager\.com|google-analytics\.com|analytics\.google\.com/.test(u.host)) {
      rec.google.push(req.url());
      return req.respond({ status: 200, contentType: 'text/javascript', body: 'window.__gtagLoaded=true;' });
    }
    if (!ours.has(u.origin) && u.protocol.startsWith('http')) rec.outside.push(req.url());
    if (config && u.pathname.endsWith('/assets/js/config.js')) {
      const c = { GA_ID: '', REPO_URL: '', ISSUES_URL: '', ...config };
      return req.respond({ status: 200, contentType: 'text/javascript', body: Object.entries(c).map(([k, v]) => `export const ${k} = ${JSON.stringify(v)};`).join('\n') });
    }
    return req.continue();
  });
  page.on('response', (r) => { if (r.status() >= 400 && ours.has(new URL(r.url()).origin)) rec.bad.push(`${r.status()} ${r.url()}`); });
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') consoleAll.push(`${path}: ${m.text()}`); });
  page.on('pageerror', (e) => consoleAll.push(`${path}: pageerror ${e.message}`));
  await page.evaluateOnNewDocument((st, noPicker) => {
    if (noPicker) Object.defineProperty(window, 'showSaveFilePicker', { value: undefined, configurable: true });
    try { if (!sessionStorage.getItem('__seeded')) { for (const [k, v] of Object.entries(st)) localStorage.setItem(k, v); sessionStorage.setItem('__seeded', '1'); } } catch { /* ignore */ }
  }, storage, noPicker);
  await page.goto(server.url + path);
  return { page, rec };
}
const text = (p, s) => p.$eval(s, (e) => e.textContent.trim());
const seen = (p, s) => p.$eval(s, (e) => e.innerText);
const shown = (p, s) => p.$eval(s, (e) => !e.hidden && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden').catch(() => false);
const layer = (p) => p.evaluate(() => (window.dataLayer || []).map((a) => Array.from(a)));
const store = (p, k) => p.evaluate((x) => localStorage.getItem(x), k);
const scrollAll = async (p) => { await p.evaluate(async () => { for (let y = 0; y < document.body.scrollHeight; y += 350) { window.scrollTo({ top: y, behavior: 'instant' }); await new Promise((r) => setTimeout(r, 80)); } window.scrollTo({ top: 0, behavior: 'instant' }); }); await sleep(900); };
const shot = async (p, name, full = true) => { if (shots) await p.screenshot({ path: join(shots, name + '.png'), fullPage: full }); };

async function axeAudit(page, label) {
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' })); // the sticky dock must not sit over the text being checked
  await sleep(700);
  await page.evaluate(readFileSync(AXE, 'utf8')); // via the debug channel, so the page's security policy stays in force
  const v = await page.evaluate(async () => (await axe.run(document, { runOnly: ['wcag2a', 'wcag2aa', 'best-practice'] }))
    .violations.map((x) => ({ id: x.id, impact: x.impact, target: x.nodes.slice(0, 2).map((n) => n.target.join(' ')).join(' | ') })));
  const bad = v.filter((x) => x.impact === 'serious' || x.impact === 'critical');
  for (const x of v.filter((y) => !bad.includes(y))) notes.push(`axe (${x.impact}) ${label}: ${x.id} at ${x.target}`);
  ok(bad.length === 0, `axe ${label}: ${bad.map((x) => `${x.id} [${x.impact}] ${x.target}`).join('; ')}`);
  ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), `horizontal overflow on ${label}`);
}

// ====================================================================== tests
await test('landing page: loads clean, own fonts, nothing from outside, no analytics UI when no GA ID', async () => {
  const { page, rec } = await openSite('/');
  ok((await text(page, 'h1')).includes('Lock a file'), 'h1');
  await page.evaluate(() => document.fonts.ready);
  ok(await page.evaluate(() => document.fonts.check('800 20px "Hanken Grotesk"')), 'font not loaded');
  ok(srv.requests.some((p) => p.includes('hanken-grotesk-latin-800-normal.woff2')), 'font file not requested from our site');
  ok(rec.outside.length === 0 && rec.google.length === 0 && rec.bad.length === 0, JSON.stringify(rec));
  ok(!(await shown(page, '.consent')) && !(await shown(page, '#analytics-settings')), 'analytics UI must be hidden');
  ok(!(await shown(page, 'a[data-link="repo"]')) && !(await shown(page, 'a[data-link="issues"]')), 'config links must stay hidden');
  ok((await page.$eval('svg.art title', (e) => e.textContent)).length > 10 && (await page.$eval('svg.art desc', (e) => e.textContent)).length > 30, 'svg title and desc');
  await page.close();
});

await test('landing page: "Open the tool" goes to the tool, same tab with no opener, and the tool starts', async () => {
  const { page } = await openSite('/');
  await Promise.all([page.waitForNavigation(), page.click('a[data-track="hero"]')]);
  ok(page.url().endsWith('/app/'), page.url());
  ok((await page.evaluate(() => window.opener)) === null, 'opener must be null');
  await page.click('#btn-go-encrypt');
  ok(await shown(page, '#screen-encrypt'), 'tool did not start');
  ok((await page.evaluate(() => getComputedStyle(document.body).fontFamily)).includes('Hanken Grotesk'), 'tool font');
  await page.close();
});

await test('config links appear only when set (source, spec, issues) and open safely', async () => {
  const on = await openSite('/', { config: { REPO_URL: GA.REPO_URL, ISSUES_URL: GA.ISSUES_URL } });
  ok(await shown(on.page, 'footer a[data-link="repo"]') && await shown(on.page, 'footer a[data-link="issues"]'), 'footer links');
  const h = await on.page.$eval('footer a[data-link="repo"]', (a) => [a.href, a.target, a.rel]);
  ok(h[0] === GA.REPO_URL && h[1] === '_blank' && h[2].includes('noopener'), JSON.stringify(h));
  await on.page.click('#faq details:nth-of-type(6) summary');
  ok((await on.page.$eval('a[data-link="spec"]', (a) => a.href)) === GA.REPO_URL + '/blob/main/docs/FORMAT_SPEC.md', 'spec link');
  await on.page.close();
  const p2 = await openSite('/privacy.html', { config: { ISSUES_URL: GA.ISSUES_URL } });
  ok(await shown(p2.page, 'a[data-link="issues"]') && !(await seen(p2.page, '#main')).includes('A contact link will be added'), 'privacy issues link');
  await p2.page.close();
  const bad = await openSite('/', { config: { REPO_URL: 'http://insecure.example/x', ISSUES_URL: 'javascript:alert(1)' } });
  ok(!(await shown(bad.page, 'footer a[data-link="repo"]')) && !(await shown(bad.page, 'footer a[data-link="issues"]')), 'non-https links must stay hidden');
  await bad.page.close();
});

await test('consent: banner, equal buttons, nothing from Google before Allow', async () => {
  const { page, rec } = await openSite('/', { config: GA });
  await page.waitForSelector('.consent');
  ok((await page.$eval('.consent', (e) => e.getAttribute('role') + '|' + e.getAttribute('aria-label'))) === 'dialog|Analytics preferences', 'role');
  ok(/off by default/.test(await text(page, '.consent p')), 'text');
  const styles = await page.$$eval('.consent button', (bs) => bs.map((b) => { const c = getComputedStyle(b); return [b.textContent, c.backgroundColor, c.color, c.paddingLeft, c.minHeight, c.fontSize, c.borderRadius, c.borderTopColor].join('|'); }));
  ok(styles.length === 2 && styles[0].split('|').slice(1).join('|') === styles[1].split('|').slice(1).join('|'), 'Allow and Decline must look the same: ' + styles.join(' // '));
  ok(rec.google.length === 0 && (await layer(page)).length === 0, 'nothing may load before Allow');
  ok(await shown(page, '#analytics-settings'), 'footer button');
  ok((await store(page, 'filesecure-consent-ga')) === null, 'nothing stored before a choice');
  await shot(page, 'site-consent-desktop', false);
  await page.close();
});

await test('consent: Decline (cookies removed, still nothing from Google), reopen from footer, Escape; then Allow loads GA with ads off', async () => {
  const { page, rec } = await openSite('/', { config: GA });
  await page.waitForSelector('.consent');
  await page.evaluate(() => { document.cookie = '_ga=GA1.1.123.456; path=/'; document.cookie = '_ga_TEST12345=x; path=/'; });
  await page.click('.consent button:nth-of-type(2)'); // Decline
  ok((await store(page, 'filesecure-consent-ga')) === 'denied', 'denied stored');
  ok(!(await shown(page, '.consent')), 'banner closed');
  ok(!(await page.evaluate(() => document.cookie)).includes('_ga'), 'analytics cookies must be removed');
  ok(rec.google.length === 0, 'Google contacted after Decline');
  await page.click('#analytics-settings');
  ok(await shown(page, '.consent') && (await page.evaluate(() => document.activeElement.textContent)) === 'Allow', 'reopened with focus inside');
  await page.keyboard.press('Escape');
  ok(!(await shown(page, '.consent')) && (await page.evaluate(() => document.activeElement.id)) === 'analytics-settings', 'Escape closes and returns focus');
  await page.click('#analytics-settings');
  await page.click('.consent button:nth-of-type(1)'); // Allow
  await page.waitForFunction(() => window.__gtagLoaded === true);
  ok((await store(page, 'filesecure-consent-ga')) === 'granted', 'granted stored');
  ok(rec.google.length === 1 && rec.google[0].includes('/gtag/js?id=G-TEST12345'), rec.google.join(','));
  const dl = await layer(page);
  const find = (a, b) => dl.find((e) => e[0] === a && e[1] === b);
  const cons = find('consent', 'default')[2];
  ok(cons.analytics_storage === 'granted' && cons.ad_storage === 'denied' && cons.ad_user_data === 'denied' && cons.ad_personalization === 'denied', JSON.stringify(cons));
  const cfg = find('config', 'G-TEST12345')[2];
  ok(cfg.send_page_view === false && cfg.allow_google_signals === false && cfg.allow_ad_personalization_signals === false, JSON.stringify(cfg));
  const pv = find('event', 'page_view')[2];
  ok(pv.page_path === '/' && !pv.page_location.includes('#') && !pv.page_location.includes('?'), JSON.stringify(pv));
  // click on "Open the tool" is counted (navigation blocked so we can read the data layer)
  await page.evaluate(() => document.addEventListener('click', (e) => e.preventDefault(), true));
  await page.click('a[data-track="hero"]');
  const ev = (await layer(page)).find((e) => e[0] === 'event' && e[1] === 'open_tool_click');
  ok(ev && ev[2].location === 'hero', JSON.stringify(ev));
  // reload: remembered, no banner, GA loads again
  await page.evaluate(() => location.reload());
  await page.waitForFunction(() => window.__gtagLoaded === true);
  ok(!(await shown(page, '.consent')), 'no banner after a choice');
  ok(rec.google.length === 2, 'GA should load again after reload');
  await page.close();
});

await test('consent: the portfolio choice is NOT reused (own key), nothing loads', async () => {
  const { page, rec } = await openSite('/', { config: GA, storage: { 'portfolio-consent-ga': 'granted' } });
  await page.waitForSelector('.consent');
  ok(rec.google.length === 0, 'Google contacted because of another site\'s choice');
  await page.close();
});

await test('consent: the tool page never loads anything from Google, even after Allow on the landing page', async () => {
  const { page, rec } = await openSite('/', { config: GA, storage: { 'filesecure-consent-ga': 'granted' } });
  await page.waitForFunction(() => window.__gtagLoaded === true);
  const before = rec.google.length;
  await Promise.all([page.waitForNavigation(), page.evaluate(() => { location.href = 'app/'; })]);
  await page.click('#btn-go-encrypt');
  await sleep(500);
  ok(rec.google.length === before, 'tool page contacted Google');
  ok((await page.evaluate(() => typeof window.gtag)) === 'undefined' && (await page.evaluate(() => typeof window.dataLayer)) === 'undefined', 'gtag on the tool page');
  await page.close();
});

await test('privacy page: text follows the settings (analytics on / off) and names the real keys', async () => {
  const off = await openSite('/privacy.html');
  ok(/no analytics/.test(await seen(off.page, '#main')) && !(await seen(off.page, '#main')).includes('off by default'), 'off text');
  ok((await seen(off.page, '#main')).includes('A contact link will be added'), 'contact placeholder');
  await off.page.close();
  const on = await openSite('/privacy.html', { config: GA });
  const t = await seen(on.page, '#main');
  ok(t.includes('off by default') && t.includes('filesecure-consent-ga') && !t.includes('currently has no analytics'), 'on text');
  await on.page.waitForSelector('.consent');
  await shot(on.page, 'site-privacy-desktop');
  await on.page.close();
});

await test('theme: follows the system until you choose; the choice is saved, applied before paint, and used by the tool page', async () => {
  const dark = await openSite('/', { scheme: 'dark' });
  const bg = (p) => p.evaluate(() => getComputedStyle(document.body).backgroundColor);
  ok((await bg(dark.page)) === 'rgb(2, 6, 23)', 'system dark: ' + await bg(dark.page));
  ok((await store(dark.page, 'theme')) === null, 'must not store before a click');
  await dark.page.click('#theme-toggle'); // dark -> light
  ok((await store(dark.page, 'theme')) === 'light' && (await bg(dark.page)) === 'rgb(247, 248, 247)', 'toggled to light');
  ok((await dark.page.$eval('#theme-toggle', (b) => b.getAttribute('aria-pressed'))) === 'false', 'aria-pressed');
  await dark.page.close();

  const stored = await openSite('/', { scheme: 'light', storage: { theme: 'dark' } });
  await stored.page.evaluate(() => location.reload());
  await stored.page.waitForSelector('h1');
  ok((await stored.page.evaluate(() => document.documentElement.getAttribute('data-theme'))) === 'dark', 'stored dark applied');
  // the tool page uses the stored choice and writes nothing
  await Promise.all([stored.page.waitForNavigation(), stored.page.evaluate(() => { location.href = 'app/'; })]);
  ok((await bg(stored.page)) === 'rgb(2, 6, 23)', 'tool page must follow the stored theme: ' + await bg(stored.page));
  ok((await stored.page.evaluate(() => Object.keys(localStorage).sort().join(','))) === 'theme', 'tool page must not write to storage');
  await stored.page.close();
  const light = await openSite('/app/', { scheme: 'dark', storage: { theme: 'light' } });
  ok((await bg(light.page)) === 'rgb(247, 248, 247)', 'stored light beats system dark');
  await light.page.close();
});

await test('theme is applied before the first paint (no flash)', async () => {
  const page = await isolatedPage();
  await page.evaluateOnNewDocument(() => { try { localStorage.setItem('theme', 'dark'); } catch {} document.addEventListener('DOMContentLoaded', () => { window.__atDcl = document.documentElement.getAttribute('data-theme'); }); });
  await page.goto(srv.url + '/');
  ok((await page.evaluate(() => window.__atDcl)) === 'dark', 'theme not set at DOMContentLoaded');
  await page.close();
});

await test('frame guard: the tool refuses to run inside a frame (same address and different address)', async () => {
  const { page } = await openSite('/');
  await page.evaluate((src) => new Promise((res) => { const f = document.createElement('iframe'); f.src = src; f.onload = () => res(); document.body.append(f); }), srv.url + '/app/');
  const frame = page.frames().find((f) => f.url().endsWith('/app/'));
  const probe = () => frame.evaluate(() => ({ framed: document.documentElement.hasAttribute('data-framed'), notice: getComputedStyle(document.getElementById('framed-notice')).display !== 'none', home: getComputedStyle(document.getElementById('screen-home')).display }));
  let s = await probe();
  ok(s.framed && s.notice && s.home === 'none', 'same-origin: ' + JSON.stringify(s));
  await frame.evaluate(() => document.getElementById('btn-go-encrypt').click());
  ok((await frame.evaluate(() => getComputedStyle(document.getElementById('screen-encrypt')).display)) === 'none', 'buttons must not work in a frame');
  await page.close();

  const host = await isolatedPage();
  await host.goto('about:blank');
  await host.evaluate((src) => new Promise((res) => { const f = document.createElement('iframe'); f.src = src; f.onload = () => res(); document.body.append(f); }), srv.url.replace('localhost', '127.0.0.1') + '/app/');
  const f2 = host.frames().find((f) => f.url().includes('/app/'));
  s = await f2.evaluate(() => ({ framed: document.documentElement.hasAttribute('data-framed'), home: getComputedStyle(document.getElementById('screen-home')).display }));
  ok(s.framed && s.home === 'none', 'other address: ' + JSON.stringify(s));
  await host.close();
});

await test('hosting in a sub-folder (/filesecure/): every file loads, links stay inside, and the tool really encrypts (worker path)', async () => {
  const { page, rec } = await openSite('/filesecure/', { server: sub });
  ok(rec.bad.length === 0 && rec.outside.length === 0, JSON.stringify(rec));
  await page.evaluate(() => document.fonts.ready);
  ok(await page.evaluate(() => document.fonts.check('800 20px "Hanken Grotesk"')), 'font under sub-folder');
  await page.click('#theme-toggle');
  await Promise.all([page.waitForNavigation(), page.click('footer a[href="privacy.html"]')]);
  ok(page.url().endsWith('/filesecure/privacy.html'), page.url());
  await Promise.all([page.waitForNavigation(), page.click('a.brand')]);
  ok(page.url().endsWith('/filesecure/'), page.url());
  await Promise.all([page.waitForNavigation(), page.click('a[data-track="hero"]')]);
  ok(page.url().endsWith('/filesecure/app/'), page.url());
  await page.click('#btn-go-encrypt');
  writeFileSync(join(work, 'sub.txt'), 'hello from a sub-folder');
  await (await page.$('#enc-file')).uploadFile(join(work, 'sub.txt'));
  const pw = 'k9#Tz!qW2m@Lp7xR-ocean';
  await page.type('#enc-pw', pw); await page.type('#enc-pw2', pw);
  await page.waitForFunction(() => !document.querySelector('#enc-start').disabled, { timeout: 15000 });
  await page.click('#enc-start');
  await page.waitForFunction(() => !document.getElementById('screen-done').hidden, { timeout: 30000 });
  ok(await shown(page, '#done-download'), 'download offered');
  ok(rec.bad.length === 0 && rec.outside.length === 0, 'requests after the encrypt: ' + JSON.stringify(rec));
  await page.close();
});

await test('keyboard: skip link works, FAQ opens with the keyboard, focus rings are visible', async () => {
  const { page } = await openSite('/');
  await page.keyboard.press('Tab');
  ok((await page.evaluate(() => document.activeElement.className)) === 'skip', 'first Tab stop is the skip link');
  await page.keyboard.press('Enter');
  ok((await page.evaluate(() => document.activeElement.id)) === 'main', 'skip link moves focus to main');
  await page.focus('#faq summary');
  await page.keyboard.press('Enter');
  ok(await page.$eval('#faq details', (d) => d.open), 'FAQ opens with Enter');
  await page.focus('a[data-track="hero"]');
  ok((await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle)) !== 'none', 'focus ring');
  await page.close();
});

await test('hero artwork is really drawn (no black squares): pixel check, light theme, static and animated', async () => {
  for (const reduced of [true, false]) {
    const { page } = await openSite('/', { reduced, scheme: 'light' });
    await page.waitForSelector('svg.art');
    await sleep(reduced ? 300 : 2500); // with motion on, let the chunks travel
    const el = await page.$('svg.art');
    const png = PNG.sync.read(Buffer.from(await el.screenshot()));
    let dark = 0, green = 0;
    for (let i = 0; i < png.data.length; i += 4) {
      const [r, g, b] = [png.data[i], png.data[i + 1], png.data[i + 2]];
      if (r < 40 && g < 40 && b < 40) dark++;
      if (g > r + 40 && g > b + 15 && g > 90) green++;
    }
    const total = png.width * png.height;
    ok(dark / total < 0.002, `${reduced ? 'static' : 'animated'}: ${(100 * dark / total).toFixed(2)}% near-black pixels (black squares?)`);
    ok(green / total > 0.01, `${reduced ? 'static' : 'animated'}: the green lock and chunks are missing`);
    if (reduced) await shot(page, 'site-hero-art', false);
    await page.close();
  }
});

await test('reduced motion: hero animation off, content visible at once; with motion on, the animation runs', async () => {
  const calm = await openSite('/', { reduced: true });
  ok((await calm.page.$eval('.art .slide', (e) => getComputedStyle(e).animationName)) === 'none', 'animation must stop');
  ok(await calm.page.$$eval('.rv', (els) => els.every((e) => e.classList.contains('in'))), 'all reveal items visible at once');
  await shot(calm.page, 'site-landing-reduced-motion', false);
  await calm.page.close();
  const normal = await openSite('/');
  ok((await normal.page.$eval('.art .slide', (e) => getComputedStyle(e).animationName)) === 'travel', 'animation should run');
  await normal.page.close();
});

for (const v of [{ tag: 'desktop-light', w: 1000, h: 900, scheme: 'light' }, { tag: 'phone-dark', w: 375, h: 700, scheme: 'dark' }]) {
  await test(`accessibility and layout (${v.tag}): landing and privacy pages, with the banner open`, async () => {
    const { page } = await openSite('/', { ...v, config: GA });
    await page.waitForSelector('.consent');
    await scrollAll(page);
    ok(await page.$$eval('.rv', (els) => els.every((e) => e.classList.contains('in'))), 'every section must be revealed before the audit');
    await axeAudit(page, `${v.tag} landing (banner open)`);
    await shot(page, `site-landing-${v.tag}`);
    await page.click('.consent button:nth-of-type(2)');
    await axeAudit(page, `${v.tag} landing (banner closed)`);
    await page.click('#faq summary');
    await axeAudit(page, `${v.tag} landing (FAQ open)`);
    await page.close();
    const p = await openSite('/privacy.html', { ...v, config: GA });
    await p.page.waitForSelector('.consent');
    await axeAudit(p.page, `${v.tag} privacy`);
    await shot(p.page, `site-privacy-${v.tag}`);
    await p.page.close();
  });
}

await test('no console errors or warnings in the whole run', async () => {
  ok(consoleAll.length === 0, consoleAll.slice(0, 3).join(' || '));
});

await browser.close(); srv.close(); sub.close();
rmSync(work, { recursive: true, force: true });
if (notes.length) console.log('\nOther accessibility notes (not failures):\n  ' + [...new Set(notes)].join('\n  '));
console.log(`\n${passed} passed, ${failed} failed.`);
process.exit(failed ? 1 : 0);
