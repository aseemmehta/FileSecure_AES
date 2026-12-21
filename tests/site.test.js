// Static checks of the three HTML pages and the shared assets (no browser needed).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { MEMORY_CAP_BYTES } from '../src/index.js';

const ROOT = new URL('../', import.meta.url).pathname;
const PAGES = ['index.html', 'privacy.html', 'app/index.html'];
const read = (p) => readFileSync(join(ROOT, p), 'utf8');
const attrs = (html, re) => [...html.matchAll(re)].map((m) => m[1]);

for (const page of PAGES) {
  const html = read(page);

  test(`${page}: basics (lang, title, description, viewport, one h1, heading order)`, () => {
    assert.match(html, /<html lang="en">/);
    assert.equal((html.match(/<title>[^<]+<\/title>/g) || []).length, 1);
    assert.match(html, /<meta name="description" content="[^"]{20,}"/);
    assert.match(html, /<meta name="viewport" content="width=device-width, initial-scale=1">/);
    const levels = [...html.matchAll(/<h([1-6])[\s>]/g)].map((m) => Number(m[1]));
    assert.equal(levels.filter((l) => l === 1).length >= 1, true);
    // each page may have several h1 on the tool page (one per screen, only one visible); others exactly one
    if (page !== 'app/index.html') assert.equal(levels.filter((l) => l === 1).length, 1, 'exactly one h1');
    for (let i = 1; i < levels.length; i++) assert.ok(levels[i] - levels[i - 1] <= 1 || levels[i] <= 1, `heading jumps h${levels[i - 1]} -> h${levels[i]}`);
  });

  test(`${page}: every local link, script, stylesheet and image exists; anchors point to real ids`, () => {
    const dir = dirname(join(ROOT, page));
    const refs = [...attrs(html, /\s(?:href|src)="([^"]+)"/g)];
    for (const r of refs) {
      if (/^(https?:|mailto:|data:|javascript:)/.test(r)) continue;
      if (r.startsWith('#')) continue;
      const file = r.split('#')[0].split('?')[0];
      if (file === '') continue;
      const target = resolve(dir, file);
      const ok = existsSync(target) || (file.endsWith('/') && existsSync(join(target, 'index.html'))) || existsSync(join(target, 'index.html'));
      assert.ok(ok, `${page}: missing ${r}`);
    }
    const ids = attrs(html, /\sid="([^"]+)"/g);
    assert.equal(new Set(ids).size, ids.length, `${page}: duplicate ids`);
    for (const h of refs.filter((x) => x.startsWith('#') && x.length > 1)) assert.ok(ids.includes(h.slice(1)), `${page}: anchor ${h} has no target`);
  });

  test(`${page}: no inline scripts, no inline styles, no inline handlers, no outside resources in the markup`, () => {
    for (const m of html.matchAll(/<script\b([^>]*)>/g)) assert.match(m[1], /\bsrc="/, 'inline <script> found');
    assert.ok(!/<style[\s>]/.test(html), 'inline <style>');
    assert.ok(!/\sstyle="/.test(html), 'style attribute');
    assert.ok(!/\son[a-z]+="/i.test(html), 'inline event handler');
    for (const r of attrs(html, /\s(?:src|href)="(https?:[^"]+)"/g)) assert.fail(`${page}: outside URL in markup: ${r}`);
    assert.ok(!/fonts\.(googleapis|gstatic)\.com/.test(html), 'Google Fonts');
  });

  test(`${page}: no leftover placeholders`, () => {
    assert.ok(!/REPO_NAME|YOUR_|lorem ipsum|example\.com/i.test(html));
  });
}

for (const page of ['index.html', 'privacy.html']) {
  test(`${page}: strict content security policy (no unsafe-inline, no unsafe-eval, only Google Analytics allowed outside)`, () => {
    const csp = read(page).match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)?.[1];
    assert.ok(csp, 'CSP meta tag');
    assert.ok(!/unsafe-inline|unsafe-eval|\*(?!\.)/.test(csp.replace(/https:\/\/\*\./g, 'https://')), csp);
    for (const must of ["default-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'none'", "style-src 'self'", "font-src 'self'"]) assert.ok(csp.includes(must), `missing ${must}`);
    const scriptSrc = csp.match(/script-src ([^;]+)/)[1].trim().split(/\s+/);
    assert.deepEqual(scriptSrc, ["'self'", 'https://www.googletagmanager.com']);
    const hosts = [...csp.matchAll(/https:\/\/[^\s;]+/g)].map((m) => m[0]);
    for (const h of hosts) assert.match(h, /google(tagmanager|-analytics|\.com)|analytics\.google\.com/, h);
  });
}

test('CSS: every url() points to an existing file, no outside URLs', () => {
  for (const f of ['assets/css/fonts.css', 'assets/css/tokens.css', 'assets/css/site.css', 'app/style.css']) {
    const css = read(f);
    for (const u of css.matchAll(/url\(\s*["']?([^"')]+)["']?\s*\)/g)) {
      assert.ok(!/^https?:/.test(u[1]), `${f}: outside URL ${u[1]}`);
      assert.ok(existsSync(resolve(dirname(join(ROOT, f)), u[1])), `${f}: missing ${u[1]}`);
    }
    assert.ok(!/@import/.test(css), `${f}: @import`);
  }
  assert.ok(existsSync(join(ROOT, 'assets/fonts/OFL-LICENSE.txt')), 'font license');
});

test('no risky JavaScript in our own code (innerHTML, document.write, eval, new Function)', () => {
  const walk = (d) => readdirSync(join(ROOT, d)).flatMap((n) => {
    const p = `${d}/${n}`;
    return statSync(join(ROOT, p)).isDirectory() ? walk(p) : p.endsWith('.js') ? [p] : [];
  });
  const files = [...walk('assets/js'), ...walk('app/js'), ...walk('src')];
  assert.ok(files.length > 20);
  for (const f of files) {
    const code = read(f).replace(/\/\/.*$/gm, '');
    for (const bad of [/\.innerHTML\s*=/, /\.outerHTML\s*=/, /document\.write\(/, /\beval\(/, /new Function\(/, /insertAdjacentHTML/]) assert.ok(!bad.test(code), `${f}: ${bad}`);
  }
});

test('privacy page names the real storage keys used by the code', () => {
  const analytics = read('assets/js/analytics.js');
  const consentKey = analytics.match(/const KEY = '([^']+)'/)[1];
  const theme = read('assets/js/theme.js').match(/const KEY = '([^']+)'/)[1];
  const privacy = read('privacy.html');
  assert.ok(privacy.includes(`<code>${consentKey}</code>`), consentKey);
  assert.ok(privacy.includes(`<code>${theme}</code>`), theme);
  assert.notEqual(consentKey, 'portfolio-consent-ga');
  assert.match(read('assets/js/theme-init.js'), new RegExp(`getItem\\('${theme}'\\)`));
});

test('page text matches the code: memory limit and AES sizes', () => {
  const mb = MEMORY_CAP_BYTES / 1048576;
  assert.equal(mb, 200);
  assert.ok(read('index.html').includes(`${mb} MB`), 'landing FAQ');
  assert.ok(read('index.html').includes('AES-256') && read('index.html').includes('AES-128'));
  assert.ok(read('index.html').includes('600,000'), 'PBKDF2 rounds');
});

test('analytics module keeps the privacy settings (ads off, signals off, no automatic page view)', () => {
  const code = read('assets/js/analytics.js');
  for (const s of ["ad_storage: 'denied'", "ad_user_data: 'denied'", "ad_personalization: 'denied'", 'allow_google_signals: false', 'allow_ad_personalization_signals: false', 'send_page_view: false']) assert.ok(code.includes(s), s);
  assert.match(code, /analyticsConfigured = \/\^G-\[A-Z0-9\]\{4,\}\$\/\.test\(GA_ID\)/);
});

test('config.js is ready for you to fill in: three exports, all strings', () => {
  const code = read('assets/js/config.js');
  for (const n of ['GA_ID', 'REPO_URL', 'ISSUES_URL']) assert.match(code, new RegExp(`export const ${n} = '[^']*';`));
});
