import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FsecError } from '../src/index.js';
import { formatDuration, formatSpeed, formatBytes } from '../app/js/format.js';
import { ProgressTracker } from '../app/js/progress.js';
import { evaluatePassword, MIN_LENGTH, MAX_LENGTH } from '../app/js/policy.js';
import { basicCheck, loadStrength } from '../app/js/strength.js';
import { generatePassphrase, randomIndex } from '../app/js/passphrase.js';
import { WORDS } from '../vendor/eff-diceware/wordlist.js';
import { extractKeyText, keyFileText } from '../app/js/keytext.js';
import { userMessage, isCancel } from '../app/js/messages.js';
import { parseMasterKey, formatMasterKey, generateMasterKey } from '../src/index.js';

test('formatDuration', () => {
  assert.equal(formatDuration(null), '—');
  assert.equal(formatDuration(NaN), '—');
  assert.equal(formatDuration(-1), '—');
  assert.equal(formatDuration(2), 'a few seconds');
  assert.equal(formatDuration(42), 'about 40 seconds');
  assert.equal(formatDuration(600), '10 min');
  assert.equal(formatDuration(3600), '1 h');
  assert.equal(formatDuration(4800), '1 h 20 min');
});

test('formatSpeed and formatBytes', () => {
  assert.equal(formatSpeed(0), '—');
  assert.equal(formatSpeed(5 * 1024 * 1024), '5.0 MB/s');
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1536), '1.5 KB');
});

test('ProgressTracker: percent, smoothed speed, ETA only after 1.5 s', () => {
  let t = 0;
  const p = new ProgressTracker(() => t);
  let r = p.update(0, 1000);
  assert.equal(r.percent, 0);
  assert.equal(r.etaSeconds, null);
  t = 1000; r = p.update(100, 1000); // 100 bytes/s
  assert.equal(r.percent, 10);
  assert.ok(Math.abs(r.speed - 100) < 1);
  assert.equal(r.etaSeconds, null, 'too early for an estimate');
  t = 2000; r = p.update(200, 1000);
  assert.ok(Math.abs(r.etaSeconds - 8) < 0.5, `eta ${r.etaSeconds}`);
  t = 3000; r = p.update(1000, 1000);
  assert.equal(r.percent, 100);
  assert.equal(r.etaSeconds, null);
  assert.equal(new ProgressTracker(() => 0).update(0, 0).percent, 100, 'empty file is 100%');
});

test('password policy', () => {
  const good = { score: 4, warning: '', suggestions: [] };
  const pw = 'x'.repeat(MIN_LENGTH);
  assert.ok(evaluatePassword({ password: pw, confirm: pw, strength: good }).ok);
  let r = evaluatePassword({ password: 'x'.repeat(MIN_LENGTH - 1), confirm: 'x'.repeat(MIN_LENGTH - 1), strength: good });
  assert.ok(!r.ok && !r.checks.length);
  assert.match(r.firstProblem, /at least 14 characters \(you have 13\)/);
  r = evaluatePassword({ password: pw, confirm: pw, strength: { score: 2 } });
  assert.ok(!r.ok && !r.checks.strong);
  assert.match(r.firstProblem, /stronger/);
  r = evaluatePassword({ password: pw, confirm: pw + 'x', strength: good });
  assert.ok(!r.ok && !r.checks.match);
  assert.match(r.firstProblem, /match/);
  r = evaluatePassword({ password: pw, confirm: pw, strength: null });
  assert.ok(!r.ok);
  assert.match(r.firstProblem, /Checking/);
  const long = 'y'.repeat(MAX_LENGTH + 1);
  r = evaluatePassword({ password: long, confirm: long, strength: good });
  assert.ok(!r.ok);
  assert.match(r.firstProblem, /at most 128/);
  // characters, not UTF-16 units: 14 emoji are enough
  const emoji = '🔐'.repeat(14);
  assert.equal(evaluatePassword({ password: emoji, confirm: emoji, strength: good }).length, 14);
});

test('basic (fallback) strength check', () => {
  assert.equal(basicCheck('password12345678').score, 0);
  assert.equal(basicCheck('aaaaaaaaaaaaaaaaaaaa').score, 0);
  assert.equal(basicCheck('budget2026file', ['budget2026']).score, 0);
  assert.ok(basicCheck('k9#Tz!qW2m@Lp7xR').score >= 3);
  assert.ok(basicCheck('abacus-zoom-lunar-pickle-tundra-wobble').score >= 3);
  assert.equal(basicCheck('').score, 0);
});

test('real zxcvbn bundle loads and gives sensible scores', async () => {
  const s = await loadStrength();
  assert.equal(s.source, 'zxcvbn');
  assert.equal(s.check('password').score, 0);
  assert.ok(s.check('Password123456!').score <= 2);
  assert.ok(s.check('k9#Tz!qW2m@Lp7xR').score >= 3);
  assert.ok(s.check('abacus-zoom-lunar-pickle-tundra-wobble').score >= 3);
  const plain = s.check('budget2026secret').score;
  const withName = s.check('budget2026secret', ['budget2026', 'secret']).score;
  assert.ok(withName < plain, 'parts of the file name make a password weaker');
  assert.equal(typeof s.check('x').warning, 'string');
  assert.ok(Array.isArray(s.check('x').suggestions));
});

test('wordlist and passphrase generator', () => {
  assert.equal(WORDS.length, 7776);
  assert.equal(new Set(WORDS).size, 7776);
  const a = generatePassphrase(), b = generatePassphrase();
  assert.notEqual(a, b);
  const parts = a.split('-');
  assert.equal(parts.length, 6);
  assert.ok(parts.every((w) => WORDS.includes(w)));
  // a 6-word passphrase must pass our own rules
  assert.ok([...a].length >= MIN_LENGTH);
});

test('randomIndex: stays in range and has no obvious bias', () => {
  const n = 6, counts = new Array(n).fill(0), N = 60000;
  for (let i = 0; i < N; i++) { const v = randomIndex(n); assert.ok(v >= 0 && v < n); counts[v]++; }
  for (const c of counts) assert.ok(Math.abs(c - N / n) < 0.05 * N / n * 2.5, `count ${c}`);
  // a fake rng that first returns a value in the biased zone: it must be rejected
  const seq = [0xffffffff, 7];
  const rng = { getRandomValues(b) { b[0] = seq.shift(); return b; } };
  assert.equal(randomIndex(6, rng), 7 % 6);
});

test('extractKeyText finds the key inside pasted text', async () => {
  for (const alg of [128, 256]) {
    const key = generateMasterKey(alg);
    const text = await formatMasterKey(key);
    assert.equal(extractKeyText(text), text);
    assert.equal(extractKeyText(text.toUpperCase()), text.toUpperCase());
    const file = keyFileText({ keyText: text, alg, fileName: 'report.pdf' });
    assert.ok(file.includes(`AES-${alg}`) && file.includes('report.pdf'));
    const found = extractKeyText(file);
    assert.equal(found, text);
    assert.equal((await parseMasterKey(found)).alg, alg);
  }
  assert.equal(extractKeyText('not a key'), 'not a key');
});

test('userMessage: known codes, details, unknown codes', () => {
  assert.match(userMessage(new FsecError('WRONG_KEY_OR_CORRUPT', 'x')), /Wrong password or key/);
  assert.equal(userMessage(new FsecError('BAD_KEY_TEXT', 'The key has a typing mistake.')), 'The key has a typing mistake.');
  assert.equal(userMessage(new FsecError('TOO_BIG_FOR_BROWSER', 'Up to 200 MB.')), 'Up to 200 MB.');
  assert.equal(userMessage(new Error('secret path /home/x')), 'Something went wrong. Please try again.');
  assert.equal(userMessage(new FsecError('NOPE', 'x')), 'Something went wrong. Please try again.');
  assert.ok(isCancel(new FsecError('CANCELLED', 'x')) && !isCancel(new Error('x')));
});
