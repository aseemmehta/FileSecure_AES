// Password strength. Uses the vendored zxcvbn-ts bundle (loaded only when needed).
// If it cannot load, a simpler built-in check is used so the page still works.

const COMMON = ['password', 'passw0rd', '123456', 'qwerty', 'letmein', 'iloveyou', 'admin', 'welcome', 'monkey', 'dragon', 'abc123', 'football', 'princess', 'secret'];

// Simple fallback. Returns the same shape as the zxcvbn bundle: { score 0..4, warning, suggestions }.
export function basicCheck(password, userInputs = []) {
  const pw = String(password);
  const lower = pw.toLowerCase();
  const weak = (warning) => ({ score: 0, warning, suggestions: [] });
  if (COMMON.some((c) => lower.includes(c))) return weak('This contains a very common password.');
  for (const u of userInputs) {
    if (String(u).length >= 4 && lower.includes(String(u).toLowerCase())) return weak('This contains part of the file name.');
  }
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  const unique = new Set(pw).size;
  const effectiveLength = Math.min(pw.length, unique * 3); // repeated characters count for little
  const bits = pool ? effectiveLength * Math.log2(pool) : 0;
  const score = bits < 35 ? 0 : bits < 50 ? 1 : bits < 65 ? 2 : bits < 80 ? 3 : 4;
  return { score, warning: '', suggestions: score < 3 ? ['Add more words or characters.'] : [] };
}

let loading = null;
// Resolves to { check(password, userInputs), source: 'zxcvbn' | 'basic' }
export function loadStrength() {
  loading ??= import('../../vendor/zxcvbn-ts/zxcvbn.bundle.js')
    .then((m) => ({ check: (pw, userInputs) => m.check(pw, userInputs), source: 'zxcvbn' }))
    .catch(() => ({ check: basicCheck, source: 'basic' }));
  return loading;
}
