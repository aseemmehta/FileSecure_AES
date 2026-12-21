// Password rules for ENCRYPTING (see docs/FORMAT_SPEC.md section 10). Never used when decrypting.
export const MIN_LENGTH = 14;
export const MAX_LENGTH = 128;
export const MIN_SCORE = 3; // zxcvbn score 0..4: we need "Good" or better
export const SCORE_LABELS = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong'];

// strength = { score, warning, suggestions } from the strength checker, or null while it is still loading
export function evaluatePassword({ password, confirm, strength }) {
  const length = [...password].length; // count characters, not UTF-16 units
  const checks = {
    length: length >= MIN_LENGTH && length <= MAX_LENGTH,
    strong: !!strength && strength.score >= MIN_SCORE,
    match: password.length > 0 && password === confirm,
  };
  const result = { ok: checks.length && checks.strong && checks.match, checks, length, score: strength ? strength.score : null };
  result.firstProblem = firstProblem(result, !!strength);
  return result;
}

function firstProblem(r, strengthLoaded) {
  if (r.length > MAX_LENGTH) return `Use at most ${MAX_LENGTH} characters.`;
  if (!r.checks.length) return `Use at least ${MIN_LENGTH} characters (you have ${r.length}).`;
  if (!strengthLoaded) return 'Checking password strength…';
  if (!r.checks.strong) return 'Choose a stronger password.';
  if (!r.checks.match) return 'The two passwords must match.';
  return '';
}
