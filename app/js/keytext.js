// Helpers for the random key text (see FORMAT_SPEC section 5.2).

// 256-bit: 8 groups of 8 hex + 4 check characters. 128-bit: 4 groups + 4.
const KEY_RE = /(?:[0-9a-f]{8}-){8}[0-9a-f]{4}|(?:[0-9a-f]{8}-){4}[0-9a-f]{4}/i;

// The user may paste the whole key file, or extra text. Pull the key out of it.
// If no key pattern is found, return the input as it is (the parser also accepts keys without dashes).
export function extractKeyText(raw) {
  const s = String(raw);
  const m = s.match(KEY_RE);
  return m ? m[0] : s;
}

// Content of the "Download key" text file.
export function keyFileText({ keyText, alg, fileName }) {
  return [
    `FileSecure key (AES-${alg})`,
    fileName ? `For: ${fileName}` : '',
    '',
    keyText,
    '',
    'Keep this key safe and keep it apart from the encrypted file.',
    'Without it, the file cannot be opened. Nobody can recover it for you.',
    '',
  ].filter((l, i, a) => !(l === '' && a[i - 1] === '' )).join('\n');
}
