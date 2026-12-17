import { MAX_NAME_BYTES } from './constants.js';

const utf8Len = (s) => new TextEncoder().encode(s).length;

// Cut a name down to `max` bytes (UTF-8). Keeps the extension when it can.
export function limitNameBytes(name, max = MAX_NAME_BYTES) {
  if (utf8Len(name) <= max) return name;
  const dot = name.lastIndexOf('.');
  let ext = dot > 0 ? name.slice(dot) : '';
  if (utf8Len(ext) > 64) ext = '';
  let base = ext ? name.slice(0, dot) : name;
  let chars = Array.from(base); // by code point, never splits a character
  while (chars.length > 1 && utf8Len(chars.join('') + ext) > max) chars.pop();
  return chars.join('') + ext;
}

// The stored name comes from the file, so we do NOT trust it.
// Output is always a plain file name: no folders, no control or direction characters.
export function sanitizeFileName(name, fallback = 'decrypted-file') {
  let n = String(name).split(/[\\/]/).pop();
  n = n.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, '');
  n = n.replace(/[<>:"|?*]/g, '_');
  n = n.replace(/^\s+/, '').replace(/[\s.]+$/, ''); // Windows drops trailing dots and spaces
  if (n === '' || /^\.+$/.test(n)) n = fallback;
  if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i.test(n)) n = '_' + n;
  return limitNameBytes(n);
}
