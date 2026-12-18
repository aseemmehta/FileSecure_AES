import { WORDS } from '../../vendor/eff-diceware/wordlist.js';

// Random whole number 0..n-1 without bias (rejects values that would make some numbers more likely).
export function randomIndex(n, rng = globalThis.crypto) {
  const limit = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    rng.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

// 6 words from 7776 = about 77 bits.
export function generatePassphrase(count = 6, words = WORDS, rng = globalThis.crypto) {
  return Array.from({ length: count }, () => words[randomIndex(words.length, rng)]).join('-');
}
