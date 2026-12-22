// Light/dark toggle for the landing and privacy pages. The choice is stored under the key "theme".
const KEY = 'theme';

const systemTheme = () => matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';

export function currentTheme() {
  const a = document.documentElement.getAttribute('data-theme');
  if (a === 'light' || a === 'dark') return a;
  return systemTheme();
}

export function setTheme(t) {
  document.documentElement.setAttribute('data-theme', t);
  try { localStorage.setItem(KEY, t); } catch { /* ignore */ }
}

export function initThemeToggle(btn) {
  if (!btn) return;
  const sun = btn.querySelector('.i-sun');
  const moon = btn.querySelector('.i-moon');
  const paint = () => {
    const dark = currentTheme() === 'dark';
    sun.hidden = !dark; // in dark mode the button offers the sun
    moon.hidden = dark;
    btn.setAttribute('aria-pressed', String(dark));
  };
  const onStorage = (e) => {
    if (e.key !== KEY) return;
    const t = e.newValue === 'light' || e.newValue === 'dark' ? e.newValue : systemTheme();
    document.documentElement.setAttribute('data-theme', t);
    paint();
  };
  paint();
  btn.addEventListener('click', () => { setTheme(currentTheme() === 'dark' ? 'light' : 'dark'); paint(); });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', paint);
  window.addEventListener('storage', onStorage);
}
