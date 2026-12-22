// Shared by the landing page and the privacy page.
import { initThemeToggle } from './theme.js';
import { analyticsConfigured, initAnalytics, trackPageView, trackEvent } from './analytics.js';
import { initConsent } from './consent.js';
import { REPO_URL, ISSUES_URL } from './config.js';

const httpsUrl = (v) => { try { const u = new URL(v); return u.protocol === 'https:' ? u.href.replace(/\/$/, '') : ''; } catch { return ''; } };

// Links that depend on config.js stay hidden until the value is set, so there are never broken links.
function wireConfigLinks() {
  const repo = httpsUrl(REPO_URL);
  const map = { repo, spec: repo ? repo + '/blob/main/docs/FORMAT_SPEC.md' : '', issues: httpsUrl(ISSUES_URL) };
  for (const a of document.querySelectorAll('a[data-link]')) {
    const href = map[a.dataset.link];
    if (!href) continue;
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.hidden = false;
  }
  // Blocks that depend on a setting: data-when="analytics-on" | "analytics-off" | "repo-set"
  const issues = map.issues;
  const when = { 'analytics-on': analyticsConfigured, 'analytics-off': !analyticsConfigured, 'repo-set': !!repo, 'issues-set': !!issues, 'issues-unset': !issues };
  for (const el of document.querySelectorAll('[data-when]')) el.hidden = !when[el.dataset.when];
}

function initReveal() {
  const els = [...document.querySelectorAll('.rv')];
  if (!els.length) return;
  if (!('IntersectionObserver' in window) || matchMedia('(prefers-reduced-motion: reduce)').matches) {
    els.forEach((el) => el.classList.add('in'));
    return;
  }
  els.forEach((el) => {
    const i = Array.prototype.indexOf.call(el.parentElement.children, el);
    el.style.setProperty('--d', Math.min(i, 6) * 80 + 'ms');
  });
  const io = new IntersectionObserver((entries) => entries.forEach((e) => {
    if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
  }), { threshold: 0.1, rootMargin: '0px 0px -6% 0px' });
  els.forEach((el) => io.observe(el));
}

initThemeToggle(document.getElementById('theme-toggle'));

// Mobile menu toggle for the glass dock.
const menuBtn = document.getElementById('menu-toggle');
const dock = document.querySelector('.dock');
if (menuBtn && dock) {
  const setOpen = (open) => {
    dock.classList.toggle('menu-open', open);
    menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    menuBtn.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    const icon = menuBtn.querySelector('span');
    if (icon) icon.textContent = open ? '✕' : '☰';
  };
  menuBtn.addEventListener('click', () => setOpen(!dock.classList.contains('menu-open')));
  dock.querySelectorAll('.topbar-menu a').forEach((a) => a.addEventListener('click', () => setOpen(false)));
  window.addEventListener('resize', () => { if (window.innerWidth > 760) setOpen(false); });
}
wireConfigLinks();
initAnalytics();
initConsent(document.getElementById('analytics-settings'));
trackPageView(location.pathname);
initReveal();

// Count clicks on "Open the tool" without putting any analytics on the tool page itself.
document.addEventListener('click', (e) => {
  const a = e.target.closest?.('a[data-track]');
  if (a) trackEvent('open_tool_click', { location: a.dataset.track });
});
