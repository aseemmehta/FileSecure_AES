// The analytics banner: a dialog at the bottom of the screen (not a blocking one), plus a footer button to reopen it.
// Allow and Decline use the same button style on purpose, so declining is as easy as accepting.
import { accept, decline, getConsent, subscribe, analyticsConfigured } from './analytics.js';

const TEXT =
  'Optional analytics (Google Analytics 4) are off by default. If you allow them, this page counts visits and clicks on ' +
  '\u201COpen the tool\u201D, and sets cookies. The tool itself never uses analytics, and your files, passwords and keys are never sent anywhere.';

export function initConsent(footerButton) {
  if (!analyticsConfigured || !footerButton) return;
  footerButton.hidden = false;
  let forced = false; // opened again from the footer
  let el = null;

  const button = (label, onClick) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn sm';
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  };

  const close = () => { forced = false; render(); footerButton.focus(); };
  const choose = (fn) => {
    const wasForced = forced;
    fn();
    forced = false;
    render();
    if (wasForced) footerButton.focus();
  };

  const build = () => {
    const a = document.createElement('div');
    a.className = 'consent';
    a.setAttribute('role', 'dialog');
    a.setAttribute('aria-label', 'Analytics preferences');
    const p = document.createElement('p');
    p.textContent = TEXT;
    const row = document.createElement('div');
    row.className = 'cta';
    row.append(button('Allow', () => choose(accept)), button('Decline', () => choose(decline)));
    a.append(p, row);
    a.addEventListener('keydown', (e) => { if (e.key === 'Escape' && getConsent() !== null) close(); });
    return a;
  };

  function render() {
    const show = forced || getConsent() === null;
    if (show && !el) {
      el = build();
      document.body.append(el);
      document.documentElement.classList.add('consent-open');
    } else if (!show && el) {
      el.remove();
      el = null;
      document.documentElement.classList.remove('consent-open');
    }
  }

  footerButton.addEventListener('click', () => { forced = true; render(); el?.querySelector('button')?.focus(); });
  subscribe(render);
  render();
}
