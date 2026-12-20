/* Google Analytics 4, loaded ONLY after the visitor presses Allow.
   Same approach as the portfolio: ad storage, ad user data, ad personalization and Google signals are off,
   automatic page views are off, and Decline removes the analytics cookies.
   Own consent key, so a choice made on another site at the same address is not reused. */
import { GA_ID } from './config.js';

const KEY = 'filesecure-consent-ga'; // 'granted' | 'denied' | absent = not asked yet
const SRC = 'https://www.googletagmanager.com/gtag/js';

const listeners = new Set();
let loaded = false;

const read = () => { try { return localStorage.getItem(KEY); } catch { return null; } };
const write = (v) => { try { localStorage.setItem(KEY, v); } catch { /* ignore */ } };

export const analyticsConfigured = /^G-[A-Z0-9]{4,}$/.test(GA_ID);

export const getConsent = () => {
  if (!analyticsConfigured) return null;
  const v = read();
  return v === 'granted' || v === 'denied' ? v : null;
};

export const subscribe = (fn) => { listeners.add(fn); return () => listeners.delete(fn); };
const notify = () => listeners.forEach((fn) => fn());

// No query string and no hash are sent.
const cleanUrl = (pathname) => location.origin + pathname;

function load() {
  if (loaded || !analyticsConfigured) return;
  loaded = true;
  window['ga-disable-' + GA_ID] = false;
  window.dataLayer = window.dataLayer || [];
  window.gtag = function gtag() { window.dataLayer.push(arguments); };
  window.gtag('js', new Date());
  window.gtag('consent', 'default', {
    analytics_storage: 'granted',
    ad_storage: 'denied',
    ad_user_data: 'denied',
    ad_personalization: 'denied',
  });
  window.gtag('config', GA_ID, {
    allow_google_signals: false,
    allow_ad_personalization_signals: false,
    send_page_view: false,
    transport_type: 'beacon', // lets a click event leave the page before we navigate to the tool
  });
  const s = document.createElement('script');
  s.async = true;
  s.src = SRC + '?id=' + encodeURIComponent(GA_ID);
  document.head.appendChild(s);
}

function clearCookies() {
  const host = location.hostname;
  document.cookie.split(';').forEach((c) => {
    const name = c.split('=')[0].trim();
    if (name === '_ga' || name.startsWith('_ga_') || name === '_gid') {
      [host, '.' + host, ''].forEach((d) => {
        document.cookie = name + '=; Max-Age=0; path=/' + (d ? '; domain=' + d : '');
      });
    }
  });
}

export function accept() {
  if (!analyticsConfigured) return;
  write('granted');
  if (loaded && window.gtag) {
    window['ga-disable-' + GA_ID] = false;
    window.gtag('consent', 'update', { analytics_storage: 'granted' });
  } else {
    load();
  }
  notify();
  trackPageView(location.pathname); // count the page the visitor is on right now
}

export function decline() {
  write('denied');
  if (analyticsConfigured) {
    window['ga-disable-' + GA_ID] = true;
    if (loaded && window.gtag) window.gtag('consent', 'update', { analytics_storage: 'denied' });
    clearCookies();
  }
  notify();
}

export function initAnalytics() {
  if (getConsent() === 'granted') load();
}

export function trackPageView(pathname = location.pathname) {
  if (getConsent() !== 'granted' || !window.gtag) return;
  window.gtag('event', 'page_view', { page_path: pathname, page_title: document.title, page_location: cleanUrl(pathname) });
}

export function trackEvent(name, params = {}) {
  if (getConsent() !== 'granted' || !window.gtag) return;
  window.gtag('event', name, params);
}
