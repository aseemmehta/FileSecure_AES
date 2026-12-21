// Small formatting helpers for the UI. No DOM here, so Node can test them.
export { formatBytes } from '../../src/io/capabilities.js';
import { formatBytes } from '../../src/io/capabilities.js';

export function formatSpeed(bytesPerSecond) {
  return bytesPerSecond ? `${formatBytes(bytesPerSecond)}/s` : '—';
}

// "about 40 seconds", "12 min", "1 h 20 min". null / not a number -> "—"
export function formatDuration(seconds) {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return '—';
  if (seconds < 5) return 'a few seconds';
  if (seconds < 90) return `about ${Math.round(seconds / 5) * 5} seconds`;
  const totalMin = Math.round(seconds / 60);
  if (totalMin < 60) return `${totalMin} min`;
  const h = Math.floor(totalMin / 60);
  const m = totalMin % 60;
  return m ? `${h} h ${m} min` : `${h} h`;
}
