// Entry point of the tool page.
// If another page puts this tool in a frame, that page could read what the user types (a real risk when several
// sites share one address). So when framed, we do not start the tool at all: nothing is wired up, no worker is made.
import { start } from './main.js';

if (window.top !== window.self) {
  document.documentElement.setAttribute('data-framed', '');
  const notice = document.getElementById('framed-notice');
  if (notice) notice.hidden = false;
} else {
  start();
}
