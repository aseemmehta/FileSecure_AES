// Runs before the page is drawn (loaded as a plain script in <head>), so there is no flash of the wrong theme.
// Only READS the stored choice. The key "theme" is shared by every app on aseemmehta.github.io.
(function () {
  var d = document.documentElement;
  d.classList.add('js');

  function systemTheme() {
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  function apply(t) {
    d.setAttribute('data-theme', t === 'light' || t === 'dark' ? t : systemTheme());
  }

  var t;
  try { t = localStorage.getItem('theme'); } catch (e) { /* storage blocked: follow the system setting */ }
  apply(t);

  // Another tab/site on the same origin changed the shared choice.
  window.addEventListener('storage', function (e) {
    if (e.key === 'theme') apply(e.newValue);
  });
})();
