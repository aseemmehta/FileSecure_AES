// Runs before the page is drawn (loaded as a plain script in <head>), so there is no flash of the wrong theme.
// Only READS the stored choice. The tool page never writes anything.
(function () {
  var d = document.documentElement;
  d.classList.add('js');
  try {
    var t = localStorage.getItem('theme');
    if (t === 'light' || t === 'dark') d.setAttribute('data-theme', t);
  } catch (e) { /* storage blocked: follow the system setting */ }
})();
