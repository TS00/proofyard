/* Loaded as a blocking external script (no inline script, so the CSP can stay strict).
   Sets in-iframe and data-theme before first paint. Same keys as the other lab apps. */
(function () {
  var root = document.documentElement;
  try {
    if (window.self !== window.top) root.classList.add('in-iframe');
  } catch (_) {
    root.classList.add('in-iframe');
  }
  var saved = null;
  try { saved = localStorage.getItem('lab_theme'); } catch (_) {}
  root.setAttribute('data-theme', saved === 'light' ? 'light' : 'dark');
})();
