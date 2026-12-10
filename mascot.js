'use strict';
(() => {
  const hidden = () => document.documentElement.classList.toggle('emerald-away', document.hidden);
  hidden();
  document.addEventListener('visibilitychange', hidden);
  window.addEventListener('pageshow', hidden);
  window.addEventListener('pagehide', () => document.documentElement.classList.add('emerald-away'));
})();
