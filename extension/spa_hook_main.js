// spa_hook_main.js - Lightweight MAIN world SPA navigation event bridge
(function () {
  'use strict';
  if (window.__blockerSpaHooked) return;
  window.__blockerSpaHooked = true;

  function emitNav(url) {
    try {
      window.dispatchEvent(new CustomEvent('blocker-spa-nav', {
        detail: { url: String(url || location.href), href: String(location.href) }
      }));
    } catch (_) {}
  }

  try {
    const origPush = history.pushState;
    history.pushState = function (...args) {
      origPush.apply(this, args);
      emitNav(args[2] || location.href);
    };
    const origReplace = history.replaceState;
    history.replaceState = function (...args) {
      origReplace.apply(this, args);
      emitNav(args[2] || location.href);
    };
  } catch (_) {}

  window.addEventListener('yt-navigate-start', function (e) {
    emitNav((e && e.detail && e.detail.url) || location.href);
  }, true);

  window.addEventListener('yt-navigate-finish', function () {
    emitNav(location.href);
  }, true);
})();
