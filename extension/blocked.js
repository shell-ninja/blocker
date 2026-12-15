(function () {
  'use strict';
  const params = new URLSearchParams(window.location.search || '');
  const reason = params.get('reason') || 'Blocked by Blocker';
  const kind = params.get('kind') || '';
  const target = params.get('target') || '';
  const countdownSec = Number(params.get('countdown') || '0');

  const headlineEl = document.getElementById('headline');
  const subtitleEl = document.getElementById('subtitle');
  const wrapEl = document.getElementById('progress-wrap');
  const fillEl = document.getElementById('bar-fill');
  const countEl = document.getElementById('countdown-label');

  if (headlineEl) headlineEl.textContent = reason;
  if (subtitleEl) {
    subtitleEl.textContent = 'This destination matches your Blocker protection policy. Stay focused on what matters.';
  }

  if (target && typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
    try {
      chrome.runtime.sendMessage({
        type: 'BLOCKER_REPORT_EVENT',
        kind: kind || 'url_rule',
        target: target,
        rule: reason
      });
    } catch (_) {}
  }

  if (countdownSec > 0 && wrapEl && fillEl && countEl) {
    wrapEl.style.display = 'flex';
    const totalMs = countdownSec * 1000;
    const start = performance.now();

    function step(now) {
      const elapsed = now - start;
      const remMs = Math.max(0, totalMs - elapsed);
      const pct = Math.max(0, Math.min(100, (remMs / totalMs) * 100));
      const remSecs = Math.ceil(remMs / 1000);
      fillEl.style.width = pct + '%';
      countEl.textContent = remSecs > 0
        ? 'Returning safely in ' + remSecs + 's'
        : 'Returning safely...';
      if (remMs > 0) {
        requestAnimationFrame(step);
      } else {
        if (window.history.length > 2) {
          window.history.back();
        } else if (subtitleEl) {
          countEl.textContent = 'Protection active. You may close this tab.';
        }
      }
    }
    requestAnimationFrame(step);
  }
})();
