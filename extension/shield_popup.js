// shield_popup.js - Isolated closed Shadow DOM 5-second buttonless Claymorphism overlay
(function (root) {
  'use strict';

  if (root.__BlockerShowPopup) return;
  let activeOverlay = false;

  function silenceMediaElements() {
    try {
      const media = document.querySelectorAll('video, audio');
      for (let i = 0; i < media.length; i++) {
        const el = media[i];
        try {
          el.pause();
          el.muted = true;
          el.volume = 0;
          el.autoplay = false;
        } catch (_) {}
      }
    } catch (_) {}
  }

  function blockMediaPlayback(e) {
    if (!activeOverlay) return;
    const t = e && e.target;
    if (t && (t.tagName === 'VIDEO' || t.tagName === 'AUDIO')) {
      try {
        t.pause();
        t.muted = true;
        t.volume = 0;
      } catch (_) {}
    }
  }

  function absorbInput(e) {
    if (!activeOverlay) return;
    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();
    return false;
  }

  const INPUT_EVENTS = [
    'keydown', 'keyup', 'keypress', 'mousedown', 'mouseup',
    'click', 'dblclick', 'pointerdown', 'pointerup', 'wheel',
    'touchstart', 'contextmenu'
  ];

  function resolveDarkTheme(policy) {
    const hint = (policy && (policy.theme || policy.theme_hint) || 'auto').toLowerCase();
    if (hint === 'dark') return true;
    if (hint === 'light') return false;
    return typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-color-scheme: dark)').matches;
  }

  function showClayPopup(opts) {
    if (activeOverlay || root.__BlockerOverlayActive || document.getElementById('blocker-clay-overlay-host')) return;
    activeOverlay = true;
    root.__BlockerOverlayActive = true;

    const kind = (opts && opts.kind) || 'url_rule';
    const reason = (opts && opts.reason) || 'Content Blocked';
    const safeExitUrl = opts && opts.safeExitUrl;
    const rule = (opts && opts.rule) || '';
    const policy = (opts && opts.policy) || {};
    const durationSecs = Math.max(1, Math.min(60, Number(policy.popup_duration_secs || 5)));

    silenceMediaElements();
    document.addEventListener('play', blockMediaPlayback, true);
    for (let i = 0; i < INPUT_EVENTS.length; i++) {
      window.addEventListener(INPUT_EVENTS[i], absorbInput, true);
    }

    // Report block event asynchronously via background worker
    try {
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({
          type: 'BLOCKER_REPORT_EVENT',
          kind: kind,
          target: location.hostname + location.pathname,
          rule: rule
        });
      }
    } catch (_) {}

    const dark = resolveDarkTheme(policy);
    const scrimBg = dark ? 'rgba(6, 6, 12, 0.86)' : 'rgba(18, 18, 28, 0.72)';
    const cardBg = dark ? '#1C2032' : '#FFFFFF';
    const cardBorder = dark ? 'rgba(255,255,255,0.08)' : 'rgba(255,255,255,0.88)';
    const cardShadow = dark
      ? '0 22px 48px -10px rgba(0, 0, 0, 0.65), inset 0 2px 5px rgba(255,255,255,0.08), inset 0 -6px 14px rgba(8,10,18,0.6)'
      : '0 22px 48px -10px rgba(124, 134, 178, 0.34), inset 0 3px 6px rgba(255,255,255,0.96), inset 0 -6px 14px rgba(196,202,226,0.34)';
    const textInk = dark ? '#F1F3FA' : '#161826';
    const textSub = dark ? '#949BB8' : '#6B728E';
    const insetBg = dark ? '#151827' : '#EFF1F8';

    const hostEl = document.createElement('div');
    hostEl.id = 'blocker-clay-overlay-host';
    hostEl.setAttribute(
      'style',
      'position:fixed !important;inset:0 !important;width:100vw !important;height:100vh !important;z-index:2147483647 !important;pointer-events:all !important;display:block !important;'
    );

    const shadow = hostEl.attachShadow({ mode: 'closed' });
    const styleEl = document.createElement('style');
    styleEl.textContent =
      '.scrim{position:fixed;inset:0;display:grid;place-items:center;padding:24px;' +
      'background:' + scrimBg + ';font-family:"Plus Jakarta Sans",Inter,system-ui,-apple-system,sans-serif;}' +
      '.card{width:100%;max-width:440px;padding:34px 30px;border-radius:28px;' +
      'background:' + cardBg + ';border:1px solid ' + cardBorder + ';box-shadow:' + cardShadow + ';' +
      'text-align:center;color:' + textInk + ';box-sizing:border-box;}' +
      '.badge{width:74px;height:74px;margin:0 auto 18px;border-radius:22px;display:grid;place-items:center;' +
      'background:linear-gradient(135deg,#7C5CFA 0%,#A855F7 100%);' +
      'box-shadow:0 12px 24px rgba(139,92,246,0.36),inset 0 2px 4px rgba(255,255,255,0.45);}' +
      '.title{margin:0 0 8px;font-size:23px;font-weight:800;letter-spacing:-0.02em;line-height:1.2;}' +
      '.desc{margin:0 0 22px;font-size:14.5px;line-height:1.55;color:' + textSub + ';}' +
      '.track{height:10px;border-radius:999px;background:' + insetBg + ';overflow:hidden;' +
      'box-shadow:inset 0 2px 5px rgba(0,0,0,0.2);}' +
      '.fill{height:100%;width:100%;border-radius:999px;' +
      'background:linear-gradient(90deg,#2DD4BF 0%,#6366F1 55%,#9333EA 100%);}' +
      '.timer{margin-top:12px;font-size:13px;font-weight:700;color:' + textSub + ';font-variant-numeric:tabular-nums;}';

    const scrim = document.createElement('div');
    scrim.className = 'scrim';

    const card = document.createElement('div');
    card.className = 'card';

    const badge = document.createElement('div');
    badge.className = 'badge';
    badge.innerHTML =
      '<svg width="38" height="38" viewBox="0 0 36 36" fill="none">' +
      '<defs><linearGradient id="b_sh_g" x1="6" y1="4" x2="30" y2="32" gradientUnits="userSpaceOnUse">' +
      '<stop offset="0%" stop-color="#ffffff" stop-opacity="0.34"/>' +
      '<stop offset="100%" stop-color="#ffffff" stop-opacity="0.1"/>' +
      '</linearGradient></defs>' +
      '<path d="M18 4L6 9v8.5c0 7.4 5.1 14.2 12 16 6.9-1.8 12-8.6 12-16V9L18 4z" fill="url(#b_sh_g)" stroke="#FFFFFF" stroke-width="2.2" stroke-linejoin="round"/>' +
      '<path d="M13 18.2l3.4 3.4 6.8-6.8" stroke="#A7F3D0" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>' +
      '</svg>';

    const titleEl = document.createElement('h1');
    titleEl.className = 'title';
    titleEl.textContent = reason;

    const descEl = document.createElement('p');
    descEl.className = 'desc';
    descEl.textContent = 'Blocker Shield intercepted this page. Returning you to a safe destination shortly.';

    const track = document.createElement('div');
    track.className = 'track';
    const fill = document.createElement('div');
    fill.className = 'fill';
    track.appendChild(fill);

    const timerEl = document.createElement('div');
    timerEl.className = 'timer';
    timerEl.textContent = 'Redirecting in ' + durationSecs + 's';

    card.appendChild(badge);
    card.appendChild(titleEl);
    card.appendChild(descEl);
    card.appendChild(track);
    card.appendChild(timerEl);
    scrim.appendChild(card);

    shadow.appendChild(styleEl);
    shadow.appendChild(scrim);
    (document.documentElement || document.body).appendChild(hostEl);

    const mediaSweeper = setInterval(silenceMediaElements, 250);
    const totalMs = durationSecs * 1000;
    const startMs = performance.now();

    function tick(now) {
      const elapsed = now - startMs;
      const remMs = Math.max(0, totalMs - elapsed);
      const pct = Math.max(0, Math.min(100, (remMs / totalMs) * 100));
      const remSecs = Math.ceil(remMs / 1000);
      fill.style.width = pct + '%';
      timerEl.textContent = remSecs > 0
        ? 'Redirecting in ' + remSecs + 's'
        : 'Leaving blocked page...';

      if (remMs > 0) {
        requestAnimationFrame(tick);
      } else {
        clearInterval(mediaSweeper);
        performSafeExit(safeExitUrl, reason);
      }
    }
    requestAnimationFrame(tick);
  }

  function performSafeExit(safeExitUrl, reason) {
    if (safeExitUrl) {
      window.location.replace(safeExitUrl);
      return;
    }
    const extFallback = (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL)
      ? chrome.runtime.getURL('blocked.html') + '?reason=' + encodeURIComponent(reason || 'Blocked by Blocker')
      : 'about:blank';

    try {
      const ref = document.referrer;
      if (window.history.length > 1 && ref && !ref.includes(location.hostname + location.pathname)) {
        let refBlocked = false;
        if (root.__BlockerMatcher && root.__BlockerCachedPolicy) {
          refBlocked = root.__BlockerMatcher.evaluate(ref, root.__BlockerCachedPolicy).blocked;
        }
        if (!refBlocked) {
          window.history.back();
          setTimeout(function () {
            window.location.replace(extFallback);
          }, 300);
          return;
        }
      }
    } catch (_) {}

    window.location.replace(extFallback);
  }

  root.__BlockerShowPopup = showClayPopup;
})(typeof globalThis !== 'undefined' ? globalThis : this);
