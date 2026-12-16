// shortform_shield.js - SPA-safe Short-Form & Feed Blocker (YouTube Shorts, IG Reels/Explore, FB Reels)
(function (root) {
  'use strict';

  const DEFAULT_POLICY = {
    url_rules: [],
    keyword_rules: [],
    whitelist_rules: [],
    block_youtube_shorts: false,
    block_facebook_reels: false,
    block_instagram_reels: false,
    block_instagram_explore: true,
    popup_duration_secs: 5,
    policy_version: 1,
    theme: 'auto'
  };

  let cachedPolicy = DEFAULT_POLICY;

  function buildShortformCss(pol) {
    const host = (location.hostname || '').toLowerCase();
    let css = '';

    if (pol.block_youtube_shorts && (host === 'youtube.com' || host.endsWith('.youtube.com'))) {
      css += `
        ytd-reel-shelf-renderer,
        ytd-rich-shelf-renderer[is-shorts],
        ytm-reel-shelf-renderer,
        grid-shelf-view-model:has(a[href^="/shorts"]),
        ytd-mini-guide-entry-renderer:has(a[title="Shorts"]),
        ytd-guide-entry-renderer:has(a[title="Shorts"]),
        ytm-pivot-bar-item-renderer:has(a[href^="/shorts"]),
        a[title="Shorts"],
        a[href^="/shorts"] {
          display: none !important;
          visibility: hidden !important;
          pointer-events: none !important;
        }
      `;
    }

    if (host === 'instagram.com' || host.endsWith('.instagram.com')) {
      if (pol.block_instagram_reels) {
        css += `
          a[href="/reels/"],
          a[href="/reels"],
          a[href^="/reels/"],
          a[href^="/reel/"],
          div:has(> a[href="/reels/"]),
          div:has(> a[href^="/reels"]) {
            display: none !important;
            visibility: hidden !important;
            pointer-events: none !important;
          }
        `;
      }
      if (pol.block_instagram_explore) {
        css += `
          a[href="/explore/"],
          a[href="/explore"],
          a[href^="/explore/"],
          a[href^="/explore?"],
          svg[aria-label="Explore"],
          svg[aria-label*="Explore" i],
          div:has(> a[href^="/explore"]),
          div:has(> div > a[href^="/explore"]),
          span:has(> a[href^="/explore"]),
          div:has(> svg[aria-label="Explore"]),
          div:has(> * > svg[aria-label="Explore"]) {
            display: none !important;
            visibility: hidden !important;
            pointer-events: none !important;
          }
        `;
      }
    }

    if (host === 'facebook.com' || host.endsWith('.facebook.com')) {
      if (pol.block_facebook_reels) {
        css += `
          a[href*="/reel/"],
          a[href*="/reels"],
          a[href="/reels"],
          a[href^="/watch/reels"],
          div[aria-label="Reels"],
          [aria-label="Reels"],
          [data-pagelet*="Reels"] {
            display: none !important;
            visibility: hidden !important;
            pointer-events: none !important;
          }
        `;
      }
      if (pol.block_facebook_watch) {
        css += `
          a[href="/watch"],
          a[href^="/watch/"],
          a[href^="/watch?"],
          [aria-label="Video"] {
            display: none !important;
            visibility: hidden !important;
            pointer-events: none !important;
          }
        `;
      }
    }

    return css;
  }

  function applyCss(pol) {
    const id = 'blocker-shortform-css';
    const want = buildShortformCss(pol);
    let st = document.getElementById(id);
    if (!want.trim()) {
      if (st) st.remove();
      return;
    }
    if (!st) {
      st = document.createElement('style');
      st.id = id;
      const target = document.head || document.documentElement;
      if (target) target.appendChild(st);
    }
    if (st && st.textContent !== want) {
      st.textContent = want;
    }
  }

  function isInstagramHost() {
    const h = (location.hostname || '').toLowerCase();
    return h === 'instagram.com' || h.endsWith('.instagram.com');
  }

  function isInstagramSearchInput(el) {
    return Boolean(
      el &&
        el.matches &&
        el.matches('input[aria-label*="Search" i], input[placeholder*="Search" i]')
    );
  }

  function clearAndBlurInstagramSearchInputs(targetEl) {
    try {
      if (isInstagramSearchInput(targetEl)) {
        targetEl.value = '';
        targetEl.blur();
      }
      const inputs = document.querySelectorAll(
        'input[aria-label*="Search" i], input[placeholder*="Search" i]'
      );
      for (let i = 0; i < inputs.length; i++) {
        inputs[i].value = '';
        inputs[i].blur();
      }
    } catch (_) {}
  }

  function triggerInstagramSearchBlock(verdict, inputEl) {
    clearAndBlurInstagramSearchInputs(inputEl);
    const onHomeRoot =
      location.pathname === '/' && !location.search && !location.hash;
    if (!onHomeRoot && document.documentElement) {
      document.documentElement.style.visibility = 'hidden';
    }
    if (root.__BlockerShowPopup) {
      root.__BlockerShowPopup({
        kind: verdict.kind || 'keyword_rule',
        reason: verdict.reason || 'Keyword Blocked',
        rule: verdict.rule || '',
        safeExitUrl: 'https://www.instagram.com/',
        policy: cachedPolicy
      });
    }
    if (!onHomeRoot) {
      window.location.replace('https://www.instagram.com/');
    }
  }

  function checkCurrentUrl(candidateUrl) {
    if (!root.__BlockerMatcher) return;
    const targetUrl = candidateUrl || location.href;
    const verdict = root.__BlockerMatcher.evaluate(targetUrl, cachedPolicy, document.title);
    if (verdict && verdict.blocked) {
      if (isInstagramHost() && verdict.kind === 'keyword_rule') {
        triggerInstagramSearchBlock(verdict, null);
        return;
      }
      if (verdict.safeExitUrl && (
        verdict.kind === 'youtube_shorts' ||
        verdict.kind === 'instagram_reels' ||
        verdict.kind === 'instagram_explore' ||
        verdict.kind === 'facebook_reels' ||
        verdict.kind === 'facebook_watch'
      )) {
        redirectToPlatformHome(verdict.safeExitUrl, verdict);
        return;
      }
      if (root.__BlockerShowPopup) {
        root.__BlockerShowPopup({
          kind: verdict.kind,
          reason: verdict.reason,
          rule: verdict.rule,
          safeExitUrl: verdict.safeExitUrl,
          policy: cachedPolicy
        });
      }
    }
  }

  function silenceAndReport(verdict) {
    try {
      const media = document.querySelectorAll('video, audio');
      for (let i = 0; i < media.length; i++) {
        media[i].pause();
        media[i].muted = true;
        media[i].volume = 0;
      }
    } catch (_) {}
    try {
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({
          type: 'BLOCKER_REPORT_EVENT',
          kind: verdict.kind || 'shortform_shield',
          target: location.hostname + location.pathname,
          rule: verdict.rule || ''
        });
      }
    } catch (_) {}
  }

  function redirectToPlatformHome(safeExitUrl, verdict) {
    silenceAndReport(verdict);
    if (document.documentElement) {
      document.documentElement.style.visibility = 'hidden';
    }
    if (safeExitUrl && location.href !== safeExitUrl) {
      window.location.replace(safeExitUrl);
    }
  }

  function applyPolicy(pol) {
    const norm = (root.__BlockerMatcher && root.__BlockerMatcher.normalizePolicy)
      ? root.__BlockerMatcher.normalizePolicy(pol)
      : (pol || {});
    cachedPolicy = Object.assign({}, DEFAULT_POLICY, norm);
    root.__BlockerCachedPolicy = cachedPolicy;
    applyCss(cachedPolicy);
    checkCurrentUrl(location.href);
  }

  // Load persisted policy from chrome.storage.local immediately
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(['blocker_shield_policy'], function (res) {
      if (res && res.blocker_shield_policy) {
        applyPolicy(res.blocker_shield_policy);
      }
    });
    if (chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener(function (changes, area) {
        if (area === 'local' && changes.blocker_shield_policy && changes.blocker_shield_policy.newValue) {
          applyPolicy(changes.blocker_shield_policy.newValue);
        }
      });
    }
  }

  // Click capture guard for short-form links before SPA navigation starts
  document.addEventListener('click', function (e) {
    const a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (!a || !a.href || !root.__BlockerMatcher) return;
    const verdict = root.__BlockerMatcher.evaluate(a.href, cachedPolicy, '');
    if (verdict && verdict.blocked) {
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
      if (verdict.safeExitUrl && (
        verdict.kind === 'youtube_shorts' ||
        verdict.kind === 'instagram_reels' ||
        verdict.kind === 'instagram_explore' ||
        verdict.kind === 'facebook_reels' ||
        verdict.kind === 'facebook_watch'
      )) {
        redirectToPlatformHome(verdict.safeExitUrl, verdict);
        return;
      }
      if (root.__BlockerShowPopup) {
        root.__BlockerShowPopup({
          kind: verdict.kind,
          reason: verdict.reason,
          rule: verdict.rule,
          safeExitUrl: verdict.safeExitUrl,
          policy: cachedPolicy
        });
      }
    }
  }, true);

  window.addEventListener('blocker-spa-nav', function (e) {
    const u = e && e.detail && e.detail.url;
    checkCurrentUrl(u || location.href);
  });
  window.addEventListener('popstate', function () { checkCurrentUrl(location.href); });
  window.addEventListener('hashchange', function () { checkCurrentUrl(location.href); });
  window.addEventListener('yt-navigate-start', function () { checkCurrentUrl(location.href); });
  window.addEventListener('yt-navigate-finish', function () { checkCurrentUrl(location.href); });

  let lastCheckedHref = location.href;
  setInterval(function () {
    if (document.visibilityState === 'hidden') return;
    if (location.href !== lastCheckedHref) {
      lastCheckedHref = location.href;
      checkCurrentUrl(lastCheckedHref);
    }
  }, 250);

  let mutThrottle = null;
  function startDomObserver() {
    if (typeof MutationObserver !== 'function' || !document.documentElement) return;
    const obs = new MutationObserver(function () {
      if (mutThrottle) return;
      mutThrottle = setTimeout(function () {
        mutThrottle = null;
        if (location.href !== lastCheckedHref) {
          lastCheckedHref = location.href;
          checkCurrentUrl(lastCheckedHref);
        }
        applyCss(cachedPolicy);
      }, 200);
    });
    obs.observe(document.documentElement, { childList: true, subtree: true });
  }
  if (document.documentElement) {
    startDomObserver();
  } else {
    document.addEventListener('DOMContentLoaded', startDomObserver, { once: true });
  }

  if (isInstagramHost()) {
    let igSearchTimer = null;

    function checkIgSearchInput(el) {
      if (!el || !root.__BlockerMatcher || !root.__BlockerMatcher.evaluateInstagramSearch) return false;
      const val = String(el.value || '').trim();
      if (!val) return false;
      const verdict = root.__BlockerMatcher.evaluateInstagramSearch(val, cachedPolicy);
      if (verdict && verdict.blocked) {
        triggerInstagramSearchBlock(verdict, el);
        return true;
      }
      return false;
    }

    document.addEventListener('input', function (e) {
      const el = e.target;
      if (!isInstagramSearchInput(el)) return;
      if (igSearchTimer) clearTimeout(igSearchTimer);
      igSearchTimer = setTimeout(function () {
        checkIgSearchInput(el);
      }, 150);
    }, true);

    document.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter') return;
      const el = e.target;
      if (!isInstagramSearchInput(el)) return;
      if (igSearchTimer) clearTimeout(igSearchTimer);
      if (checkIgSearchInput(el)) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
      }
    }, true);

    document.addEventListener('submit', function (e) {
      const form = e.target;
      const inp =
        (form && form.querySelector
          ? form.querySelector('input[aria-label*="Search" i], input[placeholder*="Search" i]')
          : null) ||
        document.querySelector('input[aria-label*="Search" i], input[placeholder*="Search" i]');
      if (inp && checkIgSearchInput(inp)) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
      }
    }, true);
  }

  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener(function (msg) {
      if (msg && msg.type === 'BLOCKER_URL_UPDATED') {
        checkCurrentUrl(msg.url || location.href);
      } else if (msg && msg.type === 'BLOCKER_POLICY_UPDATED' && msg.policy) {
        applyPolicy(msg.policy);
      }
    });
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
