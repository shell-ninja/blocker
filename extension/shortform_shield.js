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

    if (pol.block_facebook_reels && (host === 'facebook.com' || host.endsWith('.facebook.com'))) {
      css += `
        a[href^="/reel/"],
        a[href^="/reels"],
        a[href="/reels"],
        a[href^="/watch/reels"],
        div[aria-label="Reels"],
        [data-pagelet*="Reels"] {
          display: none !important;
          visibility: hidden !important;
          pointer-events: none !important;
        }
      `;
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

  function checkCurrentUrl(candidateUrl) {
    if (!root.__BlockerMatcher || !root.__BlockerShowPopup) return;
    const targetUrl = candidateUrl || location.href;
    const verdict = root.__BlockerMatcher.evaluate(targetUrl, cachedPolicy, document.title);
    if (verdict && verdict.blocked) {
      root.__BlockerShowPopup({
        kind: verdict.kind,
        reason: verdict.reason,
        rule: verdict.rule,
        safeExitUrl: verdict.safeExitUrl,
        policy: cachedPolicy
      });
    }
  }

  function applyPolicy(pol) {
    cachedPolicy = Object.assign({}, DEFAULT_POLICY, pol || {});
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
    if (!a || !a.href || !root.__BlockerMatcher || !root.__BlockerShowPopup) return;
    const verdict = root.__BlockerMatcher.evaluate(a.href, cachedPolicy, '');
    if (verdict && verdict.blocked) {
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
      root.__BlockerShowPopup({
        kind: verdict.kind,
        reason: verdict.reason,
        rule: verdict.rule,
        safeExitUrl: verdict.safeExitUrl,
        policy: cachedPolicy
      });
    }
  }, true);

  window.addEventListener('blocker-spa-nav', function (e) {
    const u = e && e.detail && e.detail.url;
    checkCurrentUrl(u || location.href);
  });
  window.addEventListener('popstate', function () { checkCurrentUrl(location.href); });
  window.addEventListener('hashchange', function () { checkCurrentUrl(location.href); });
  window.addEventListener('yt-navigate-finish', function () { checkCurrentUrl(location.href); });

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
