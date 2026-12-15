// page_watchdog.js - Runs in ISOLATED world across web pages at document_start
// Browser Page Watchdog (inspired by Blocker-App screen watcher):
// Monitors URL, page title, search inputs, and image/page content in real time.
(function() {
  'use strict';

  const host = (typeof location !== 'undefined' && location.hostname) ? location.hostname.toLowerCase() : '';
  if (
    !host ||
    host === 'localhost' ||
    host.startsWith('127.') ||
    host.startsWith('meet.') ||
    host.startsWith('mail.') ||
    host.startsWith('docs.') ||
    host.startsWith('drive.') ||
    host.startsWith('calendar.') ||
    host.startsWith('accounts.') ||
    host === 'gemini.google.com' ||
    host === 'aistudio.google.com' ||
    host === 'claude.ai' ||
    host === 'chatgpt.com' ||
    host.endsWith('.github.com') ||
    host === 'github.com' ||
    host === 'gitlab.com'
  ) {
    return;
  }


  function _decList(arr, salt) {
    let out = '';
    for (let i = 0; i < arr.length; i++) {
      out += String.fromCharCode((arr[i] ^ ((i * 19 + salt) & 0xff)) & 0xff);
    }
    return out.split('|');
  }

  const _GUARD_HOSTS = _decList([
    56, 2, 237, 245, 198, 210, 183, 142, 155, 122, 50, 76, 45, 56, 20, 29, 253, 200, 214, 171, 181, 138
  ], 0x5E);

  const _WORD_SET = new Set(_decList([
    226, 193, 207, 182, 174, 149, 123, 111, 85, 93, 33, 3, 25, 244, 248, 219, 172, 168, 132, 143,
    96, 83, 79, 37, 44, 1, 12, 250, 202, 204, 183, 189, 132, 105, 100, 66, 82, 36, 16, 10,
    234, 233, 194, 175, 188, 134, 156, 114, 85, 93, 51, 38, 25, 233, 231, 213, 197, 173, 172, 129,
    121, 121, 88, 77, 52, 23, 11, 233, 242, 211, 168, 170, 138, 147, 108, 73, 70, 52, 63, 7,
    226, 255, 219, 222, 164, 131, 152, 117, 101, 79, 83, 59, 17, 4, 232, 235, 223, 176, 171, 137,
    136, 126, 87, 69, 53, 63, 26, 225, 254, 212, 209, 167, 155, 142, 123, 117, 95, 39, 42, 26,
    13, 228, 237, 215, 160, 171, 132, 147, 116, 88, 85, 37, 50, 18, 255, 244, 198, 211, 173, 145,
    137, 124, 114, 90, 53, 45, 27, 24, 226, 207, 199, 191, 165, 152, 151, 123, 70, 91, 55, 60,
    19, 243, 235, 205, 212, 188, 133, 138, 109, 117, 67, 36, 41, 16, 3, 246, 221, 209, 181, 181,
    153, 105, 112, 90, 91, 37, 52, 27, 235, 241, 215, 210, 184, 138, 144, 111, 111, 89, 38, 42,
    15, 9, 251, 195, 201, 166, 174, 138, 100, 104, 73, 79, 41, 5, 0, 250, 247, 205, 212, 183,
    129, 132, 104, 127, 92, 112, 43, 24, 78, 164, 223, 211, 187, 179, 130, 103, 105, 77, 73, 33,
    6, 17, 251, 234, 200, 174, 186, 149, 133, 124, 122, 92, 44, 43, 14, 13
  ], 0x91));

  const _STEMS = _decList([
    17, 243, 234, 216, 198, 174, 131, 139, 98, 124, 93, 43, 48, 22, 14, 252, 214, 194, 181, 172,
    142, 117, 114, 84, 75, 33, 19, 26, 251, 242, 200, 174, 167, 135, 144, 112, 113, 65, 35, 47,
    23, 19, 248, 200, 209, 182, 178, 158, 111, 111, 79, 93, 33, 17, 9, 238, 250, 192, 178, 184,
    158, 134, 127, 69, 87, 33, 48, 10, 12, 238, 215, 205, 167, 187, 194, 48, 107, 76, 72, 36,
    2, 24, 232, 238, 198, 190, 176, 139, 152, 102, 72, 72, 38, 50, 8, 231, 242, 201, 197, 168,
    176, 135, 111, 113, 69, 77, 57, 13, 11, 232, 232, 219, 168, 183, 130, 153, 115, 65, 71, 45,
    58, 3, 241, 253, 194, 198, 175, 140, 156, 113, 115, 67, 93, 46, 13, 25, 229, 250, 219, 171,
    181, 150, 155, 127, 76, 66, 35, 51, 13, 254, 225, 193, 207, 168, 148, 151, 108, 102, 95, 41,
    62, 12, 22, 238, 227, 214, 160, 189, 155, 138, 121, 86, 88, 43, 41, 12, 228, 247, 199, 219,
    173, 131, 155, 111, 103, 77, 52, 55, 12, 21, 225, 196, 207, 164, 189, 159, 146, 110, 71, 87,
    37, 58, 16, 227, 242, 214, 217, 191, 142, 159, 103, 125, 91, 48, 60, 16, 7, 234, 200, 216,
    163, 181, 145, 102, 127, 67, 74, 36, 51, 27, 226, 240, 223, 194, 188, 133, 132, 126, 104, 66,
    33, 55, 29, 0, 236, 195, 216, 175, 178, 156, 109, 104, 68, 82, 44, 20, 6, 244, 251, 205,
    203, 183, 153, 154, 100, 112, 86, 37, 52, 11, 16, 227, 223, 219, 176, 186, 157, 103, 112, 75,
    90, 35, 18, 8, 235, 243, 219, 165, 185, 135, 138, 97, 118, 92, 57, 43, 31, 12, 248, 212,
    212, 162, 188, 132, 127, 117, 72, 81, 60, 13, 17, 233, 231, 214, 183, 189, 131, 159, 98, 83,
    79, 62, 49, 13, 18, 225, 209, 221, 185, 162, 131, 97, 115, 94, 72, 50, 6, 10, 240, 243,
    218, 178, 186, 154, 149, 114, 82, 68, 38, 52, 6, 226, 242, 200, 222, 176, 186, 130, 106, 106,
    69, 91, 35, 24, 4, 233, 239, 223, 175, 186, 133, 153, 125, 94, 83, 41, 43, 11, 237, 248,
    200, 198, 165, 129, 157, 111, 116, 73, 67, 60, 13, 29, 229, 234, 208, 173, 171, 140, 156, 123,
    72, 67, 53, 40, 28, 247, 248, 193, 213, 161, 157, 153, 110, 105, 94, 33, 37, 26, 19, 237,
    233, 218, 161, 164, 129, 159, 103, 72, 94, 40, 47, 17, 241, 239, 213, 141, 191, 141, 155, 108,
    116, 82, 34, 53, 21, 19, 239, 194, 214, 167, 183, 143, 144, 127, 89, 76, 36, 53, 8, 235,
    255, 197, 201, 172, 135, 155, 100, 110, 30, 122, 41, 14, 24, 188, 209, 196, 177, 166, 128, 97,
    125, 95, 79, 37, 59, 1, 249, 224, 197, 198, 169, 152, 135, 101, 111, 94, 43, 35, 11, 0,
    252, 202, 208, 165, 186, 130, 100, 104, 75, 91, 41, 25, 17, 233, 224, 208, 203, 160, 132, 150,
    120, 110, 94, 54, 57, 22, 8, 224, 208, 221, 160, 174, 155, 126, 113, 71, 76, 32, 3, 24,
    232, 239, 222, 165, 175, 133, 152, 97, 122, 94, 49, 55, 14, 2, 249, 209, 212, 165, 170, 140,
    115, 119, 64, 70, 58, 16, 28, 244, 244, 222, 177, 181, 142, 134, 97, 79, 95, 47, 58, 3,
    17, 238, 214, 208, 164, 170, 144, 103, 120, 68, 65, 62, 10, 6, 249, 240, 202, 190, 180, 154,
    158, 97, 77, 85, 59, 57, 1, 229, 242, 208, 216, 171, 186, 142, 102, 116, 66, 74, 62, 22,
    30, 249, 225, 198, 162, 177, 128, 146, 110, 94, 69, 61, 40, 29, 248, 232, 211, 211, 185, 148,
    154, 99, 106, 80, 90, 32, 10, 12, 226, 253, 208, 184, 185, 159, 153, 121, 80, 66, 53, 50,
    26, 230, 252, 219, 214, 178, 143, 129, 99, 115, 89, 57, 47, 9, 11, 235, 254, 193, 168, 164,
    152, 143, 100, 77, 69, 62, 33, 6, 236, 239, 204, 201, 189, 158, 144, 112, 115, 71, 35, 61,
    19, 19, 226, 206, 218, 181, 173, 144, 153, 119, 81, 81, 56, 54, 13, 247, 228, 200, 223, 167,
    159, 144, 108, 113, 77, 45, 44, 20, 8, 231, 210, 199, 190, 166, 157, 101, 116, 65, 80, 34,
    56, 14, 246, 236, 217, 223, 161, 139, 153, 118, 117, 95, 55, 33, 0, 26, 234, 222, 220, 166,
    184, 139, 114, 96, 91, 93, 34, 14, 22, 241, 240, 192, 219, 174, 135, 141, 127, 106, 65, 40,
    34, 13, 1, 241, 208, 197, 161, 179, 131, 103, 105, 74, 78, 58, 21, 28, 232, 246, 200, 188,
    183, 137, 140, 102, 118, 92, 57, 63, 4, 21, 250, 209, 217, 182, 179, 133, 103, 115, 90, 79,
    42, 26, 9, 230, 238, 202, 164, 160, 142, 145, 113, 78, 82, 45, 60, 8, 11, 251, 206, 204,
    164, 181, 141, 112, 126, 65, 73, 63, 8, 24, 252, 248, 202, 177, 169, 156, 146, 101, 85, 91,
    44, 62, 2, 236, 255, 213, 197, 163, 177, 158, 124, 126, 94, 93, 58, 23, 11, 229, 243, 220,
    186, 162, 128, 151, 115, 90, 77, 48, 47, 7, 234, 232, 223, 194, 181, 134, 156, 106, 117, 67,
    72, 46, 29, 0, 255, 241, 218, 184, 177, 131, 150, 118, 66, 70, 53, 58, 22, 242, 225, 220,
    199, 185, 128, 132, 115, 123, 93, 60, 32, 10, 12, 255, 247, 203, 185, 190, 135, 151, 127, 70,
    88, 54, 47, 21, 230, 250, 218, 209, 186, 140, 158, 109, 98, 82, 32, 34, 21, 31, 239, 207,
    207, 181, 160, 141, 148, 125, 80, 90, 42, 34, 1, 235, 229, 196, 142, 230, 214, 138, 113, 45,
    23, 48, 41, 14, 18, 252, 210, 192, 180, 191, 149, 120, 111, 86, 86, 62, 49, 26, 228, 236,
    215, 216, 189, 141, 133, 126, 41, 86, 49, 51, 12, 0, 234, 208, 218, 169, 181, 135, 108, 113,
    91, 89, 34, 12, 31, 227, 250, 216, 214, 189, 139, 151, 109, 124, 84, 55, 35, 26, 18, 226,
    205, 202, 189, 168, 129, 99, 126, 77, 95
  ], 0x73);

  function countHits(text) {
    if (!text || typeof text !== 'string') return 0;
    const found = new Set();
    const lower = text.toLowerCase();
    const tokens = lower.replace(/[^a-z0-9]/g, ' ').split(/\s+/);
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (!t) continue;
      if (_WORD_SET.has(t)) found.add(t);
      else if (t.endsWith('s') && t.length > 3 && _WORD_SET.has(t.slice(0, -1))) found.add(t.slice(0, -1));
    }
    const compact = lower.replace(/[^a-z0-9]/g, '').replace(/bustype[a-z0-9]*/g, '').replace(/bleach[a-z0-9]*anime/g, '').replace(/(?:unix|linux|food|earth|space|map|city|design|architecture|cable|room|history|art|car)porn/g, '');
    for (let j = 0; j < _STEMS.length; j++) {
      if (compact.includes(_STEMS[j])) found.add(_STEMS[j]);
    }
    return found.size;
  }

  function hasBlockedTerm(text) {
    return countHits(text) > 0;
  }

  const QUERY_KEYS = ['q', 'oq', 'p', 'text', 'query', 'search_query', 'search', 'keyword', 'keywords', 'kw', 'k', 'wd', 'tags', 'tag'];

  function urlIsBlocked(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return false;
    try {
      const u = new URL(rawUrl, location.origin);
      const h = (u.hostname || '').toLowerCase();
      for (let i = 0; i < _GUARD_HOSTS.length; i++) {
        if (_GUARD_HOSTS[i] && h.includes(_GUARD_HOSTS[i])) return true;
      }
      for (let i = 0; i < QUERY_KEYS.length; i++) {
        const val = u.searchParams.get(QUERY_KEYS[i]);
        if (val && hasBlockedTerm(val)) return true;
      }
      if (u.hash && u.hash.length > 1) {
        const hp = new URLSearchParams(u.hash.slice(1));
        for (let i = 0; i < QUERY_KEYS.length; i++) {
          const val = hp.get(QUERY_KEYS[i]);
          if (val && hasBlockedTerm(val)) return true;
        }
      }
      const p = (u.pathname || '').toLowerCase();
      if (
        p.startsWith('/search/') ||
        p.startsWith('/results/') ||
        p.startsWith('/images/') ||
        p.startsWith('/tags/') ||
        p.startsWith('/hashtag/') ||
        p.startsWith('/explore/tags/')
      ) {
        if (hasBlockedTerm(decodeURIComponent(p))) return true;
      }
    } catch (_) {}
    return false;
  }

  let cachedPolicy = {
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

  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(['blocker_shield_policy'], function (res) {
      if (res && res.blocker_shield_policy) {
        cachedPolicy = Object.assign({}, cachedPolicy, res.blocker_shield_policy);
        globalThis.__BlockerCachedPolicy = cachedPolicy;
        watchdogSweep();
      }
    });
    if (chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener(function (changes, area) {
        if (area === 'local' && changes.blocker_shield_policy && changes.blocker_shield_policy.newValue) {
          cachedPolicy = Object.assign({}, cachedPolicy, changes.blocker_shield_policy.newValue);
          globalThis.__BlockerCachedPolicy = cachedPolicy;
          watchdogSweep();
        }
      });
    }
  }

  let kicked = false;
  function kickOut(kind, reason, safeExitUrl, rule) {
    if (kicked) return;
    kicked = true;
    if (typeof globalThis.__BlockerShowPopup === 'function') {
      globalThis.__BlockerShowPopup({
        kind: kind || 'keyword_rule',
        reason: reason || 'Keyword Blocked',
        safeExitUrl: safeExitUrl || null,
        rule: rule || '',
        policy: cachedPolicy
      });
    } else if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL) {
      window.location.replace(chrome.runtime.getURL('blocked.html') + '?reason=' + encodeURIComponent(reason || 'Blocked by Blocker'));
    }
  }

  // Handle blocks bridged from MAIN-world scripts (search_guard / reddit_main)
  window.addEventListener('blocker-shield-block', function (e) {
    const d = (e && e.detail) || {};
    kickOut(d.kind || 'keyword_rule', d.reason || 'Keyword Blocked', d.safeExitUrl, d.rule);
  });
  try {
    const pendingRaw = document.documentElement && document.documentElement.dataset && document.documentElement.dataset.blockerPendingBlock;
    if (pendingRaw) {
      const d = JSON.parse(pendingRaw);
      delete document.documentElement.dataset.blockerPendingBlock;
      kickOut(d.kind || 'keyword_rule', d.reason || 'Keyword Blocked', d.safeExitUrl, d.rule);
    }
  } catch (_) {}

  function isSearchSurface() {
    const p = (location.pathname || '').toLowerCase();
    return (
      p.startsWith('/search') ||
      p.startsWith('/images') ||
      p.startsWith('/results') ||
      location.search.includes('q=') ||
      location.search.includes('query=') ||
      location.search.includes('search_query=') ||
      location.search.includes('text=')
    );
  }

  function watchdogSweep() {
    if (kicked) return;
    // 0. Check dynamic BrowserShieldPolicy (whitelist, shortform, url_rules, kw_rules)
    if (typeof globalThis.__BlockerMatcher === 'object') {
      const mv = globalThis.__BlockerMatcher.evaluate(location.href, cachedPolicy, document.title);
      if (mv && mv.whitelisted) {
        return;
      }
      if (mv && mv.blocked) {
        kickOut(mv.kind, mv.reason, mv.safeExitUrl, mv.rule);
        return;
      }
    }
    // 1. Always verify built-in encrypted URL / keyword lists
    if (urlIsBlocked(location.href)) {
      kickOut('keyword_rule', 'Keyword Blocked', null, 'builtin');
      return;
    }
    // Skip heavy DOM checks on normal YouTube watch pages
    if ((host === 'www.youtube.com' || host === 'm.youtube.com') && (location.pathname || '').startsWith('/watch')) {
      return;
    }
    // 2. Watch page title (catches search/image pages & adult titles)
    if (document.title) {
      const hits = countHits(document.title);
      if (isSearchSurface() ? hits >= 1 : hits >= 2) {
        kickOut();
        return;
      }
    }
    // 3. On search/image pages, verify active search input & clean individual adult image tiles
    if (isSearchSurface() && document.querySelectorAll) {
      const inputs = document.querySelectorAll('input[name="q"], textarea[name="q"], input[type="search"], input[name="search_query"], input[name="text"]');
      for (let i = 0; i < inputs.length; i++) {
        const val = inputs[i].value;
        if (!val) continue;
        if (typeof globalThis.__BlockerMatcher === 'object') {
          const iv = globalThis.__BlockerMatcher.evaluateSearchText(val, cachedPolicy);
          if (iv && iv.blocked) {
            kickOut(iv.kind, iv.reason, null, iv.rule);
            return;
          }
        }
        if (hasBlockedTerm(val)) {
          kickOut('keyword_rule', 'Keyword Blocked', null, 'builtin');
          return;
        }
      }
    }
    // 4. Screen text watchdog on general websites (multi-signal threshold avoids single-word false positives)
    if (!isSearchSurface() && document.body) {
      const meta = document.querySelector('meta[name="description"]');
      const h1 = document.querySelector('h1');
      const sample = (document.title || '') + ' ' + (meta ? meta.content || '' : '') + ' ' + (h1 ? h1.textContent || '' : '') + ' ' + (document.body.innerText || '').slice(0, 2000);
      if (countHits(sample) >= 3) {
        kickOut();
        return;
      }
    }
  }

  // Immediate URL check at document_start before first paint
  if (urlIsBlocked(location.href)) {
    kickOut();
    return;
  }

  // Watch form submits and Enter key on search boxes
  document.addEventListener('submit', function(e) {
    const form = e.target;
    if (!form || !form.querySelectorAll) return;
    const fields = form.querySelectorAll('input, textarea');
    for (let i = 0; i < fields.length; i++) {
      if (fields[i].value && hasBlockedTerm(fields[i].value)) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        fields[i].value = '';
        kickOut();
        return false;
      }
    }
  }, true);

  document.addEventListener('keydown', function(e) {
    if (e.key !== 'Enter') return;
    const el = e.target;
    if (!el) return;
    const val = typeof el.value === 'string' ? el.value : (el.textContent || '');
    if (val && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.getAttribute && el.getAttribute('role') === 'combobox')) {
      if (hasBlockedTerm(val)) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        if (typeof el.value === 'string') el.value = '';
        kickOut();
      }
    }
  }, true);

  window.addEventListener('blocker-spa-nav', watchdogSweep);
  window.addEventListener('yt-navigate-finish', watchdogSweep);
  window.addEventListener('popstate', watchdogSweep);
  window.addEventListener('hashchange', watchdogSweep);

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', watchdogSweep);
  } else {
    watchdogSweep();
  }

  let sweepTimer = null;
  function scheduleSweep() {
    if (sweepTimer || kicked) return;
    sweepTimer = setTimeout(function() {
      sweepTimer = null;
      watchdogSweep();
    }, 200);
  }

  if (typeof MutationObserver !== 'undefined' && document.documentElement) {
    const obs = new MutationObserver(scheduleSweep);
    obs.observe(document.documentElement, { childList: true, subtree: true });
  }

  setInterval(watchdogSweep, 1000);
})();
