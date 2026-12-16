// background.js - Blocker Extension Service Worker
// Enforces default-OFF safe cookies and monitors security rules

(function() {
  'use strict';

  function enforceRedditCookie(cookie) {
    if (!chrome.cookies) return;
    if (!cookie) return;
    const name = cookie.name || '';
    if (name === 'over18' || name === 'over_18') {
      if (cookie.value !== '0') {
        const domain = cookie.domain || '.reddit.com';
        const targetDomain = domain.startsWith('.') ? domain : '.' + domain;
        chrome.cookies.set({
          url: 'https://www.reddit.com/',
          domain: targetDomain,
          name: name,
          value: '0',
          path: '/',
          secure: cookie.secure !== undefined ? cookie.secure : true,
          sameSite: cookie.sameSite || 'lax'
        }, function() {
          if (chrome.runtime.lastError) {
            // Retry without explicit domain
            chrome.cookies.set({
              url: 'https://www.reddit.com/',
              name: name,
              value: '0',
              path: '/'
            }, function() {});
          }
        });
      }
    }
  }

  function scanRedditCookies() {
    if (!chrome.cookies) return;
    const targets = ['.reddit.com', 'reddit.com', 'www.reddit.com', 'old.reddit.com'];
    for (const d of targets) {
      chrome.cookies.getAll({ domain: d }, function(cookies) {
        if (chrome.runtime.lastError || !cookies) return;
        for (let i = 0; i < cookies.length; i++) {
          enforceRedditCookie(cookies[i]);
        }
      });
    }
  }

  // Monitor cookie changes in real-time
  if (chrome.cookies && chrome.cookies.onChanged) {
    chrome.cookies.onChanged.addListener(function(changeInfo) {
      if (!changeInfo.removed && changeInfo.cookie) {
        const d = changeInfo.cookie.domain || '';
        if (d.includes('reddit.com')) {
          enforceRedditCookie(changeInfo.cookie);
        }
      }
    });
  }

  // -------------------------------------------------------------------------
  // Encrypted Dynamic DeclarativeNetRequest Rules (AES-256-GCM)
  // -------------------------------------------------------------------------
  const _SA = [0x5A, 0x91, 0x3C, 0xE4, 0x72, 0x19, 0xB8, 0x47];
  const _MA = [0x21, 0x4D, 0x8F, 0x13, 0xC6, 0x52, 0x39, 0xA4];
  const _SB = [0xD3, 0x64, 0x88, 0x1F, 0xA5, 0x2E, 0x77, 0xC1];
  const _MB = [0x6E, 0x1B, 0x42, 0x9A, 0x37, 0x84, 0x5C, 0x09];
  const _SC = [0x18, 0xF2, 0x69, 0x4B, 0xC3, 0x95, 0x0E, 0x82];
  const _MC = [0x74, 0x2A, 0xD1, 0x56, 0x19, 0x6B, 0xAF, 0x3D];
  const _SD = [0x9C, 0x45, 0x7A, 0xE0, 0x33, 0x68, 0xD7, 0x14];
  const _MD = [0x38, 0xC2, 0x15, 0x7F, 0x86, 0x41, 0x29, 0xEB];

  const _ENC_RULES_B64 =
    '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';

  function _reconstructAesKeyBytes() {
    const raw = new Uint8Array(32);
    const pairs = [[_SA, _MA], [_SB, _MB], [_SC, _MC], [_SD, _MD]];
    let idx = 0;
    for (let p = 0; p < pairs.length; p++) {
      const s = pairs[p][0], m = pairs[p][1];
      for (let i = 0; i < 8; i++) {
        raw[idx] = (s[i] ^ m[i] ^ ((idx * 13 + 7) & 0xff)) & 0xff;
        idx++;
      }
    }
    return raw;
  }

  async function _decryptDynamicRules() {
    const bin = atob(_ENC_RULES_B64);
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    const iv = buf.slice(0, 12);
    const data = buf.slice(12);
    const keyBytes = _reconstructAesKeyBytes();
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'AES-GCM' },
      false,
      ['decrypt']
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv },
      cryptoKey,
      data
    );
    const text = new TextDecoder().decode(plainBuf);
    return JSON.parse(text);
  }

  let _syncQueue = Promise.resolve();
  function syncDynamicRules() {
    if (!chrome.declarativeNetRequest || !crypto || !crypto.subtle) return _syncQueue;
    _syncQueue = _syncQueue.then(async function() {
      try {
        const rules = await _decryptDynamicRules();
        const existing = await chrome.declarativeNetRequest.getDynamicRules();
        const removeRuleIds = existing
          .filter(function(r) { return r.id >= 1000 && r.id < 2000; })
          .map(function(r) { return r.id; });
        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: removeRuleIds,
          addRules: rules
        });
      } catch (_) {}
    });
    return _syncQueue;
  }

  // -------------------------------------------------------------------------
  // Ephemeral-Safe Policy Sync (chrome.storage.local + Alarms + WebNavigation)
  // -------------------------------------------------------------------------
  const DAEMON_API = 'http://127.0.0.1:19288';
  const STORAGE_KEY_POLICY = 'blocker_shield_policy';
  const STORAGE_KEY_SYNC_AT = 'blocker_shield_last_sync';
  const SYNC_ALARM_NAME = 'blocker-policy-sync';

  function toDnrUrlFilter(raw) {
    const r = String(raw || '').trim().toLowerCase();
    if (!r) return null;
    if (r.startsWith('=')) {
      return '||' + r.slice(1).replace(/\/+$/, '') + '^';
    }
    if (r.includes('://')) {
      return r.replace(/^\*:\/\//, '||').replace(/^https?:\/\//, '||');
    }
    return '||' + r + (r.endsWith('*') ? '' : '*');
  }

  function escapeRegex(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function buildCustomDnrRules(policy) {
    const out = [];
    let nextId = 2000;
    const duration = Math.max(1, Math.min(60, Number(policy.popup_duration_secs || 5)));

    // 1. Whitelist overrides (priority 20 allow)
    const wls = Array.isArray(policy.whitelist_rules) ? policy.whitelist_rules : [];
    for (let i = 0; i < wls.length && nextId < 2400; i++) {
      const raw = String(wls[i] || '').trim().replace(/^!/, '');
      if (!raw || raw.startsWith('kw:')) continue;
      const filt = toDnrUrlFilter(raw);
      if (!filt) continue;
      out.push({
        id: nextId++,
        priority: 20,
        action: { type: 'allow' },
        condition: {
          urlFilter: filt,
          resourceTypes: ['main_frame', 'sub_frame']
        }
      });
    }

    // 2. Explicit user URL rules (sub_frame & main_frame redirect to local Clay blocked page)
    const urls = Array.isArray(policy.url_rules) ? policy.url_rules : [];
    for (let i = 0; i < urls.length && nextId < 2800; i++) {
      const raw = String(urls[i] || '').trim();
      if (!raw || raw.startsWith('!')) continue;
      const filt = toDnrUrlFilter(raw);
      if (!filt) continue;
      const dest = '/blocked.html?kind=url_rule&reason=URL+Blocked&countdown=' + duration + '&target=' + encodeURIComponent(raw);
      out.push({
        id: nextId++,
        priority: 5,
        action: { type: 'redirect', redirect: { extensionPath: dest } },
        condition: {
          urlFilter: filt,
          resourceTypes: ['main_frame', 'sub_frame']
        }
      });
    }

    // 3. High-priority whole-word keyword search-query rules (capped safely within DNR regex limits)
    const kws = Array.isArray(policy.keyword_rules) ? policy.keyword_rules : [];
    let regexCount = 0;
    for (let i = 0; i < kws.length && regexCount < 80 && nextId < 2990; i++) {
      const raw = String(kws[i] || '').replace(/^kw:/i, '').trim().toLowerCase();
      if (!raw || raw.startsWith('!') || raw.length < 2) continue;
      const rx = '[?&/](?:q|oq|p|query|search_query|search|keyword|keywords|kw|wd|text|tags?)=[^&#]*(?:^|[^a-z0-9])' + escapeRegex(raw) + '(?:[^a-z0-9]|$)';
      const dest = '/blocked.html?kind=keyword_rule&reason=Keyword+Blocked&countdown=' + duration;
      out.push({
        id: nextId++,
        priority: 6,
        action: { type: 'redirect', redirect: { extensionPath: dest } },
        condition: {
          regexFilter: rx,
          isUrlFilterCaseSensitive: false,
          resourceTypes: ['main_frame', 'sub_frame']
        }
      });
      regexCount++;
    }

    return out;
  }

  async function syncCustomDnrRules(policy) {
    if (!chrome.declarativeNetRequest) return;
    try {
      const existing = await chrome.declarativeNetRequest.getDynamicRules();
      const removeRuleIds = existing
        .filter(function(r) { return r.id >= 2000 && r.id < 3000; })
        .map(function(r) { return r.id; });
      const addRules = buildCustomDnrRules(policy);
      try {
        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: removeRuleIds,
          addRules: addRules
        });
      } catch (_) {
        // Fallback without regex rules if a browser build enforces stricter RE2 bounds
        const urlOnly = addRules.filter(function(r) { return !r.condition.regexFilter; });
        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: removeRuleIds,
          addRules: urlOnly
        });
      }
    } catch (_) {}
  }

  async function fetchAndSyncPolicy(force) {
    const now = Date.now();
    try {
      if (!force && chrome.storage && chrome.storage.local) {
        const st = await chrome.storage.local.get([STORAGE_KEY_SYNC_AT]);
        if (st && st[STORAGE_KEY_SYNC_AT] && (now - st[STORAGE_KEY_SYNC_AT]) < 15000) {
          return;
        }
      }
      const resp = await fetch(DAEMON_API + '/api/v1/shield-policy', { cache: 'no-store' });
      if (!resp.ok) return;
      const rawPolicy = await resp.json();
      if (!rawPolicy || typeof rawPolicy !== 'object') return;
      const policy = normalizePolicy(rawPolicy);
      if (chrome.storage && chrome.storage.local) {
        const obj = {};
        obj[STORAGE_KEY_POLICY] = policy;
        obj[STORAGE_KEY_SYNC_AT] = now;
        await chrome.storage.local.set(obj);
      }
      await syncCustomDnrRules(policy);
      pushPolicyToSocialTabs(policy);
    } catch (_) {}
  }

  function normalizePolicy(raw) {
    const p = raw || {};
    return Object.assign({}, p, {
      url_rules: Array.isArray(p.url_rules) ? p.url_rules : (Array.isArray(p.urlRules) ? p.urlRules : []),
      keyword_rules: Array.isArray(p.keyword_rules) ? p.keyword_rules : (Array.isArray(p.keywordRules) ? p.keywordRules : []),
      whitelist_rules: Array.isArray(p.whitelist_rules) ? p.whitelist_rules : (Array.isArray(p.whitelistRules) ? p.whitelistRules : []),
      block_youtube_shorts: Boolean(p.block_youtube_shorts ?? p.youtube_shorts ?? p.blockYoutubeShorts ?? p.youtubeShorts),
      block_facebook_reels: Boolean(p.block_facebook_reels ?? p.facebook_reels ?? p.blockFacebookReels ?? p.facebookReels),
      block_facebook_watch: Boolean(p.block_facebook_watch ?? p.facebook_watch ?? p.blockFacebookWatch ?? p.facebookWatch),
      block_instagram_reels: Boolean(p.block_instagram_reels ?? p.instagram_reels ?? p.blockInstagramReels ?? p.instagramReels),
      block_instagram_explore: Boolean(p.block_instagram_explore ?? p.instagram_explore ?? p.blockInstagramExplore ?? p.instagramExplore),
    });
  }

  function pushPolicyToSocialTabs(policy) {
    if (!chrome.tabs || !chrome.tabs.query || !chrome.tabs.sendMessage) return;
    try {
      chrome.tabs.query({
        url: [
          '*://*.youtube.com/*',
          '*://*.instagram.com/*',
          '*://instagram.com/*',
          '*://*.facebook.com/*',
          '*://facebook.com/*'
        ]
      }, function(tabs) {
        if (chrome.runtime.lastError || !Array.isArray(tabs)) return;
        for (let i = 0; i < tabs.length; i++) {
          const t = tabs[i];
          if (t && typeof t.id === 'number' && t.id >= 0) {
            chrome.tabs.sendMessage(t.id, {
              type: 'BLOCKER_POLICY_UPDATED',
              policy: policy
            }, function() { void chrome.runtime.lastError; });
          }
        }
      });
    } catch (_) {}
  }

  async function reportBlockEvent(msg) {
    try {
      await fetch(DAEMON_API + '/api/v1/block-event', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: String(msg.kind || 'browser_shield'),
          target: String(msg.target || ''),
          rule: msg.rule ? String(msg.rule) : null
        })
      });
    } catch (_) {}
  }

  function ensureAlarm() {
    if (chrome.alarms && chrome.alarms.create) {
      chrome.alarms.create(SYNC_ALARM_NAME, { periodInMinutes: 1 });
    }
  }

  if (chrome.alarms && chrome.alarms.onAlarm) {
    chrome.alarms.onAlarm.addListener(function(alarm) {
      if (alarm && alarm.name === SYNC_ALARM_NAME) {
        scanRedditCookies();
        fetchAndSyncPolicy(true);
      }
    });
  }

  if (chrome.webNavigation) {
    if (chrome.webNavigation.onCommitted) {
      chrome.webNavigation.onCommitted.addListener(function(details) {
        if (details && details.frameId === 0) {
          fetchAndSyncPolicy(false);
        }
      });
    }
    if (chrome.webNavigation.onHistoryStateUpdated) {
      chrome.webNavigation.onHistoryStateUpdated.addListener(function(details) {
        if (details && details.frameId === 0 && details.tabId >= 0) {
          fetchAndSyncPolicy(false);
          try {
            chrome.tabs.sendMessage(details.tabId, {
              type: 'BLOCKER_URL_UPDATED',
              url: details.url
            }, function() { void chrome.runtime.lastError; });
          } catch (_) {}
        }
      });
    }
  }

  if (chrome.tabs && chrome.tabs.onUpdated) {
    chrome.tabs.onUpdated.addListener(function(tabId, changeInfo) {
      if (tabId >= 0 && changeInfo && changeInfo.url) {
        if (/^https?:\/\/([^/]+\.)?(facebook|instagram|youtube)\.com\//i.test(changeInfo.url)) {
          fetchAndSyncPolicy(false);
          try {
            chrome.tabs.sendMessage(tabId, {
              type: 'BLOCKER_URL_UPDATED',
              url: changeInfo.url
            }, function() { void chrome.runtime.lastError; });
          } catch (_) {}
        }
      }
    });
  }

  if (chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener(function(msg, _sender, sendResponse) {
      if (!msg || typeof msg !== 'object') return false;
      if (msg.type === 'BLOCKER_REPORT_EVENT') {
        reportBlockEvent(msg);
        sendResponse({ ok: true });
        return false;
      }
      if (msg.type === 'BLOCKER_FORCE_SYNC') {
        fetchAndSyncPolicy(true).then(function() { sendResponse({ ok: true }); });
        return true;
      }
      return false;
    });
  }

  chrome.runtime.onInstalled.addListener(function() {
    ensureAlarm();
    scanRedditCookies();
    syncDynamicRules();
    fetchAndSyncPolicy(true);
  });

  chrome.runtime.onStartup.addListener(function() {
    ensureAlarm();
    scanRedditCookies();
    syncDynamicRules();
    fetchAndSyncPolicy(true);
  });

  ensureAlarm();
  scanRedditCookies();
  syncDynamicRules();
  fetchAndSyncPolicy(true);
})();
