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

  // Initial enforcement on extension startup and install
  chrome.runtime.onInstalled.addListener(function() {
    scanRedditCookies();
    syncDynamicRules();
  });

  chrome.runtime.onStartup.addListener(function() {
    scanRedditCookies();
    syncDynamicRules();
  });

  // Periodic safety sweep
  setInterval(scanRedditCookies, 30000);
  scanRedditCookies();
  syncDynamicRules();
})();
