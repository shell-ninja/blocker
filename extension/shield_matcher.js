// shield_matcher.js - Pure deterministic URL, keyword, whitelist, and short-form matcher.
// Shared between MV3 content scripts and Node.js unit verification tests.
(function (root) {
  'use strict';
  if (root.__BlockerMatcher && typeof module === 'undefined') return;

  const SEARCH_QUERY_KEYS = [
    'q', 'oq', 'p', 'query', 'search_query', 'search',
    'keyword', 'keywords', 'kw', 'k', 'wd', 'text', 'tag', 'tags'
  ];

  function globMatch(pattern, text) {
    const p = String(pattern || '');
    const s = String(text || '');
    let pi = 0, si = 0, starIdx = -1, matchIdx = 0;
    while (si < s.length) {
      if (pi < p.length && (p[pi] === '?' || p[pi] === s[si])) {
        pi++;
        si++;
      } else if (pi < p.length && p[pi] === '*') {
        starIdx = pi;
        matchIdx = si;
        pi++;
      } else if (starIdx !== -1) {
        pi = starIdx + 1;
        matchIdx++;
        si = matchIdx;
      } else {
        return false;
      }
    }
    while (pi < p.length && p[pi] === '*') pi++;
    return pi === p.length;
  }

  function safeDecode(s) {
    try {
      return decodeURIComponent(String(s || '').replace(/\+/g, ' '));
    } catch (_) {
      return String(s || '');
    }
  }

  function parseUrlParts(rawUrl) {
    const lower = String(rawUrl || '').trim().toLowerCase();
    try {
      const normalized = /^[a-z]+:\/\//.test(lower) ? lower : 'https://' + lower;
      const u = new URL(normalized);
      const host = (u.hostname || '').replace(/\.+$/, '');
      const path = u.pathname || '/';
      const search = u.search || '';
      const hash = u.hash || '';
      return {
        full: normalized,
        host: host,
        path: path,
        hostAndPath: host + path,
        search: search,
        hash: hash,
        searchParams: u.searchParams,
      };
    } catch (_) {
      return {
        full: lower,
        host: lower.split('/')[0] || '',
        path: '/',
        hostAndPath: lower,
        search: '',
        hash: '',
        searchParams: new URLSearchParams(),
      };
    }
  }

  function hostMatches(host, patHost) {
    if (!host || !patHost) return false;
    return host === patHost || host.endsWith('.' + patHost);
  }

  function matchesUrlPattern(rawPat, parts) {
    const pat = String(rawPat || '').trim().toLowerCase();
    if (!pat) return false;
    if (pat.startsWith('=')) {
      const exact = pat.slice(1).replace(/\/+$/, '');
      const hpTrim = parts.hostAndPath.replace(/\/+$/, '');
      return parts.host === exact || hpTrim === exact;
    }
    if (pat.includes('://') || pat.includes('*') || pat.includes('?')) {
      if (pat.includes('://')) {
        return globMatch(pat, parts.full) || globMatch(pat, 'https://' + parts.hostAndPath);
      }
      if (!pat.includes('/')) {
        return globMatch(pat, parts.host) || parts.host.endsWith('.' + pat);
      }
      const noWww = parts.hostAndPath.startsWith('www.') ? parts.hostAndPath.slice(4) : parts.hostAndPath;
      return globMatch(pat, parts.hostAndPath) || globMatch(pat, noWww);
    }
    const slashIdx = pat.indexOf('/');
    if (slashIdx !== -1) {
      const patHost = pat.slice(0, slashIdx);
      const patPath = ('/' + pat.slice(slashIdx + 1)).replace(/\/+$/, '');
      if (!hostMatches(parts.host, patHost)) return false;
      const curTrim = parts.path.replace(/\/+$/, '');
      return curTrim === patPath || parts.path.startsWith(patPath + '/');
    }
    return hostMatches(parts.host, pat);
  }

  function extractSearchableText(parts, pageTitle) {
    const chunks = [safeDecode(parts.path)];
    if (parts.searchParams) {
      for (let i = 0; i < SEARCH_QUERY_KEYS.length; i++) {
        const val = parts.searchParams.get(SEARCH_QUERY_KEYS[i]);
        if (val) chunks.push(safeDecode(val));
      }
    }
    if (parts.hash && parts.hash.length > 1) {
      const hp = new URLSearchParams(parts.hash.slice(1));
      for (let i = 0; i < SEARCH_QUERY_KEYS.length; i++) {
        const val = hp.get(SEARCH_QUERY_KEYS[i]);
        if (val) chunks.push(safeDecode(val));
      }
    }
    if (pageTitle) chunks.push(String(pageTitle));
    return chunks.join(' ').toLowerCase();
  }

  function isAlnum(ch) {
    const c = ch.charCodeAt(0);
    return (c >= 48 && c <= 57) || (c >= 97 && c <= 122);
  }

  function isInstagramHost(host) {
    const h = String(host || '').toLowerCase();
    return h === 'instagram.com' || h.endsWith('.instagram.com');
  }

  function isInstagramSearchOrSlugRoute(parts) {
    const p = String((parts && parts.path) || '/').toLowerCase();
    if (p === '/explore/search/keyword' || p.startsWith('/explore/search/') || p.startsWith('/explore/tags/')) {
      return true;
    }
    if (/^\/[a-z0-9._]+\/?$/.test(p)) {
      return !/^\/(p|reel|reels|stories|direct|accounts|explore|api|about|legal|developer)\/?$/.test(p);
    }
    return false;
  }

  // Whole-word match + compound-token substring match on Instagram handles/hashtags/searches
  // (short < 4 char keywords stay whole-word only to avoid false positives).
  function instagramKeywordMatch(haystack, rawKeyword) {
    const kw = String(rawKeyword || '').replace(/^kw:/i, '').trim().toLowerCase();
    if (!kw) return false;
    if (wholeWordMatch(haystack, kw)) return true;
    if (kw.length >= 4 && String(haystack || '').toLowerCase().includes(kw)) return true;
    return false;
  }

  // Strict whole-word boundary matching (prevents substring false positives)
  function wholeWordMatch(haystack, rawKeyword) {
    const kw = String(rawKeyword || '').replace(/^kw:/i, '').trim().toLowerCase();
    if (!kw) return false;
    const hay = String(haystack || '').toLowerCase();
    let from = 0;
    while (true) {
      const idx = hay.indexOf(kw, from);
      if (idx === -1) return false;
      const leftOk = idx === 0 || !isAlnum(hay[idx - 1]);
      const rightIdx = idx + kw.length;
      const rightOk = rightIdx >= hay.length || !isAlnum(hay[rightIdx]);
      if (leftOk && rightOk) return true;
      from = idx + 1;
    }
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

  function matchShortForm(parts, rawPolicy) {
    const policy = normalizePolicy(rawPolicy);
    const h = parts.host;
    const p = parts.path;

    if (policy.block_youtube_shorts && (h === 'youtube.com' || h.endsWith('.youtube.com'))) {
      if (p === '/shorts' || p.startsWith('/shorts/')) {
        return {
          blocked: true,
          kind: 'youtube_shorts',
          reason: 'YouTube Shorts Blocked',
          rule: 'block_youtube_shorts',
          safeExitUrl: 'https://www.youtube.com/',
        };
      }
    }

    if (h === 'instagram.com' || h.endsWith('.instagram.com')) {
      if (policy && policy.block_instagram_reels && (p === '/reels' || p.startsWith('/reels/') || p === '/reel' || p.startsWith('/reel/'))) {
        return {
          blocked: true,
          kind: 'instagram_reels',
          reason: 'Instagram Reels Blocked',
          rule: 'block_instagram_reels',
          safeExitUrl: 'https://www.instagram.com/',
        };
      }
      if (policy && policy.block_instagram_explore && (p === '/explore' || p.startsWith('/explore/') || p.startsWith('/api/v1/discover'))) {
        return {
          blocked: true,
          kind: 'instagram_explore',
          reason: 'Instagram Explore Blocked',
          rule: 'block_instagram_explore',
          safeExitUrl: 'https://www.instagram.com/',
        };
      }
    }

    if (h === 'facebook.com' || h.endsWith('.facebook.com')) {
      if (policy.block_facebook_reels && (p === '/reels' || p.startsWith('/reels/') || p === '/reel' || p.startsWith('/reel/') || p === '/watch/reels' || p.startsWith('/watch/reels/'))) {
        return {
          blocked: true,
          kind: 'facebook_reels',
          reason: 'Facebook Reels Blocked',
          rule: 'block_facebook_reels',
          safeExitUrl: 'https://www.facebook.com/',
        };
      }
      if (policy.block_facebook_watch && (p === '/watch' || p.startsWith('/watch/'))) {
        return {
          blocked: true,
          kind: 'facebook_watch',
          reason: 'Facebook Watch Blocked',
          rule: 'block_facebook_watch',
          safeExitUrl: 'https://www.facebook.com/',
        };
      }
    }

    return null;
  }

  function evaluate(rawUrl, policy, pageTitle) {
    const pol = normalizePolicy(policy);
    const parts = parseUrlParts(rawUrl);
    const searchText = extractSearchableText(parts, pageTitle);
    const wlList = Array.isArray(pol.whitelist_rules) ? pol.whitelist_rules : [];
    const urlList = Array.isArray(pol.url_rules) ? pol.url_rules : [];
    const kwList = Array.isArray(pol.keyword_rules) ? pol.keyword_rules : [];

    // 1. Whitelist rules always take precedence
    for (let i = 0; i < wlList.length; i++) {
      const w = String(wlList[i] || '').trim().toLowerCase();
      if (!w) continue;
      const body = w.startsWith('!') ? w.slice(1) : w;
      if (body.startsWith('kw:')) {
        if (wholeWordMatch(searchText, body.slice(3))) {
          return { blocked: false, whitelisted: true, kind: 'allowed', reason: 'Whitelisted', rule: w };
        }
      } else if (matchesUrlPattern(body, parts)) {
        return { blocked: false, whitelisted: true, kind: 'allowed', reason: 'Whitelisted', rule: w };
      }
    }

    // Check inline ! rules inside url_rules/keyword_rules just in case
    for (let i = 0; i < urlList.length; i++) {
      const r = String(urlList[i] || '').trim().toLowerCase();
      if (r.startsWith('!') && matchesUrlPattern(r.slice(1), parts)) {
        return { blocked: false, whitelisted: true, kind: 'allowed', reason: 'Whitelisted', rule: r };
      }
    }
    for (let i = 0; i < kwList.length; i++) {
      const k = String(kwList[i] || '').trim().toLowerCase();
      if (k.startsWith('!') && wholeWordMatch(searchText, k.slice(1))) {
        return { blocked: false, whitelisted: true, kind: 'allowed', reason: 'Whitelisted', rule: k };
      }
    }

    // 2. Short-form & Explore
    const sf = matchShortForm(parts, pol);
    if (sf) return sf;

    // 3. Explicit URL rules
    for (let i = 0; i < urlList.length; i++) {
      const r = String(urlList[i] || '').trim().toLowerCase();
      if (!r || r.startsWith('!')) continue;
      if (matchesUrlPattern(r, parts)) {
        return {
          blocked: true,
          kind: 'url_rule',
          reason: 'URL Blocked',
          rule: r,
          safeExitUrl: null,
        };
      }
    }

    const onIgSearchOrSlug = isInstagramHost(parts.host) && isInstagramSearchOrSlugRoute(parts);

    // 4. Keyword rules (compound-aware on Instagram search/tag/profile routes)
    for (let i = 0; i < kwList.length; i++) {
      const raw = String(kwList[i] || '').trim().toLowerCase();
      if (!raw || raw.startsWith('!')) continue;
      const hit = onIgSearchOrSlug
        ? instagramKeywordMatch(searchText, raw)
        : wholeWordMatch(searchText, raw);
      if (hit) {
        return {
          blocked: true,
          kind: 'keyword_rule',
          reason: 'Keyword Blocked',
          rule: raw,
          safeExitUrl: isInstagramHost(parts.host) ? 'https://www.instagram.com/' : null,
        };
      }
    }

    return { blocked: false, kind: 'allowed', reason: 'allowed', rule: null, safeExitUrl: null };
  }

  function evaluateSearchText(text, policy) {
    const pol = policy || {};
    const wlList = Array.isArray(pol.whitelist_rules) ? pol.whitelist_rules : [];
    const kwList = Array.isArray(pol.keyword_rules) ? pol.keyword_rules : [];
    const hay = String(text || '').toLowerCase();

    for (let i = 0; i < wlList.length; i++) {
      const w = String(wlList[i] || '').trim().toLowerCase();
      const body = w.startsWith('!') ? w.slice(1) : w;
      if (body.startsWith('kw:') && wholeWordMatch(hay, body.slice(3))) {
        return { blocked: false, whitelisted: true, kind: 'allowed', reason: 'Whitelisted', rule: w };
      }
    }
    for (let i = 0; i < kwList.length; i++) {
      const raw = String(kwList[i] || '').trim().toLowerCase();
      if (!raw || raw.startsWith('!')) continue;
      if (wholeWordMatch(hay, raw)) {
        return { blocked: true, kind: 'keyword_rule', reason: 'Keyword Blocked', rule: raw, safeExitUrl: null };
      }
    }
    return { blocked: false, kind: 'allowed', reason: 'allowed', rule: null, safeExitUrl: null };
  }

  function evaluateInstagramSearch(inputText, policy) {
    const pol = normalizePolicy(policy);
    const wlList = Array.isArray(pol.whitelist_rules) ? pol.whitelist_rules : [];
    const kwList = Array.isArray(pol.keyword_rules) ? pol.keyword_rules : [];
    const hay = String(inputText || '').trim().toLowerCase();
    if (!hay) {
      return { blocked: false, kind: 'allowed', reason: 'allowed', rule: null, safeExitUrl: null };
    }

    for (let i = 0; i < wlList.length; i++) {
      const w = String(wlList[i] || '').trim().toLowerCase();
      const body = w.startsWith('!') ? w.slice(1) : w;
      if (body.startsWith('kw:') && wholeWordMatch(hay, body.slice(3))) {
        return { blocked: false, whitelisted: true, kind: 'allowed', reason: 'Whitelisted', rule: w };
      }
    }
    for (let i = 0; i < kwList.length; i++) {
      const k = String(kwList[i] || '').trim().toLowerCase();
      if (k.startsWith('!') && wholeWordMatch(hay, k.slice(1))) {
        return { blocked: false, whitelisted: true, kind: 'allowed', reason: 'Whitelisted', rule: k };
      }
    }
    for (let i = 0; i < kwList.length; i++) {
      const raw = String(kwList[i] || '').trim().toLowerCase();
      if (!raw || raw.startsWith('!')) continue;
      if (instagramKeywordMatch(hay, raw)) {
        return {
          blocked: true,
          kind: 'keyword_rule',
          reason: 'Keyword Blocked',
          rule: raw,
          safeExitUrl: 'https://www.instagram.com/',
        };
      }
    }
    return { blocked: false, kind: 'allowed', reason: 'allowed', rule: null, safeExitUrl: null };
  }

  const api = {
    normalizePolicy: normalizePolicy,
    globMatch: globMatch,
    parseUrlParts: parseUrlParts,
    matchesUrlPattern: matchesUrlPattern,
    wholeWordMatch: wholeWordMatch,
    instagramKeywordMatch: instagramKeywordMatch,
    extractSearchableText: extractSearchableText,
    matchShortForm: matchShortForm,
    evaluate: evaluate,
    evaluateSearchText: evaluateSearchText,
    evaluateInstagramSearch: evaluateInstagramSearch,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  root.__BlockerMatcher = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
