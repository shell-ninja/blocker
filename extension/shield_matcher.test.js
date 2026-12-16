const assert = require('assert');
const fs = require('fs');
const path = require('path');
const matcher = require('./shield_matcher.js');

function test(name, fn) {
  try {
    fn();
    console.log('ok - ' + name);
  } catch (err) {
    console.error('FAIL - ' + name);
    throw err;
  }
}

const policy = {
  url_rules: ['reddit.com/r/nsfw', '*://*.site.com/adult/*', '=exact.org/locked'],
  keyword_rules: ['kw:gamble', 'kw:slot'],
  whitelist_rules: ['!kw:analytics', '!reddit.com/r/nsfw/about'],
  block_youtube_shorts: true,
  block_facebook_reels: true,
  block_instagram_reels: true,
  block_instagram_explore: true,
};

test('YouTube Shorts blocks /shorts routes but preserves watch & channels', () => {
  const s1 = matcher.evaluate('https://www.youtube.com/shorts/abc123XYZ', policy);
  assert.strictEqual(s1.blocked, true);
  assert.strictEqual(s1.kind, 'youtube_shorts');
  assert.strictEqual(s1.safeExitUrl, 'https://www.youtube.com/');

  const s2 = matcher.evaluate('https://m.youtube.com/shorts', policy);
  assert.strictEqual(s2.blocked, true);

  const okWatch = matcher.evaluate('https://www.youtube.com/watch?v=dQw4w9WgXcQ', policy);
  assert.strictEqual(okWatch.blocked, false);

  const okChan = matcher.evaluate('https://www.youtube.com/@rustlang/videos', policy);
  assert.strictEqual(okChan.blocked, false);
});

test('Instagram Reels & Explore block targets without breaking profiles or posts', () => {
  const r1 = matcher.evaluate('https://www.instagram.com/reels/', policy);
  assert.strictEqual(r1.blocked, true);
  assert.strictEqual(r1.kind, 'instagram_reels');
  assert.strictEqual(r1.safeExitUrl, 'https://www.instagram.com/');

  const r2 = matcher.evaluate('https://www.instagram.com/reel/Cy1234/', policy);
  assert.strictEqual(r2.blocked, true);
  assert.strictEqual(r2.kind, 'instagram_reels');

  const ex = matcher.evaluate('https://www.instagram.com/explore/', policy);
  assert.strictEqual(ex.blocked, true);
  assert.strictEqual(ex.kind, 'instagram_explore');

  const okProfile = matcher.evaluate('https://www.instagram.com/nasa/', policy);
  assert.strictEqual(okProfile.blocked, false);
  const okPost = matcher.evaluate('https://www.instagram.com/p/C98765/', policy);
  assert.strictEqual(okPost.blocked, false);
});

test('Facebook Reels blocks /reel/*, /reels, and /watch/reels/* without breaking Groups or normal Watch', () => {
  const f1 = matcher.evaluate('https://www.facebook.com/reel/1234567890', policy);
  assert.strictEqual(f1.blocked, true);
  assert.strictEqual(f1.kind, 'facebook_reels');
  assert.strictEqual(f1.safeExitUrl, 'https://www.facebook.com/');

  const f2 = matcher.evaluate('https://m.facebook.com/watch/reels/999', policy);
  assert.strictEqual(f2.blocked, true);

  const okGroup = matcher.evaluate('https://www.facebook.com/groups/programming', policy);
  assert.strictEqual(okGroup.blocked, false);
  const okWatch = matcher.evaluate('https://www.facebook.com/watch?v=12345', policy);
  assert.strictEqual(okWatch.blocked, false);
});

test('URL pattern rules match path prefixes, scheme globs, and exact rules', () => {
  assert.strictEqual(matcher.evaluate('https://www.reddit.com/r/nsfw/hot', policy).blocked, true);
  assert.strictEqual(matcher.evaluate('https://www.reddit.com/r/rust', policy).blocked, false);
  assert.strictEqual(matcher.evaluate('https://img.site.com/adult/index.html', policy).blocked, true);
  assert.strictEqual(matcher.evaluate('https://exact.org/locked', policy).blocked, true);
  assert.strictEqual(matcher.evaluate('https://exact.org/open', policy).blocked, false);
});

test('Whole-word keyword matching avoids substring false positives & respects whitelists', () => {
  const hitSearch = matcher.evaluate('https://www.google.com/search?q=best+gamble+site', policy);
  assert.strictEqual(hitSearch.blocked, true);
  assert.strictEqual(hitSearch.kind, 'keyword_rule');

  const hitTitle = matcher.evaluate('https://example.org/post', policy, 'Top Slot Machine Guide');
  assert.strictEqual(hitTitle.blocked, true);

  // Substrings inside normal words MUST NOT trigger false positives
  const safeSub1 = matcher.evaluate('https://www.google.com/search?q=usb+slot+expansion+slots', policy);
  // "slot" is a whole word here so it matches; whereas "sloth" / "slottery" / "gamblers" must NOT!
  assert.strictEqual(safeSub1.blocked, true);
  const safeSub2 = matcher.evaluate('https://www.google.com/search?q=three-toed+sloth+habitat', policy);
  assert.strictEqual(safeSub2.blocked, false);
  const safeSub3 = matcher.evaluate('https://www.google.com/search?q=gamblers+theorem', policy);
  assert.strictEqual(safeSub3.blocked, false);

  // Whitelist priority overrides URL & keyword blocks
  const wlUrl = matcher.evaluate('https://www.reddit.com/r/nsfw/about', policy);
  assert.strictEqual(wlUrl.blocked, false);
  assert.strictEqual(wlUrl.whitelisted, true);

  const wlKw = matcher.evaluate('https://www.google.com/search?q=analytics+gamble', policy);
  assert.strictEqual(wlKw.blocked, false);
  assert.strictEqual(wlKw.whitelisted, true);
});

test('Zero youtu.be redirect URLs remain in extension scripts', () => {
  const files = fs.readdirSync(__dirname).filter((f) => f !== 'shield_matcher.test.js' && (f.endsWith('.js') || f.endsWith('.html') || f.endsWith('.json')));
  for (const f of files) {
    const body = fs.readFileSync(path.join(__dirname, f), 'utf8');
    assert.ok(!body.includes('youtu.be/'), 'Unexpected youtu.be link in ' + f);
  }
});

test('Instagram search, tags, and compound usernames match blocked keywords & redirect home', () => {
  const igPolicy = {
    url_rules: [],
    keyword_rules: ['kw:busty', 'kw:sex', 'kw:gamble'],
    whitelist_rules: ['!kw:essex'],
    block_instagram_reels: false,
    block_instagram_explore: false,
  };

  // Search drawer input: exact and compound handles/hashtags
  assert.strictEqual(matcher.evaluateInstagramSearch('bustygirl', igPolicy).blocked, true);
  assert.strictEqual(matcher.evaluateInstagramSearch('#busty_pics', igPolicy).blocked, true);
  assert.strictEqual(matcher.evaluateInstagramSearch('', igPolicy).blocked, false);

  // Short (< 4 chars) keyword keeps whole-word safeguard on compound words
  assert.strictEqual(matcher.evaluateInstagramSearch('essex_news', igPolicy).blocked, false);

  // URL / SPA routes: /explore/search/keyword/, /explore/tags/, and /<username>/
  const qHit = matcher.evaluate('https://www.instagram.com/explore/search/keyword/?q=bustygirl', igPolicy);
  assert.strictEqual(qHit.blocked, true);
  assert.strictEqual(qHit.safeExitUrl, 'https://www.instagram.com/');

  const tagHit = matcher.evaluate('https://www.instagram.com/explore/tags/busty_pics/', igPolicy);
  assert.strictEqual(tagHit.blocked, true);
  assert.strictEqual(tagHit.safeExitUrl, 'https://www.instagram.com/');

  const profHit = matcher.evaluate('https://www.instagram.com/bustygirl/', igPolicy);
  assert.strictEqual(profHit.blocked, true);
  assert.strictEqual(profHit.safeExitUrl, 'https://www.instagram.com/');

  const safeProf = matcher.evaluate('https://www.instagram.com/rustlang/', igPolicy);
  assert.strictEqual(safeProf.blocked, false);
});
