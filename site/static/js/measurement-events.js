// cilock.dev measurement events, in the cross-site taxonomy shared with
// testifysec.com and pushgate.dev (docs/design/pushgate-funnel-telemetry.md).
//
// docusaurus.config.js loads this file only after the visitor picks "Allow
// measurement" (ts_measurement=granted, no GPC or DNT), so nothing here runs
// before consent. Every event goes to window.dataLayer as {event, ...params}.
// Params are ids, enums and buckets only: never input values, search text,
// copied text or free-form strings. The install and download responses are
// never touched; only clicks on links to them are counted.
(function () {
  if (window.cilockEvents) return;
  var dataLayer = (window.dataLayer = window.dataLayer || []);
  function push(event, params) {
    var entry = { event: event };
    for (var k in params) entry[k] = params[k];
    dataLayer.push(entry);
  }

  function visitorOS() {
    var ua = (navigator.userAgent || '').toLowerCase();
    if (ua.indexOf('windows') >= 0) return 'windows';
    if (ua.indexOf('android') >= 0 || ua.indexOf('iphone') >= 0 || ua.indexOf('ipad') >= 0) return 'mobile';
    if (ua.indexOf('mac os') >= 0 || ua.indexOf('macintosh') >= 0) return 'macos';
    if (ua.indexOf('linux') >= 0) return 'linux';
    return 'other';
  }

  // The install command a code block holds, as a channel enum, or '' when the
  // block is not an install command.
  function installChannel(text) {
    if (/cilock\.dev\/install\.sh/.test(text)) return 'install_sh';
    if (/install\.ps1/.test(text)) return 'install_ps1';
    if (/brew install[^\n]*cilock/.test(text)) return 'brew';
    if (/go install[^\n]*cilock/.test(text)) return 'go_install';
    if (/docker (run|pull)[^\n]*cilock/.test(text)) return 'docker';
    if (/uses:\s*aflock-ai\/cilock-action/.test(text)) return 'github_action';
    if (/cilock\.dev\/dl\//.test(text)) return 'download';
    return '';
  }

  // A download link's os and arch, from the release file name
  // cilock-<version>-<os>-<arch>.<ext>; install.sh serves every platform.
  var OSES = { linux: 1, darwin: 1, windows: 1, freebsd: 1 };
  var ARCHES = { amd64: 1, arm64: 1, '386': 1, arm: 1, armv7: 1 };
  function installTarget(url) {
    if (url.pathname === '/install.sh') return { os: 'any', arch: 'any' };
    var m = /^\/dl\/[^/]+\/cilock-[^/]*-([a-z0-9]+)-([a-z0-9]+)\.(?:tar\.gz|zip)$/.exec(url.pathname);
    if (m && OSES[m[1]] && ARCHES[m[2]]) return { os: m[1], arch: m[2] };
    if (url.pathname.indexOf('/dl/') === 0) return { os: 'other', arch: 'other' };
    return null;
  }

  function outboundTarget(url) {
    var host = url.hostname.replace(/^www\./, '');
    if (host === 'github.com') return 'github';
    if (host === 'testifysec.com') return url.pathname.indexOf('/docs') === 0 ? 'docs' : 'testifysec';
    return '';
  }

  // The same-origin path of a link, cut to its first two segments, so a
  // query string or fragment never rides along.
  function shortPath(url) {
    var parts = url.pathname.split('/').filter(Boolean).slice(0, 2);
    return '/' + parts.join('/') + (parts.length ? '/' : '');
  }

  function ctaLocation(el) {
    if (el.closest('.navbar-sidebar')) return 'menu';
    if (el.closest('.navbar')) return 'header';
    if (el.closest('[class*="hero"]')) return 'hero';
    if (el.closest('footer')) return 'closing';
    return '';
  }

  function onClick(ev) {
    var el = ev.target && ev.target.closest ? ev.target : null;
    if (!el) return;
    rage(el);
    var a = el.closest('a[href]');
    if (a) {
      var url;
      try { url = new URL(a.getAttribute('href'), location.href); } catch (e) { return; }
      if (url.protocol !== 'https:' && url.protocol !== 'http:') return;
      var own = url.hostname === location.hostname;
      var target = own ? installTarget(url) : null;
      if (target) { push('install_click', target); return; }
      if (own && url.pathname.indexOf('/docs') === 0) push('docs_open', { target: shortPath(url) });
      else if (!own) {
        var out = outboundTarget(url);
        if (out === 'docs') push('docs_open', { target: 'testifysec' });
        if (out) push('outbound_click', { target: out });
      }
      if (/(^|\s)button(\s|$|--)/.test(a.className || '')) {
        var where = ctaLocation(a);
        if (where) push('cta_click', { cta: own ? shortPath(url) : (outboundTarget(url) || 'external'), location: where });
      } else if (own && a.closest('.navbar, .navbar-sidebar, .menu')) {
        push('nav_click', { target: shortPath(url) });
      }
      return;
    }
    // Docusaurus code blocks (copyButton) and the download page's own
    // command boxes (copyBtn, a sibling of the pre).
    var btn = el.closest('[class*="copyButton"], [class*="copyBtn"], button[aria-label*="opy"]');
    if (btn) copied(btn.closest('div[class*="codeBlock"], .theme-code-block') || btn.parentElement);
  }

  // A copy of a code block: install_command_copy for an install command,
  // code_copy otherwise. Only the block's language class is reported.
  var lastCopy = 0;
  function copied(block) {
    var code = block && block.querySelector ? block.querySelector('code') : null;
    if (!code) return;
    lastCopy = Date.now();
    var channel = installChannel(code.textContent || '');
    if (channel) { push('install_command_copy', { os: visitorOS(), channel: channel }); return; }
    var lang = /language-([a-z0-9]+)/.exec(String(block.className || '') + ' ' + String(code.className || ''));
    push('code_copy', { block: lang ? lang[1] : 'other' });
  }
  // A command selected and copied by hand. Only the channel is reported, and
  // a copy a button just made is not counted twice.
  function onCopy() {
    if (Date.now() - lastCopy < 1000) return;
    var channel = installChannel(String((window.getSelection && window.getSelection()) || ''));
    if (channel) push('install_command_copy', { os: visitorOS(), channel: channel });
  }

  var clicks = [];
  function rage(el) {
    var now = Date.now();
    clicks = clicks.filter(function (c) { return now - c.at < 800 && c.el === el; });
    clicks.push({ el: el, at: now });
    if (clicks.length === 3) {
      var id = el.id || (el.closest('[id]') && el.closest('[id]').id) || el.tagName.toLowerCase();
      push('rage_click', { target: String(id).slice(0, 64) });
    }
  }

  // A client-side navigation fires before Docusaurus renders the destination
  // and restores its scroll position, so scroll depth is not measured until
  // SETTLE_MS later: until then the page height and scrollY still belong to
  // the page the visitor left.
  var SETTLE_MS = 500;
  var depths, timers = [], errors, settled = false;
  function page() {
    depths = {}; errors = {}; settled = false;
    timers.forEach(clearTimeout);
    timers = [10, 30, 60, 180].map(function (s) {
      return setTimeout(function () { push('time_on_page', { bucket: s + 's' }); }, s * 1000);
    });
    timers.push(setTimeout(function () { settled = true; scrolled(); }, SETTLE_MS));
    push('page_view', { path: location.pathname });
  }
  function scrolled() {
    if (!settled) return;
    var h = document.documentElement.scrollHeight || 1;
    var pct = Math.min(100, Math.round((window.scrollY + window.innerHeight) / h * 100));
    [25, 50, 75, 100].forEach(function (p) {
      if (pct >= p && !depths[p]) { depths[p] = true; push('scroll_depth', { percent: p }); }
    });
  }
  function onError(ev) {
    var kind = (ev && ev.error && ev.error.name) || 'Error';
    if (!/^[A-Za-z]{1,40}$/.test(kind)) kind = 'Error';
    if (errors[kind]) return;
    errors[kind] = true;
    push('js_error', { kind: kind });
  }

  var lastPath = location.pathname;
  function route() { if (location.pathname !== lastPath) { lastPath = location.pathname; page(); } }
  ['pushState', 'replaceState'].forEach(function (m) {
    var o = history[m];
    history[m] = function () { var r = o.apply(this, arguments); route(); return r; };
  });
  window.addEventListener('popstate', route);
  window.addEventListener('scroll', scrolled, { passive: true });
  window.addEventListener('error', onError);
  document.addEventListener('click', onClick, true);
  document.addEventListener('copy', onCopy, true);
  window.cilockEvents = { installChannel: installChannel, installTarget: installTarget };
  page();
})();
