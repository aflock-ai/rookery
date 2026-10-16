// jade:ring local
// node --test: cilock.dev's consent-gated page scripts, run in node:vm over a
// small fake DOM. The consent script in docusaurus.config.js must load no tag,
// tracker or event script until runtime.mjs announces measurement, and
// static/js/measurement-events.js must emit the shared taxonomy with enum and
// id params only.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

// Both are read as text from the site root and declared as this suite's
// inputs in jade/internal/testrings/scope.go.
const SITE = join(dirname(fileURLToPath(import.meta.url)), '..');
const config = readFileSync(join(SITE, 'docusaurus.config.js'), 'utf8');
const events = readFileSync(join(SITE, 'static', 'js', 'measurement-events.js'), 'utf8');

// The consent IIFE is the second innerHTML template in the factors plugin.
const consent = [...config.matchAll(/innerHTML: `([\s\S]*?)`,/g)][1][1]
  .replace(/\$\{FACTORS_TOKEN\}/g, 'token').replace(/\$\{AW_ID\}/g, 'AW-1')
  .replace(/\\\\/g, '\\');

function el(tag, props = {}) {
  const node = {
    tagName: tag.toUpperCase(), id: '', className: '', textContent: '', parentElement: null, attrs: {}, children: [],
    getAttribute(name) { return this.attrs[name] ?? null; },
    appendChild(c) { this.children.push(c); c.parentElement = this; return c; },
    querySelector(sel) { return find(this, (n) => n.tagName.toLowerCase() === sel); },
    closest(sel) {
      for (let n = this; n; n = n.parentElement) if (matches(n, sel)) return n;
      return null;
    },
    ...props,
  };
  return node;
}
function find(root, pred) {
  for (const c of root.children) { if (pred(c)) return c; const d = find(c, pred); if (d) return d; }
  return null;
}
// Enough of a selector engine for the selectors these scripts use.
function matches(n, sel) {
  return sel.split(',').map((s) => s.trim()).some((s) => {
    if (s === 'a[href]') return n.tagName === 'A' && 'href' in n.attrs;
    if (s === '[id]') return !!n.id;
    let m = /^\[class\*="([^"]+)"\]$/.exec(s) || /^div\[class\*="([^"]+)"\]$/.exec(s);
    if (m) return (s.startsWith('div') ? n.tagName === 'DIV' : true) && String(n.className).includes(m[1]);
    if ((m = /^button\[aria-label\*="([^"]+)"\]$/.exec(s))) return n.tagName === 'BUTTON' && String(n.attrs['aria-label'] || '').includes(m[1]);
    if (s.startsWith('.')) return String(n.className).split(/\s+/).includes(s.slice(1));
    return n.tagName.toLowerCase() === s;
  });
}

function browser({ cookie = '', gpc = false, ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)' } = {}) {
  const listeners = {};
  const on = (target) => (name, fn) => { (listeners[target + name] ||= []).push(fn); };
  const loaded = [], timers = [];
  const head = el('head', { appendChild(c) { loaded.push(c.src); return c; } });
  const body = el('body', { scrollHeight: 4000 });
  const ctx = {
    dataLayer: [],
    navigator: { userAgent: ua, globalPrivacyControl: gpc, sendBeacon: () => true },
    location: { href: 'https://cilock.dev/download/', hostname: 'cilock.dev', pathname: '/download/', search: '' },
    history: { pushState() {}, replaceState() {} },
    document: {
      cookie, head, body, documentElement: { scrollHeight: 4000 },
      createElement: (t) => el(t), addEventListener: on('document:'), visibilityState: 'visible',
    },
    URL, URLSearchParams, Date, Math, String, JSON,
    setTimeout: (fn, ms) => timers.push({ fn, ms, live: true }),
    clearTimeout: (id) => { if (timers[id - 1]) timers[id - 1].live = false; },
    CustomEvent: function () {}, scrollY: 0, innerHeight: 800, innerWidth: 1200,
    performance: { now: () => 0 },
  };
  ctx.window = ctx;
  ctx.addEventListener = on('window:');
  ctx.dispatchEvent = () => {};
  ctx.gtag = (...a) => ctx.dataLayer.push(a);
  vm.createContext(ctx);
  const fire = (name, ev) => (listeners[name] || []).forEach((fn) => fn(ev));
  // Runs every live timer due within ms, once.
  const elapse = (ms) => timers.forEach((t) => { if (t.live && t.ms <= ms) { t.live = false; t.fn(); } });
  return { ctx, loaded, body, fire, elapse };
}

const pushed = (ctx) => JSON.parse(JSON.stringify(ctx.dataLayer.filter((e) => e && typeof e.event === 'string')));

for (const [label, opts] of [
  ['no choice', {}],
  ['a decline', { cookie: 'ts_measurement=denied' }],
  ['the old auto-grant cookie', { cookie: 'cl_consent=granted' }],
  ['a grant under GPC', { cookie: 'ts_measurement=granted', gpc: true }],
]) {
  test(`with ${label} and no decision from the runtime, the consent script loads no tag, tracker or event script`, () => {
    const b = browser(opts);
    vm.runInContext(consent, b.ctx);
    assert.deepEqual(b.loaded, []);
    assert.deepEqual(b.body.children.map((c) => c.src), []);
  });
}

test('the runtime\'s decision loads the event script once, and a decline loads nothing', () => {
  const declined = browser({ cookie: 'ts_measurement=granted' });
  vm.runInContext(consent, declined.ctx);
  declined.fire('window:testify:measurement-choice', { detail: { granted: false } });
  assert.deepEqual(declined.loaded, [], 'the cookie alone starts nothing: runtime.mjs decides');
  const later = browser();
  vm.runInContext(consent, later.ctx);
  later.fire('window:testify:measurement-choice', { detail: { granted: true } });
  assert.ok(later.loaded.includes('/js/measurement-events.js'));
  later.fire('window:testify:measurement-choice', { detail: { granted: true } });
  assert.equal(later.loaded.filter((s) => s === '/js/measurement-events.js').length, 1);
});

function started(opts) {
  const b = browser(opts);
  vm.runInContext(events, b.ctx);
  return b;
}
function click(b, target) { b.fire('document:click', { target }); }
function link(href, props = {}) { return el('a', { attrs: { href }, ...props }); }
// The download page's command box: <div><pre><code>cmd</code></pre><button class="copyBtn_x"></div>
function commandBox(cmd) {
  const box = el('div', { className: 'cmd_a' });
  const pre = box.appendChild(el('pre'));
  pre.appendChild(el('code', { textContent: cmd }));
  return box.appendChild(el('button', { className: 'copyBtn_k2' }));
}

test('the event script starts with a page_view of the path', () => {
  const b = started();
  assert.deepEqual(pushed(b.ctx)[0], { event: 'page_view', path: '/download/' });
});

test('copying an install command is install_command_copy with os and channel only', () => {
  const b = started();
  click(b, commandBox('curl -fsSL https://cilock.dev/install.sh | sh'));
  click(b, commandBox('brew install aflock-ai/tap/cilock'));
  click(b, commandBox('cilock verify --policy policy.json'));
  assert.deepEqual(pushed(b.ctx).slice(1), [
    { event: 'install_command_copy', os: 'macos', channel: 'install_sh' },
    { event: 'install_command_copy', os: 'macos', channel: 'brew' },
    { event: 'code_copy', block: 'other' },
  ]);
});

test('a hand-selected install command counts once, and never carries the text', () => {
  const b = started({ ua: 'Mozilla/5.0 (X11; Linux x86_64)' });
  b.ctx.getSelection = () => 'curl -fsSL https://cilock.dev/install.sh | sh';
  b.fire('document:copy', {});
  b.ctx.getSelection = () => 'some prose about attestations';
  b.fire('document:copy', {});
  assert.deepEqual(pushed(b.ctx).slice(1), [{ event: 'install_command_copy', os: 'linux', channel: 'install_sh' }]);
});

test('/dl and install.sh link clicks are install_click with os and arch', () => {
  const b = started();
  click(b, link('/dl/v1.2.0/cilock-1.2.0-linux-amd64.tar.gz'));
  click(b, link('https://cilock.dev/dl/latest/cilock-1.2.0-darwin-arm64.tar.gz'));
  click(b, link('/install.sh'));
  click(b, link('/dl/v1.2.0/cilock-1.2.0-checksums.txt'));
  assert.deepEqual(pushed(b.ctx).slice(1), [
    { event: 'install_click', os: 'linux', arch: 'amd64' },
    { event: 'install_click', os: 'darwin', arch: 'arm64' },
    { event: 'install_click', os: 'any', arch: 'any' },
    { event: 'install_click', os: 'other', arch: 'other' },
  ]);
});

test('outbound, docs, nav and cta clicks report enums and short paths only', () => {
  const b = started();
  const nav = el('nav', { className: 'navbar' });
  const navLink = nav.appendChild(link('/tutorials/github-actions-pipeline?ref=x#top'));
  const hero = el('header', { className: 'hero_abc' });
  const cta = hero.appendChild(link('/download/', { className: 'button button--primary' }));
  click(b, link('https://github.com/aflock-ai/rookery'));
  click(b, link('https://www.testifysec.com/docs/cilock/'));
  click(b, navLink);
  click(b, cta);
  click(b, link('mailto:someone@example.com'));
  assert.deepEqual(pushed(b.ctx).slice(1), [
    { event: 'outbound_click', target: 'github' },
    { event: 'docs_open', target: 'testifysec' },
    { event: 'outbound_click', target: 'docs' },
    { event: 'nav_click', target: '/tutorials/github-actions-pipeline/' },
    { event: 'cta_click', cta: '/download/', location: 'hero' },
  ]);
});

test('scroll depth, rage clicks and errors report buckets, ids and class names', () => {
  const b = started();
  b.elapse(500);
  b.ctx.scrollY = 1300;
  b.fire('window:scroll', {});
  b.fire('window:scroll', {});
  const button = el('button', { id: 'copy-install' });
  click(b, button); click(b, button); click(b, button);
  b.fire('window:error', { error: { name: 'TypeError', message: 'secret token abc' } });
  b.fire('window:error', { error: { name: 'TypeError' } });
  b.fire('window:error', { error: { name: 'not a class name!' } });
  assert.deepEqual(pushed(b.ctx).slice(1), [
    { event: 'scroll_depth', percent: 25 },
    { event: 'scroll_depth', percent: 50 },
    { event: 'rage_click', target: 'copy-install' },
    { event: 'js_error', kind: 'TypeError' },
    { event: 'js_error', kind: 'Error' },
  ]);
});

test('a navigation from a scrolled page measures the destination, not the page it left', () => {
  const b = started();
  b.elapse(500);
  b.ctx.scrollY = 3200;
  b.fire('window:scroll', {});
  const before = pushed(b.ctx).length;
  // Docusaurus changes the URL first, then renders and restores scroll.
  b.ctx.location.pathname = '/tutorials/';
  b.ctx.history.pushState({}, '', '/tutorials/');
  b.fire('window:scroll', {});
  b.ctx.document.documentElement.scrollHeight = 8000;
  b.ctx.scrollY = 0;
  b.elapse(500);
  b.ctx.scrollY = 1300;
  b.fire('window:scroll', {});
  assert.deepEqual(pushed(b.ctx).slice(before), [
    { event: 'page_view', path: '/tutorials/' },
    { event: 'scroll_depth', percent: 25 },
  ]);
});
