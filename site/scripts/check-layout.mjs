#!/usr/bin/env node
// check-layout: lays the BUILT site (build/) out in headless Chrome at phone
// and tablet widths, light and dark, and fails when a page is wider than the
// viewport, has no <main> landmark, has a form control with no accessible
// name, or has a keyboard stop with no visible focus indicator. Run after
// `npm run build`: `npm run check:layout [buildDir]`.
//
// The pages are every URL in the built sitemap.xml, so a page the site starts
// serving is laid out the day it ships. This used to be a hand list of four
// routes, and the privacy, free-tier and docs-index pages the sitemap also
// names were never opened at a phone width (judge#11965). The four stay as a
// floor: a sitemap that stops naming one of them fails rather than shrinking
// the sweep.
//
// Keyboard focus (WCAG 2.4.7): the check presses Tab until focus leaves the
// page, and every element focus lands on must be visible and must look
// different from how it looked before anything was focused: an outline, or a
// changed box-shadow, border, background or underline. A text colour change
// alone does not count. Real key presses, so :focus-visible applies as it
// does for a keyboard user.
//
// The browser never touches a network. Every request it makes is answered over
// the DevTools Fetch domain from the build directory, and /dl/manifest.json from
// scripts/manifest.example.json, so the download page renders its long install
// and verify commands. Anything else (analytics, other origins) is failed. That
// works the same with a Chrome this script launches and with a remote one named
// by CHROME_URL (ws://host:9222, the shared headless Chrome CI runners reach),
// because the remote browser never has to reach this process.
//
// No npm dependency: Node's own WebSocket drives the DevTools protocol.
//
// 200% zoom: a 640px window at 200% zoom lays out at 320 CSS px, which the
// 320px case covers (WCAG 1.4.10 reflow).

import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { delimiter, dirname, extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ORIGIN = 'https://cilock.test';
const REQUIRED_ROUTES = ['/', '/download/', '/from-witness/', '/search/'];
const WIDTHS = [320, 360, 390, 768];
const SCHEMES = ['light', 'dark'];
// 'hydrated' is the page after React mounts; 'server-rendered' blocks the JS
// bundles, so it is the HTML a crawler, a no-JS reader and every first paint get.
const MODES = [{ label: 'hydrated', script: true }, { label: 'server-rendered', script: false }];
// More Tab presses than this without focus leaving the page is a trap (or a
// page that outgrew the cap): a failure either way, never a partial pass.
const MAX_TAB_STOPS = 400;
const NAMED_ROLES = new Set(['textbox', 'searchbox', 'slider', 'combobox', 'spinbutton', 'checkbox', 'radio', 'switch', 'listbox']);

const TYPES = {
	'.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.json': 'application/json',
	'.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.gif': 'image/gif',
	'.ico': 'image/x-icon', '.woff2': 'font/woff2', '.woff': 'font/woff', '.txt': 'text/plain', '.cast': 'text/plain', '.xml': 'application/xml',
	'.wasm': 'application/wasm',
};

// serve maps a request path to a file under the build directory, as the
// static host does: /x/ -> /x/index.html, /x -> /x.html or /x/index.html.
export function serve(buildDir, pathname, manifest) {
	if (pathname === '/dl/manifest.json') return { status: 200, type: 'application/json', body: manifest };
	const root = resolve(buildDir);
	const rel = decodeURIComponent(pathname);
	const tries = rel.endsWith('/') ? [rel + 'index.html'] : [rel, rel + '.html', rel + '/index.html'];
	for (const t of tries) {
		const file = resolve(root, '.' + t);
		if (file !== root && !file.startsWith(root + sep)) return null;
		if (existsSync(file) && statSync(file).isFile()) {
			return { status: 200, type: TYPES[extname(file)] || 'application/octet-stream', body: readFileSync(file) };
		}
	}
	return null;
}

// sitemapRoutes is the path of every <loc> in the built sitemap, in its order.
export function sitemapRoutes(buildDir) {
	const xml = readFileSync(join(buildDir, 'sitemap.xml'), 'utf8');
	return [...new Set([...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => new URL(m[1].trim()).pathname))];
}

function findChrome(env = process.env) {
	if (env.CHROME_BIN) {
		if (!existsSync(env.CHROME_BIN)) throw new Error(`CHROME_BIN=${env.CHROME_BIN} does not exist`);
		return env.CHROME_BIN;
	}
	for (const p of ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Chromium.app/Contents/MacOS/Chromium',
		'/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser']) if (existsSync(p)) return p;
	for (const root of [join(homedir(), 'Library/Caches/ms-playwright'), join(homedir(), '.cache/ms-playwright')]) {
		let dirs = [];
		try { dirs = readdirSync(root).filter((d) => /^chromium-\d+$/.test(d)).sort().reverse(); } catch { continue; }
		for (const d of dirs) for (const rel of ['chrome-mac/Chromium.app/Contents/MacOS/Chromium', 'chrome-mac-arm64/Chromium.app/Contents/MacOS/Chromium',
			'chrome-linux/chrome', 'chrome-linux64/chrome']) if (existsSync(join(root, d, rel))) return join(root, d, rel);
	}
	for (const dir of String(env.PATH || '').split(delimiter)) for (const n of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser']) {
		if (dir && existsSync(join(dir, n))) return join(dir, n);
	}
	return null;
}

export async function browserEndpoint(env = process.env) {
	if (env.CHROME_URL) {
		const http = env.CHROME_URL.replace(/^ws/, 'http').replace(/\/+$/, '');
		const version = await (await fetch(http + '/json/version')).json();
		const ws = new URL(version.webSocketDebuggerUrl);
		ws.host = new URL(http).host; // behind a proxy Chrome names its own address
		return { url: ws.href, stop: () => {}, how: env.CHROME_URL };
	}
	const bin = findChrome(env);
	if (!bin) return null;
	const profile = mkdtempSync(join(tmpdir(), 'site-layout-chrome-'));
	const proc = spawn(bin, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
		'--disable-background-networking', '--disable-sync', '--hide-scrollbars', '--mute-audio', '--force-device-scale-factor=1',
		`--user-data-dir=${profile}`, '--remote-debugging-port=0', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
	const stop = () => { proc.kill('SIGKILL'); try { rmSync(profile, { recursive: true, force: true }); } catch { /* best effort */ } };
	try {
		const url = await new Promise((ok, fail) => {
			let err = '';
			const timer = setTimeout(() => fail(new Error('Chrome did not start within 20s:\n' + err)), 20000);
			proc.stderr.on('data', (d) => { err += d; const m = /DevTools listening on (ws:\/\/\S+)/.exec(err); if (m) { clearTimeout(timer); ok(m[1]); } });
			proc.on('exit', (code) => { clearTimeout(timer); fail(new Error(`Chrome exited ${code}:\n${err}`)); });
		});
		return { url, stop, how: bin };
	} catch (error) { stop(); throw error; }
}

export async function openTab(endpoint, buildDir, manifest, { width, scheme, script = true }) {
	const ws = new WebSocket(endpoint.url);
	await new Promise((ok, fail) => { ws.onopen = ok; ws.onerror = () => fail(new Error('DevTools socket failed: ' + endpoint.url)); });
	let id = 0;
	const waiting = new Map();
	const listeners = new Set();
	ws.onmessage = (m) => {
		const msg = JSON.parse(m.data);
		if (msg.id && waiting.has(msg.id)) {
			const { ok, fail } = waiting.get(msg.id);
			waiting.delete(msg.id);
			if (msg.error) fail(new Error(msg.error.message)); else ok(msg.result);
		} else if (msg.method) for (const l of listeners) l(msg);
	};
	const send = (method, params = {}, sessionId) => new Promise((ok, fail) => {
		waiting.set(++id, { ok, fail });
		ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
	});
	const { browserContextId } = await send('Target.createBrowserContext', { disposeOnDetach: true });
	const { targetId } = await send('Target.createTarget', { url: 'about:blank', browserContextId });
	const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
	const page = (method, params) => send(method, params, sessionId);
	listeners.add((msg) => {
		if (msg.sessionId !== sessionId || msg.method !== 'Fetch.requestPaused') return;
		const { requestId, request } = msg.params;
		const url = new URL(request.url);
		const hit = url.origin === ORIGIN && (script || !url.pathname.endsWith('.js')) ? serve(buildDir, url.pathname, manifest) : null;
		if (!hit) { page('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {}); return; }
		page('Fetch.fulfillRequest', { requestId, responseCode: hit.status,
			responseHeaders: [{ name: 'Content-Type', value: hit.type }], body: Buffer.from(hit.body).toString('base64') }).catch(() => {});
	});
	await page('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
	await page('Page.enable');
	await page('Runtime.enable');
	await page('Emulation.setDeviceMetricsOverride', { width, height: 800, deviceScaleFactor: 1, mobile: width < 768 });
	// A background tab has no focused window, and :focus-visible never matches.
	await page('Emulation.setFocusEmulationEnabled', { enabled: true });
	await page('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: scheme }, { name: 'prefers-reduced-motion', value: 'reduce' }] });
	// The site ignores the OS scheme (colorMode in docusaurus.config.js), so
	// pick the theme the way the navbar toggle does: the stored choice.
	await page('Page.addScriptToEvaluateOnNewDocument', { source: `try { localStorage.setItem('theme', ${JSON.stringify(scheme)}); } catch (e) {}` });
	const evaluate = async (fn, ...args) => {
		const r = await page('Runtime.evaluate', { expression: `(${fn})(...${JSON.stringify(args)})`, awaitPromise: true, returnByValue: true });
		if (r.exceptionDetails) throw new Error('in page: ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
		return r.result.value;
	};
	return {
		evaluate,
		async load(path) {
			const done = new Promise((ok) => {
				const l = (msg) => { if (msg.method === 'Page.loadEventFired' && msg.sessionId === sessionId) { listeners.delete(l); ok(); } };
				listeners.add(l);
			});
			await page('Page.navigate', { url: ORIGIN + path });
			await done;
			// Hydration, the manifest fetch and the player mount all mutate the DOM
			// after load: wait until it has been quiet for 750ms (at most 10s).
			await evaluate(() => document.fonts.ready.then(() => new Promise((ok) => {
				let t = setTimeout(fin, 750);
				const mo = new MutationObserver(() => { clearTimeout(t); t = setTimeout(fin, 750); });
				const cap = setTimeout(fin, 10000);
				function fin() { mo.disconnect(); clearTimeout(cap); ok(true); }
				mo.observe(document.documentElement, { subtree: true, childList: true, attributes: true, characterData: true });
			})));
		},
		async unnamedControls() {
			const { nodes } = await page('Accessibility.getFullAXTree');
			return nodes.filter((n) => !n.ignored && NAMED_ROLES.has(n.role?.value) && !String(n.name?.value || '').trim())
				.map((n) => `${n.role.value} (backend node ${n.backendDOMNodeId})`);
		},
		// focusStops presses Tab until focus leaves the page or comes back to
		// a stop it already visited, and returns what each stop looked like.
		async focusStops() {
			await evaluate(focusBaseline);
			const stops = [];
			for (let i = 0; i <= MAX_TAB_STOPS; i++) {
				for (const type of ['rawKeyDown', 'keyUp']) await page('Input.dispatchKeyEvent', { type, key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 });
				const stop = await evaluate(focusStop);
				if (stop.done) return { stops, complete: true };
				stops.push(stop);
			}
			return { stops, complete: false };
		},
		async describeNode(backendNodeId) {
			const { object } = await page('DOM.resolveNode', { backendNodeId });
			const r = await page('Runtime.callFunctionOn', { objectId: object.objectId, returnByValue: true,
				functionDeclaration: 'function(){return this.outerHTML.slice(0,160)}' });
			return r.result.value;
		},
		async close() {
			try { await send('Target.disposeBrowserContext', { browserContextId }); } catch { /* browser gone */ }
			try { ws.close(); } catch { /* closing anyway */ }
		},
	};
}

// measure runs in the page. It returns the document's widths, the <main>
// count, and every rendered box that sits past the viewport without a
// horizontally clipping or scrolling ancestor that is itself inside it.
function measure() {
	const vw = document.documentElement.clientWidth;
	const name = (el) => {
		const cls = typeof el.className === 'string' ? el.className.trim().split(/\s+/).filter(Boolean).slice(0, 2) : [];
		return el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + cls.map((c) => '.' + c).join('');
	};
	const path = (el) => { const p = []; for (let e = el; e && e !== document.body && p.length < 4; e = e.parentElement) p.unshift(name(e)); return p.join(' > '); };
	const out = new Set();
	for (const el of document.body.querySelectorAll('*')) {
		const cs = getComputedStyle(el);
		if (cs.display === 'none' || cs.visibility === 'hidden' || cs.position === 'fixed') continue;
		const r = el.getBoundingClientRect();
		if (r.width <= 1 && r.height <= 1) continue; // visually-hidden text
		if (r.right <= vw + 0.5 && r.left >= -0.5) continue;
		let contained = false;
		for (let a = el.parentElement; a && a !== document.body && a !== document.documentElement; a = a.parentElement) {
			const acs = getComputedStyle(a);
			if (acs.position === 'fixed') { contained = true; break; }
			if (acs.overflowX !== 'visible') { const ar = a.getBoundingClientRect(); if (ar.right <= vw + 0.5 && ar.left >= -0.5) { contained = true; break; } }
		}
		if (!contained) out.add(el);
	}
	// Name the innermost offenders: the boxes whose own content forces the width.
	const leaves = [...out].filter((el) => ![...out].some((o) => o !== el && el.contains(o)));
	return {
		vw, scrollWidth: document.documentElement.scrollWidth, mains: document.querySelectorAll('main, [role="main"]').length,
		offenders: leaves.slice(0, 8).map((el) => { const r = el.getBoundingClientRect(); return `${path(el)} [${Math.round(r.left)}..${Math.round(r.right)}]`; }),
		more: Math.max(0, leaves.length - 8),
	};
}

// focusBaseline runs in the page before the first Tab: it freezes
// transitions (so a style read is the end state, not a frame of it) and
// records how every element looks with nothing focused.
function focusBaseline() {
	const style = document.createElement('style');
	style.textContent = '*,*::before,*::after{transition:none!important;animation:none!important}';
	document.head.append(style);
	document.activeElement?.blur?.();
	const props = ['outlineStyle', 'outlineWidth', 'outlineColor', 'boxShadow', 'borderTopColor', 'borderRightColor', 'borderBottomColor',
		'borderLeftColor', 'borderTopWidth', 'borderBottomWidth', 'backgroundColor', 'textDecorationLine'];
	const look = (el) => { const cs = getComputedStyle(el); return Object.fromEntries(props.map((k) => [k, cs[k]])); };
	window.__focusLook = look;
	window.__focusBase = new Map([...document.querySelectorAll('*')].map((el) => [el, look(el)]));
	window.__focusSeen = new Set();
	return true;
}

// focusStop runs in the page after each Tab. It returns { done } when focus
// has left the page or wrapped, otherwise the element and what is wrong.
function focusStop() {
	let el = document.activeElement;
	while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement;
	if (!el || el === document.body || el === document.documentElement || window.__focusSeen.has(el)) return { done: true };
	window.__focusSeen.add(el);
	const text = (el.getAttribute('aria-label') || el.textContent || el.getAttribute('title') || '').trim().replace(/\s+/g, ' ').slice(0, 40);
	const cls = typeof el.className === 'string' ? el.className.trim().split(/\s+/).filter(Boolean).slice(0, 2) : [];
	const what = `<${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}${cls.map((c) => '.' + c).join('')}>${text ? ` "${text}"` : ''}`;
	const r = el.getBoundingClientRect();
	let visible = r.width >= 1 && r.height >= 1 && el.checkVisibility({ opacityProperty: true, visibilityProperty: true });
	// An ancestor that clips its overflow and does not overlap the element
	// hides it (a collapsed menu still in the tab order).
	for (let a = el.parentElement; visible && a; a = a.parentElement) {
		if (getComputedStyle(a).overflow === 'visible') continue;
		const ar = a.getBoundingClientRect();
		if (ar.right <= r.left || ar.left >= r.right || ar.bottom <= r.top || ar.top >= r.bottom) visible = false;
	}
	if (!visible) return { what, problem: 'focus lands on an element that is not visible' };
	const now = window.__focusLook(el);
	const base = window.__focusBase.get(el) || {};
	const transparent = (c) => /^(transparent|rgba\(.*,\s*0\))$/.test(c);
	const outline = now.outlineStyle !== 'none' && parseFloat(now.outlineWidth) > 0 && !transparent(now.outlineColor)
		&& (now.outlineStyle !== base.outlineStyle || now.outlineWidth !== base.outlineWidth || now.outlineColor !== base.outlineColor);
	const changed = ['boxShadow', 'borderTopColor', 'borderRightColor', 'borderBottomColor', 'borderLeftColor', 'borderTopWidth', 'borderBottomWidth',
		'backgroundColor', 'textDecorationLine'].filter((k) => now[k] !== base[k]);
	if (!outline && !changed.length) return { what, problem: 'no visible focus indicator' };
	return { what };
}

async function main() {
	const buildDir = resolve(process.argv[2] || join(SITE, 'build'));
	if (!existsSync(join(buildDir, 'index.html'))) { console.error(`check-layout: no built site at ${buildDir}; run npm run build first`); return 2; }
	const manifest = readFileSync(join(SITE, 'scripts/manifest.example.json'));
	const endpoint = await browserEndpoint();
	if (!endpoint) { console.error('check-layout: no Chrome found (set CHROME_BIN or CHROME_URL)'); return 2; }
	const routes = sitemapRoutes(buildDir);
	const unlisted = REQUIRED_ROUTES.filter((r) => !routes.includes(r));
	if (unlisted.length) { console.error(`check-layout: sitemap.xml does not list ${unlisted.join(' ')}`); endpoint.stop(); return 1; }
	console.log(`check-layout: ${routes.length} sitemap pages of ${buildDir} in ${endpoint.how}`);
	let failures = 0;
	try {
		for (const mode of MODES) for (const scheme of SCHEMES) for (const width of WIDTHS) {
			const tab = await openTab(endpoint, buildDir, manifest, { width, scheme, script: mode.script });
			try {
				for (const route of routes) {
					await tab.load(route);
					const m = await tab.evaluate(measure);
					const problems = [];
					if (m.scrollWidth > m.vw) problems.push(`document is ${m.scrollWidth}px wide in a ${m.vw}px viewport`);
					for (const o of m.offenders) problems.push(`past the viewport: ${o}`);
					if (m.more) problems.push(`...and ${m.more} more boxes past the viewport`);
					if (m.mains !== 1) problems.push(`${m.mains} main landmarks (want exactly 1)`);
					for (const c of await tab.unnamedControls()) {
						const id = Number(/backend node (\d+)/.exec(c)[1]);
						problems.push(`no accessible name: ${c.replace(/ \(backend.*/, '')} ${await tab.describeNode(id).catch(() => '')}`);
					}
					const focus = await tab.focusStops();
					const unseen = focus.stops.filter((s) => s.problem);
					for (const s of unseen.slice(0, 8)) problems.push(`${s.problem}: ${s.what}`);
					if (unseen.length > 8) problems.push(`...and ${unseen.length - 8} more keyboard stops`);
					if (!focus.complete) problems.push(`focus did not leave the page after ${MAX_TAB_STOPS} Tab presses`);
					if (!focus.stops.length) problems.push('no element on the page takes keyboard focus');
					const tag = `${route} @${width}px ${scheme} ${mode.label}`;
					if (problems.length) { failures++; console.log(`FAIL ${tag}\n  ${problems.join('\n  ')}`); }
					else console.log(`ok   ${tag} (width ${m.scrollWidth}/${m.vw}, ${focus.stops.length} focus stops)`);
				}
			} finally { await tab.close(); }
		}
	} finally { endpoint.stop(); }
	const total = MODES.length * SCHEMES.length * WIDTHS.length * routes.length;
	console.log(failures ? `check-layout: ${failures} of ${total} page layouts failed` : `check-layout: all ${total} page layouts fit`);
	return failures ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	main().then((code) => process.exit(code), (err) => { console.error(err); process.exit(1); });
}
