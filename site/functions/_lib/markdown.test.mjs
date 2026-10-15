// jade:ring local
// node --test: cilock.dev's agent-readiness surface (Cloudflare's checks at
// isitagentready.com): Content Signals in every robots.txt group, discovery
// Link headers on every path, and the homepage as Markdown on
// Accept: text/markdown and at /index.md.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

// Node 22.18+ strips TypeScript types on import; markdown.ts has no imports.
import { CONTENT_SIGNAL, htmlToMarkdown, markdownResponse, pageContent, prefersMarkdown } from './markdown.ts';

const SITE = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (rel) => readFileSync(join(SITE, rel), 'utf8');

const HOME = `<!doctype html><html><head><title>CI/lock | Record the work</title>
<meta name="description" content="Evidence for &quot;what ran&quot;."><script>x()</script></head><body>
<nav class="navbar"><a href="/docs">Docs</a></nav>
<div id="__docusaurus_skipToContent_fallback" class="main-wrapper"><header class="hero"><h1>Record the work. Prove what ran.</h1>
<p>Install: <code>curl -fsSL https://cilock.dev/install.sh | sh</code></p></header>
<main><h2>Your existing tools.</h2><ul><li><a href="/install.sh">Installer</a></li></ul><svg><text>no</text></svg></main></div>
<footer><a href="/privacy">Privacy</a></footer></body></html>`;

test('every robots.txt group that allows crawling declares the Content Signals', () => {
	const groups = read('static/robots.txt').split(/\n\s*\n/).filter((g) => /^User-agent:/m.test(g));
	assert.ok(groups.length > 5);
	for (const group of groups) {
		assert.match(group, new RegExp(`^Content-Signal: ${CONTENT_SIGNAL}$`, 'm'), group.split('\n')[0]);
	}
	assert.match(read('static/robots.txt'), /^User-agent: Claude-User$/m);
	assert.equal(CONTENT_SIGNAL, 'search=yes, ai-input=yes, ai-train=yes');
});

test('every path carries agent discovery Link headers', () => {
	const all = read('static/_headers').split(/\n(?=\S)/).find((block) => /^\/\*\n/.test(block));
	const link = all.split('\n').find((line) => /^\s+Link:/.test(line));
	assert.ok(link, 'a Link header in the /* block');
	assert.match(link, /<\/llms\.txt>; rel="describedby"; type="text\/plain"/);
	assert.match(link, /<https:\/\/www\.testifysec\.com\/docs\/cilock\/>; rel="service-doc"/);
	assert.match(link, /<\/sitemap\.xml>; rel="sitemap"/);
	// An explicit Link in _headers replaces the preload Link Pages would
	// generate from the page's <link rel="preload"> tags (Early Hints), so the
	// line has to carry those too. These are the navbar and product-family
	// logos every page preloads.
	for (const path of ['/img/logo.svg', '/img/logo-dark.svg', '/img/product-logos/cilock.svg',
		'/img/product-logos/pushgate.svg', '/img/product-logos/platform.svg']) {
		assert.ok(link.includes(`<${path}>; rel="preload"; as=image`), `${path} preload`);
	}
	assert.equal(all.split('\n').filter((line) => /^\s+Link:/.test(line)).length, 1, 'one Link line, not two that override each other');
});

// judge#12625: cilock.dev served no HSTS and no CSP. HSTS ships without
// preload (preload is a browser-list submission that is slow to undo), and the
// CSP ships report-only first so a source it misses breaks nothing.
test('every path carries HSTS without preload and a report-only CSP', () => {
	const all = read('static/_headers').split(/\n(?=\S)/).find((block) => /^\/\*\n/.test(block));
	const header = (name) => {
		const lines = all.split('\n').filter((line) => new RegExp(`^\\s+${name}:`, 'i').test(line));
		assert.equal(lines.length, 1, `exactly one ${name} line in the /* block`);
		return lines[0].replace(/^\s+[^:]+:\s*/, '');
	};
	assert.equal(header('Strict-Transport-Security'), 'max-age=31536000; includeSubDomains');
	assert.equal(all.split('\n').filter((line) => /^\s+Content-Security-Policy:/i.test(line)).length, 0,
		'no enforcing CSP until the report-only one has run clean');
	const csp = Object.fromEntries(header('Content-Security-Policy-Report-Only').split(';').map((d) => d.trim()).filter(Boolean)
		.map((d) => { const [name, ...src] = d.split(/\s+/); return [name, src]; }));
	assert.deepEqual(csp['default-src'], ["'self'"]);
	for (const [name, want] of Object.entries({ 'object-src': ["'none'"], 'base-uri': ["'none'"], 'frame-ancestors': ["'none'"] })) {
		assert.deepEqual(csp[name], want, name);
	}
	// What the built pages need: Docusaurus's inline theme script plus the
	// inline gtag/Factors bootstrap (docusaurus.config.js factorsPlugin), the
	// asciinema-player's WebAssembly terminal, and gtag.js after a grant.
	for (const src of ["'self'", "'unsafe-inline'", "'wasm-unsafe-eval'", 'https://www.googletagmanager.com']) {
		assert.ok(csp['script-src'].includes(src), `script-src ${src}`);
	}
	assert.ok(!csp['script-src'].includes("'unsafe-eval'"), 'no unsafe-eval');
	for (const name of Object.keys(csp)) {
		assert.ok(!csp[name].includes('*'), `${name} has no bare wildcard`);
	}
});

test('the homepage converts with its hero headline and without chrome', () => {
	assert.ok(pageContent(HOME).startsWith('<header class="hero">'));
	const md = htmlToMarkdown(HOME, 'https://cilock.dev/');
	assert.match(md, /^# Record the work\. Prove what ran\.$/m);
	assert.match(md, /`curl -fsSL https:\/\/cilock\.dev\/install\.sh \| sh`/);
	assert.match(md, /- \[Installer\]\(https:\/\/cilock\.dev\/install\.sh\)/);
	assert.doesNotMatch(md, /Docs|Privacy|no\b|x\(\)/);
	// A link inside a code block stays text; adjacent links stay apart.
	assert.equal(htmlToMarkdown('<main><pre>pin <a href="/x">pkg@v1</a></pre><p><a href="/a">A</a><a href="/b">B</a></p></main>', 'https://cilock.dev/'),
		'```\npin pkg@v1\n```\n\n[A](https://cilock.dev/a) [B](https://cilock.dev/b)\n');
});

test('markdownResponse answers Markdown with the negotiation headers, rendered without a cookie', async () => {
	const seen = [];
	const assets = async (request) => {
		seen.push(request);
		return new Response(HOME, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
	};
	const response = await markdownResponse(assets, 'https://cilock.dev/index.md');
	assert.equal(response.headers.get('Content-Type'), 'text/markdown; charset=utf-8');
	assert.equal(response.headers.get('Vary'), 'Accept');
	assert.equal(response.headers.get('Content-Signal'), CONTENT_SIGNAL);
	assert.ok(Number(response.headers.get('x-markdown-tokens')) > 0);
	const body = await response.text();
	assert.match(body, /^---\ntitle: "CI\/lock \| Record the work"\ndescription: "Evidence for \\"what ran\\"\."\nurl: "https:\/\/cilock\.dev\/"\n---\n/);
	assert.match(body, /^# Record the work\. Prove what ran\.$/m);
	assert.equal(new URL(seen[0].url).pathname, '/');
	assert.equal(seen[0].headers.get('Cookie'), null);
	// Anything but a 200 HTML page is not converted.
	assert.equal(await markdownResponse(async () => new Response('x', { status: 404 }), 'https://cilock.dev/'), null);
});

test('negotiation follows Cloudflare: Markdown only when preferred', () => {
	assert.equal(prefersMarkdown('text/markdown'), true);
	assert.equal(prefersMarkdown('text/markdown, text/html;q=0.9'), true);
	assert.equal(prefersMarkdown('text/*'), true);
	assert.equal(prefersMarkdown('*/*'), false);
	assert.equal(prefersMarkdown('text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'), false);
	assert.equal(prefersMarkdown(null), false);
	// An explicit q=0 on the specific type is a refusal the wildcard cannot undo.
	assert.equal(prefersMarkdown('text/markdown;q=0, text/*;q=1, text/html;q=1'), false);
	assert.equal(prefersMarkdown('text/markdown;q=0, text/*'), false);
	assert.equal(prefersMarkdown('text/*;q=0, text/markdown'), true);
	assert.equal(prefersMarkdown('text/markdown;q=0.5, text/*'), false);
	assert.equal(prefersMarkdown('text/markdown;q=2'), false, 'an invalid q is ignored');
	// */* gives HTML its quality when nothing more specific names it.
	assert.equal(prefersMarkdown('text/markdown;q=0.5, */*;q=1'), false);
	assert.equal(prefersMarkdown('text/markdown, */*;q=0.8'), true);
	// XHTML is not what this site serves: its q says nothing about text/html.
	assert.equal(prefersMarkdown('text/markdown;q=0.8, text/html;q=0, application/xhtml+xml;q=1'), true);
	assert.equal(prefersMarkdown('text/html;q=0, */*'), true, 'HTML refused, anything else accepted');
	assert.equal(prefersMarkdown('text/markdown, text/html'), true);
	assert.equal(prefersMarkdown('application/json'), false);
});

test('the route files are wired to the converter', () => {
	assert.match(read('functions/index.ts'), /prefersMarkdown\(context\.request\.headers\.get\('accept'\)\)/);
	assert.match(read('functions/index.ts'), /headers\.append\('Vary', 'Accept'\)/);
	assert.match(read('functions/index.md.ts'), /markdownResponse\(/);
});
