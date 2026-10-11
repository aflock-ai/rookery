// jade:ring local
// node --test: retired cilock.dev URLs reach their testifysec.com page in one
// hop, and nothing cilock.dev publishes still names a URL that redirects
// (judge#11965).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

// Node 22.18+ strips TypeScript types on import; redirect-map.ts has no imports.
import { BLOG_ROUTES, centralUrl, movedDestination, movedRoute } from './redirect-map.ts';
import { sourceUrl } from '../../scripts/gen-llms-full.mjs';

const SITE = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const docs = JSON.parse(readFileSync(join(SITE, 'docs-redirects.json'), 'utf8'));
const moved = (href) => movedDestination(docs, new URL(href, 'https://cilock.dev'))?.href ?? null;

test('every old blog permalink has an exact central destination', () => {
  const post = 'https://www.testifysec.com/blog/slsa-level-3-in-75-minutes/';
  const march = 'https://www.testifysec.com/blog/signed-record-we-didnt-have-in-march/';
  const index = 'https://www.testifysec.com/blog/';
  const expected = {
    '/blog': index,
    '/blog/': index,
    '/blog/index.html': index,
    '/blog/slsa-level-3-in-75-minutes': post,
    '/blog/slsa-level-3-in-75-minutes/': post,
    '/blog/slsa-level-3-in-75-minutes/index.html': post,
    '/blog/signed-record-we-didnt-have-in-march': march,
    '/blog/signed-record-we-didnt-have-in-march/': march,
    '/blog/archive/': index,
    '/blog/authors/': index,
    '/blog/tags/': index,
    '/blog/tags/ai-agents/': index,
    '/blog/tags/ci/': index,
    '/blog/tags/cilock/': index,
    '/blog/tags/slsa/': index,
    '/blog/tags/supply-chain/': index,
  };
  for (const [from, to] of Object.entries(expected)) assert.equal(moved(from), to, from);
  // The table is exact: nothing beyond what cilock.dev published is mapped.
  assert.deepEqual(Object.keys(BLOG_ROUTES).sort(), [...new Set(Object.keys(expected).map((p) => p.replace(/\/(index\.html)?$/, '') || '/'))].sort());
});

test('paths with no central counterpart are not invented', () => {
  for (const path of ['/blog/rss.xml', '/blog/atom.xml', '/blog/tags/other', '/blog/authors/cole',
    '/blog/2026/06/08/slsa-level-3-in-75-minutes', '/download/', '/free/', '/', '/blogroll']) {
    assert.equal(moved(path), null, path);
  }
});

test('docs redirects name the final page: www host, trailing slash, one hop', () => {
  // A floor, not an exact count: the map grows whenever a guide is imported
  // (#12198 added one), and an exact pin turned every import into a red test.
  assert.ok(Object.keys(docs).length > 100, `only ${Object.keys(docs).length} docs redirects`);
  for (const [from, route] of Object.entries(docs)) {
    const want = `https://www.testifysec.com${route}/`;
    assert.equal(moved(from), want, from);
    assert.equal(moved(from + '/'), want, from + '/');
  }
  assert.equal(moved('/docs'), 'https://www.testifysec.com/docs/cilock/');
  assert.equal(moved('/attestors/git/?tab=1#flags'), 'https://www.testifysec.com/docs/cilock/attestors/git/?tab=1#flags');
  assert.equal(centralUrl('/blog/'), 'https://www.testifysec.com/blog/');
});

test('the config serves slash URLs, no local blog, and links to final central URLs', () => {
  const config = readFileSync(join(SITE, 'docusaurus.config.js'), 'utf8');
  assert.match(config, /^\s*trailingSlash: true,$/m);
  assert.match(config, /^\s*blog: false,$/m);
  assert.match(config, /createSitemapItems[\s\S]*movedRoute\(documentationRoutes/);
  const hrefs = [...config.matchAll(/href: '(https?:\/\/[^']*testifysec\.com[^']*)'/g)].map((m) => m[1]);
  assert.ok(hrefs.length >= 10);
  for (const href of hrefs) assert.match(href, /^https:\/\/www\.testifysec\.com\/([^?#]*\/)?$/, href);
});

test('the sitemap keeps local pages and drops redirected ones', () => {
  for (const kept of ['/', '/download/', '/free/', '/from-witness/', '/privacy/', '/search/', '/concepts/']) {
    assert.equal(movedRoute(docs, kept), null, kept);
  }
  for (const gone of ['/attestors/', '/intro/', '/reference/support-matrix/', '/blog/', '/blog/tags/slsa/']) {
    assert.notEqual(movedRoute(docs, gone), null, gone);
  }
});

test('llms.txt cites central Markdown, never a cilock.dev URL that redirects', () => {
  const text = readFileSync(join(SITE, 'static', 'llms.txt'), 'utf8');
  const routes = new Set([...Object.values(docs), '/docs/cilock']);
  const links = [...text.matchAll(/\]\((https?:\/\/[^)]+)\)/g)].map((m) => new URL(m[1]));
  assert.ok(links.length >= 20);
  for (const url of links) {
    if (url.hostname === 'cilock.dev') {
      assert.equal(movedRoute(docs, url.pathname), null, url.href);
      continue;
    }
    if (!url.hostname.endsWith('testifysec.com')) continue;
    assert.equal(url.hostname, 'www.testifysec.com', url.href);
    if (url.pathname.endsWith('/llms.txt')) continue;
    assert.ok(routes.has(url.pathname.replace(/\.md$/, '')), url.href);
  }
  assert.doesNotMatch(text, /three independent layers|ptrace|positioned across/i);
  assert.match(text, /installed release/);
});

test('llms-full.txt sources each doc at the page that serves it', () => {
  const docsDir = join(SITE, 'docs');
  assert.equal(sourceUrl(join(docsDir, 'intro.md'), {}, docs), 'https://www.testifysec.com/docs/cilock/intro/');
  assert.equal(sourceUrl(join(docsDir, 'reference', 'support-matrix.mdx'), {}, docs),
    'https://www.testifysec.com/docs/concepts/support-matrix/');
  assert.equal(sourceUrl(join(docsDir, 'attestors', 'index.md'), {}, docs),
    'https://www.testifysec.com/docs/cilock/attestors/');
  assert.equal(sourceUrl(join(docsDir, 'unlisted.md'), {}, docs), 'https://cilock.dev/unlisted/');
});
