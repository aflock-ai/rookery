// Where retired cilock.dev pages live now. No imports, so the node:test suite
// can load it directly (Node strips the types) without a bundler.

// The host and form testifysec.com names in its own canonical links. Pages
// answers a prerendered route only at its trailing-slash form and 308s the bare
// one, so a destination without the slash is a two-hop chain.
export const CENTRAL_ORIGIN = 'https://www.testifysec.com';

// The CI/lock blog moved to testifysec.com/blog (judge#11965). Each post keeps
// its slug there, and the central copies carry the 2026-09-29 corrections in
// their text and editorial notes. testifysec.com has no tag, author or archive
// pages, so those listings go to the blog index. The RSS and Atom feeds have
// no central counterpart and are deliberately absent.
export const BLOG_ROUTES: Readonly<Record<string, string>> = {
  '/blog': '/blog',
  '/blog/slsa-level-3-in-75-minutes': '/blog/slsa-level-3-in-75-minutes',
  '/blog/signed-record-we-didnt-have-in-march': '/blog/signed-record-we-didnt-have-in-march',
  '/blog/archive': '/blog',
  '/blog/authors': '/blog',
  '/blog/tags': '/blog',
  '/blog/tags/ai-agents': '/blog',
  '/blog/tags/ci': '/blog',
  '/blog/tags/cilock': '/blog',
  '/blog/tags/slsa': '/blog',
  '/blog/tags/supply-chain': '/blog',
};

/** The final central URL for a route: www host, trailing slash. */
export function centralUrl(route: string): string {
  const path = route.replace(/\/+$/, '');
  return CENTRAL_ORIGIN + path + '/';
}

/** A request path reduced to the key the route tables use. */
export function legacyKey(pathname: string): string {
  return pathname.replace(/\/index(?:\.html)?\/?$/, '')
    .replace(/\.html$/, '').replace(/\/$/, '');
}

/** The central route a retired cilock.dev path moved to, or null. */
export function movedRoute(docs: Readonly<Record<string, string>>, pathname: string): string | null {
  const key = legacyKey(pathname);
  if (key === '/docs') return '/docs/cilock';
  if (Object.hasOwn(docs, key)) return docs[key];
  if (Object.hasOwn(BLOG_ROUTES, key)) return BLOG_ROUTES[key];
  return null;
}

/** One-hop destination for a retired cilock.dev URL, query and fragment kept. */
export function movedDestination(docs: Readonly<Record<string, string>>, source: URL): URL | null {
  const route = movedRoute(docs, source.pathname);
  if (!route) return null;
  const destination = new URL(centralUrl(route));
  destination.search = source.search;
  destination.hash = source.hash;
  return destination;
}
