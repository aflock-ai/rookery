/**
 * Request headers the /t/api/* proxy sends to api.factors.ai.
 *
 * The browser attaches every cilock.dev cookie to a same-site request,
 * including Cloudflare Access's CF_Authorization (a signed Access JWT that the
 * /dash routes accept) and its CF_AppSession/CF_Binding companions. Those, and
 * any Cf-* header, are cilock.dev's own credentials and edge metadata and never
 * go to a third party. Everything else passes through unchanged, so Factors
 * still gets its project Authorization header and its own first-party cookies.
 */

const FACTORS_HOST = 'api.factors.ai';

// Cloudflare Access cookie names all start CF_ (CF_Authorization, CF_AppSession,
// CF_Binding). Cookie names are case-sensitive, but refusing every casing costs
// nothing and closes the question.
const isAccessCookie = (pair: string) => /^cf_/i.test(pair.trim());

export function factorsUpstreamHeaders(incoming: Headers): Headers {
  const headers = new Headers();
  for (const [name, value] of incoming) {
    if (name === 'host' || name.startsWith('cf-')) continue;
    if (name === 'cookie') {
      const kept = value.split(';').map((p) => p.trim()).filter((p) => p && !isAccessCookie(p));
      if (kept.length) headers.set('cookie', kept.join('; '));
      continue;
    }
    headers.set(name, value);
  }
  headers.set('Host', FACTORS_HOST);

  // Preserve the real client IP so Factors' reverse-IP matching works.
  const clientIP = incoming.get('cf-connecting-ip') || incoming.get('x-forwarded-for');
  if (clientIP) {
    headers.set('X-Forwarded-For', clientIP);
    headers.set('X-Real-IP', clientIP);
  }
  return headers;
}
