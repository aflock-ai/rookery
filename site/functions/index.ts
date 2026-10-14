/**
 * GET /: the homepage, as HTML for browsers and as Markdown for an agent
 * that asks for it with `Accept: text/markdown` (Cloudflare's Markdown for
 * Agents negotiation; the zone is on the Free plan, so the edge cannot convert
 * for us). Everything else falls through to the static page unchanged, and the
 * HTML answer gains Vary: Accept so no cache hands one variant to the other.
 */

import { markdownResponse, prefersMarkdown } from './_lib/markdown';

interface Env {
  ASSETS: Fetcher;
}

export const onRequestGet: PagesFunction<Env> = async (context) => {
  if (prefersMarkdown(context.request.headers.get('accept'))) {
    const markdown = await markdownResponse((request: Request) => context.env.ASSETS.fetch(request), context.request.url);
    if (markdown) return markdown;
  }
  const response = await context.next();
  const headers = new Headers(response.headers);
  headers.append('Vary', 'Accept');
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
};
