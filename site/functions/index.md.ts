/**
 * GET /index.md: the homepage as Markdown, for an agent that asks by path
 * rather than by Accept header (the convention developers.cloudflare.com and
 * testifysec.com use).
 */

import { markdownResponse } from './_lib/markdown';

interface Env {
  ASSETS: Fetcher;
}

export const onRequestGet: PagesFunction<Env> = async (context) =>
  (await markdownResponse((request: Request) => context.env.ASSETS.fetch(request), context.request.url))
  ?? new Response('not found', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
