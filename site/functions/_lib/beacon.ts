/**
 * Input guards for the anonymous analytics write path (judge#12624).
 *
 * /cl/e and the page-load middleware write caller-controlled strings into D1
 * and Analytics Engine. These helpers bound what a caller can put there and
 * who may call the beacon at all. No relative imports: the node --test runner
 * loads this file directly.
 */

/** Largest beacon body we read. The real client sends well under 1 KiB. */
export const BEACON_MAX_BYTES = 4096;

/** Free-text column caps (user agent, referer, path). */
export const UA_MAX = 512;
export const URLISH_MAX = 256;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * The beacon is posted by our own page script with navigator.sendBeacon, which
 * sends an Origin header. Accept exactly the request's own origin. With no
 * Origin header, accept only a browser-declared same-origin fetch; a non-browser
 * client gets nothing it could not get by faking these, but a cross-site page
 * can no longer write through a visitor's browser.
 */
export function beaconFromAllowedOrigin(req: Request): boolean {
  const own = new URL(req.url).origin;
  const origin = req.headers.get('origin');
  if (origin !== null) return origin === own;
  return req.headers.get('sec-fetch-site') === 'same-origin';
}

/**
 * Reads at most `max` BYTES of the request body and returns it as UTF-8, or
 * null when the body is larger. The stream is read chunk by chunk and
 * cancelled at the first byte past the cap, so a body without Content-Length
 * (or one that lies about it) is never buffered whole.
 */
export async function readBoundedBody(req: Request, max: number): Promise<string | null> {
  const declared = req.headers.get('content-length');
  if (declared !== null && Number(declared) > max) return null;
  if (!req.body) return '';
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return new TextDecoder().decode(buf);
}

/** A cl_vid / cl_sid value as minted by crypto.randomUUID(), else ''. */
export function boundedId(v: string | null | undefined): string {
  const s = String(v ?? '').toLowerCase();
  return UUID.test(s) ? s : '';
}

export function boundedText(v: unknown, max: number): string {
  if (v === null || v === undefined) return '';
  return String(v).slice(0, max);
}

/** First-party tracking cookie. Page JS never reads cl_vid/cl_sid. */
export function trackingCookie(name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Path=/; Max-Age=${maxAge}; SameSite=Lax; Secure; HttpOnly`;
}

/** The internal dashboard lives at /dash and below; /dashx is a public path. */
export function isInternalPath(p: string): boolean {
  return p === '/dash' || p.startsWith('/dash/');
}

/** SQL twin of isInternalPath for a `path` column. */
export const INTERNAL_PATH_SQL = `(path = '/dash' OR path LIKE '/dash/%')`;
