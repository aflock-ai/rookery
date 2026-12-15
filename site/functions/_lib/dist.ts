/**
 * Shared helpers for the release-distribution functions (functions/dl, install.sh,
 * functions/policy). All of these read from the private R2 bucket bound as DIST and
 * log a download event to D1 (binding DB), reusing the cl/e.ts write pattern.
 *
 * The bucket layout is flat-by-version, with a manifest object at the root:
 *
 *   manifest.json                                   <- versions index + "latest" pointer
 *   install.sh                                      <- bootstrap installer (version-agnostic)
 *   install.ps1                                     <- the Windows bootstrap installer
 *   install.sh.sig, install.sh.cert                 <- routed, but no release publishes them yet (#12623)
 *   policy/release-policy.json                    <- verification policy referenced by cilock verify
 *   <version>/cilock-<version>-<os>-<arch>.tar.gz    <- binary tarballs (+ .sig / .pem)
 *   <version>/checksums-sha256.txt(.sig/.pem)
 *   <version>/release-<version>.policy.json
 *   <version>/*-sbom.spdx.json, *.attestation.json, *.vsa.json
 *
 * "/dl/latest/<file>" resolves <file> against manifest.latest's version, so callers
 * never have to know the current version number.
 */

export interface Env {
  DIST?: R2Bucket;
  // Override for the canonical cross-property analytics hub ingest endpoint that
  // logDownload() POSTs download events to. Defaults to ANALYTICS_HUB_DEFAULT.
  CILOCK_ANALYTICS_HUB?: string;
  // SECRET (`wrangler secret put CILOCK_ANALYTICS_HUB_KEY`): the shared HMAC key
  // logDownload signs each event with. It must equal salespot's
  // SALESPOT_INGEST_HMAC_KEY. Unset = download events are not reported at all,
  // which is the correct failure: the hub refuses unsigned writes, so sending
  // them would only produce 401s.
  CILOCK_ANALYTICS_HUB_KEY?: string;
  // The CilockProducer service binding (wrangler.toml [[services]], salespot/deploy/src/producer.ts). Bound, events go
  // through it unsigned and CILOCK_ANALYTICS_HUB_KEY is never read: salespot signs for its own container.
  SALESPOT?: { fetch(input: string, init?: RequestInit): Promise<Response> };
}

/**
 * Canonical cross-property analytics ingest endpoint (see logDownload).
 * salespot IS the sink — every producer (this relay, the testifysec.com and
 * cilock.dev page beacons, and the cilock CLI) now reports here, so the
 * standalone analytics.testifysec.com property can be retired. salespot's
 * /ingest/web accepts this exact wire shape (kind=event/type=dl) and lands
 * downloads as per-day WebMetric counters.
 */
const ANALYTICS_HUB_DEFAULT = 'https://salespot.testifysec.com/ingest/web';
/**
 * Header the hub reads the event signature from.
 *
 * WHAT REPLACED WHAT (judge#8086). This used to be a constant write key sent in
 * the request BODY, described here as "low-security, not a secret — real abuse
 * protection is edge rate-limiting". Both halves were wrong. The key was
 * published in this open-source repository and in the page source of two
 * websites, so it admitted anyone who could read a web page; and no
 * rate-limiting ruleset existed on the hub's zone, so the protection it deferred
 * to was not there either.
 *
 * The hub now requires an HMAC-SHA256 over "<unix seconds>.<body>" under a
 * shared secret, presented as `t=<ts>,v1=<hex>`. This relay is a Pages Function
 * — it runs server-side and CAN hold a secret, which is exactly why the browser
 * beacons were moved behind their own signing proxy rather than given one.
 */
const ANALYTICS_SIGNATURE_HEADER = 'X-Ingest-Signature';

/** One published file inside a version, as recorded in the manifest. */
export interface ManifestFile {
  name: string; // file name only, e.g. cilock-v1.2.0-linux-amd64.tar.gz
  sha256: string; // lowercase hex sha256 of the object bytes
  size?: number; // bytes, optional
  os?: string; // linux|darwin|windows (binary tarballs only)
  arch?: string; // amd64|arm64 (binary tarballs only)
}

export interface ManifestVersion {
  version: string; // e.g. v1.2.0
  released?: string; // ISO-8601 publish timestamp
  files: ManifestFile[];
}

export interface Manifest {
  schema: 1; // manifest schema version
  latest: string; // version string that "latest" resolves to, e.g. v1.2.0
  versions: ManifestVersion[]; // newest-first by convention
  updated?: string; // ISO-8601 of the last manifest write
}

export const MANIFEST_KEY = 'manifest.json';

/**
 * Content-Type for an artifact, keyed off its file name. Defaults to
 * application/octet-stream so unknown artifacts still download safely.
 */
export function contentTypeFor(name: string): string {
  const n = name.toLowerCase();
  if (n.endsWith('.tar.gz') || n.endsWith('.tgz')) return 'application/gzip';
  if (n.endsWith('.zip')) return 'application/zip';
  if (n.endsWith('.json')) return 'application/json';
  if (n.endsWith('.txt') || n.endsWith('.sig') || n.endsWith('.pem') || n.endsWith('.cert'))
    return 'text/plain; charset=utf-8';
  if (n.endsWith('.sh')) return 'text/x-shellscript; charset=utf-8';
  // irm | iex reads text; a binary type would make Invoke-RestMethod return bytes.
  if (n.endsWith('.ps1')) return 'text/plain; charset=utf-8';
  // The APT and DNF repositories (/apt, /rpm) and their key (/cilock.asc).
  if (n === 'cilock.asc') return 'application/pgp-keys';
  if (n.endsWith('.asc') || n.endsWith('.gpg')) return 'application/pgp-signature';
  if (n.endsWith('.deb')) return 'application/vnd.debian.binary-package';
  if (n.endsWith('.rpm')) return 'application/x-rpm';
  if (n.endsWith('.xml')) return 'application/xml';
  if (n.endsWith('.gz')) return 'application/gzip';
  if (n.endsWith('.bz2')) return 'application/x-bzip2';
  if (n.endsWith('.xz')) return 'application/x-xz';
  if (n.endsWith('.sources') || n.endsWith('.repo')) return 'text/plain; charset=utf-8';
  return 'application/octet-stream';
}

/**
 * Copies an object's stored HTTP metadata onto `headers`, then settles the
 * Content-Type. A stored type wins only when it says something:
 * application/octet-stream is what rclone stores for an extension it has no type
 * for, and keeping it served /install.sh as a binary download (judge#12625), so
 * a missing or generic stored type yields to contentTypeFor(name).
 */
export function writeStoredMetadata(obj: R2Object, headers: Headers, name: string): void {
  obj.writeHttpMetadata(headers);
  const stored = (headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  if (!stored || stored === 'application/octet-stream') headers.set('content-type', contentTypeFor(name));
}

/** True for artifacts that should download with a Content-Disposition: attachment. */
export function isAttachment(name: string): boolean {
  const n = name.toLowerCase();
  return n.endsWith('.tar.gz') || n.endsWith('.tgz') || n.endsWith('.zip');
}

/** Pull a "vX.Y.Z" (or "X.Y.Z") version token out of an R2 key, or null. */
export function versionFromKey(key: string): string | null {
  const seg = key.split('/')[0];
  return /^v?\d+\.\d+/.test(seg) ? seg : null;
}

// Keyed on the bucket binding as well as time, so a cached manifest is only ever
// answered for the bucket it was read from.
let manifestCache: { at: number; bucket: R2Bucket; manifest: Manifest } | null = null;
const MANIFEST_TTL_MS = 30_000;

/** Load + parse the manifest from R2, with a short in-isolate cache. */
export async function loadManifest(env: Env): Promise<Manifest | null> {
  if (!env.DIST) return null;
  const now = Date.now();
  if (manifestCache && manifestCache.bucket === env.DIST && now - manifestCache.at < MANIFEST_TTL_MS) {
    return manifestCache.manifest;
  }
  const obj = await env.DIST.get(MANIFEST_KEY);
  if (!obj) return null;
  try {
    const manifest = (await obj.json()) as Manifest;
    manifestCache = { at: now, bucket: env.DIST, manifest };
    return manifest;
  } catch {
    return null;
  }
}

/**
 * True when `key` is exactly "<version>/<name>" and the manifest lists <name>
 * under <version>. The publisher records every versioned upload in the manifest
 * (scripts/publish-release.mjs, Stage 2/3), so this is the set of objects that
 * were published; anything else in the bucket was not (judge#12621).
 */
export function manifestLists(manifest: Manifest, key: string): boolean {
  const slash = key.indexOf('/');
  if (slash <= 0) return false;
  const version = key.slice(0, slash);
  const name = key.slice(slash + 1);
  const entry = Array.isArray(manifest.versions) ? manifest.versions.find((v) => v?.version === version) : undefined;
  return !!entry && Array.isArray(entry.files) && entry.files.some((f) => f?.name === name);
}

/**
 * The manifest response served at both /manifest.json and /dl/manifest.json.
 *
 * Cross-origin readable (`Access-Control-Allow-Origin: *`): the platform's
 * "Download cilock" page fetches it from another origin, and without the
 * header the browser blocks the read, so the page always reported the
 * manifest unreachable (judge#6005). The manifest is public and the request
 * carries no credential, so a wildcard exposes nothing a plain GET does not.
 */
export function manifestResponse(manifest: Manifest, method: string): Response {
  return new Response(method === 'HEAD' ? null : JSON.stringify(manifest), {
    status: 200,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'public, max-age=60',
      'access-control-allow-origin': '*',
    },
  });
}

/**
 * Log a download event to the canonical cross-property analytics sink
 * (salespot.testifysec.com/ingest/web), best-effort and non-blocking. Downloads no
 * longer go to a local D1 table; salespot is the single source of truth for
 * cross-property analytics.
 *
 * A download is an AGGREGATE functional count — we send NO visitor PII (no cookies, no
 * visitor_id/session_id). The sink treats type='dl' as a consent-exempt aggregate, derives
 * country from request.cf of this POST, and parses the asset filename
 * (cilock-<version>-<os>-<arch>.tar.gz) for version/os/arch display. Failures are
 * swallowed (logged) so a hub outage never breaks a download.
 *
 * Reporting is CREDENTIALED (judge#8086): each event is signed with
 * CILOCK_ANALYTICS_HUB_KEY. Without that secret the event is not sent — the hub
 * refuses unsigned writes, so an unsigned POST would be nothing but a 401 and a
 * misleading log line.
 */
export function logDownload(
  context: { env: Env; waitUntil: (p: Promise<unknown>) => void; request: Request },
  rec: { path: string; asset: string; version: string | null },
): void {
  const endpoint = context.env.CILOCK_ANALYTICS_HUB || ANALYTICS_HUB_DEFAULT;
  // `query` carries the asset key/filename; the hub parses os/arch/version from it.
  const asset = (rec.asset.split('/').pop() || rec.asset).slice(0, 256);
  const body = JSON.stringify({
    source: 'cilock.dev',
    kind: 'event',
    type: 'dl',
    path: rec.path.slice(0, 256),
    query: asset,
  });

  console.log(`DOWNLOAD ${JSON.stringify({ asset, version: rec.version, endpoint })}`);
  relayHubEvent(context, body, 'DOWNLOAD');
}

/**
 * The download page itself. cilock.dev serves it at /download (Docusaurus,
 * with or without the trailing slash). Exact match: the path comes from the
 * beacon body, so anything looser would count other pages.
 */
export function isDownloadPagePath(path: string): boolean {
  return path === '/download' || path === '/download/';
}

/**
 * Relay one human /download page view to salespot as an AGGREGATE counter
 * event (kind=event, type=pv_download), so salespot can show download-page
 * visits per day next to the binary downloads logDownload reports. Like
 * logDownload it carries NO visitor identity: no visitor/session id, no IP, no
 * user agent, no referer. Fixed body, fire-and-forget, never blocks the page.
 */
export function logDownloadPageView(context: { env: Env; waitUntil: (p: Promise<unknown>) => void }): void {
  logPageView(context, 'pv_download', false);
}

/**
 * The pages whose human views salespot counts per day. A fixed set matched exactly: the path comes from the beacon
 * body, so anything looser would let a caller count any page. salespot maps
 * each type to its WebMetric kind (internal/webingest).
 */
const COUNTED_PAGES: Record<string, PageViewType> = {
  '/': 'pv_home',
  '/download': 'pv_download',
  '/download/': 'pv_download',
  '/getting-started/installation': 'pv_install_docs',
  '/getting-started/installation/': 'pv_install_docs',
};

export type PageViewType = 'pv_home' | 'pv_download' | 'pv_install_docs';

/** The counter a page view belongs to, or null for a page that is not counted. */
export function pageViewCounter(path: string): PageViewType | null {
  return Object.prototype.hasOwnProperty.call(COUNTED_PAGES, path) ? COUNTED_PAGES[path] : null;
}

/**
 * Relay one human view of a counted page to salespot as an identity-free
 * daily counter event: fixed body, no visitor or session id, no IP, no user
 * agent, no referer. A view by a visitor the site classifies as internal
 * carries audience=internal so salespot keeps it out of the Funnel; any other
 * view's body is unchanged.
 */
export function logPageView(context: { env: Env; waitUntil: (p: Promise<unknown>) => void }, type: PageViewType, internal: boolean): void {
  // One literal body per counter: salespot's wire-contract test reads these
  // bodies out of this file, so every type this function can send is on record.
  const aud = internal ? { audience: 'internal' } : {};
  switch (type) {
    case 'pv_home': {
      const body = JSON.stringify({ source: 'cilock.dev', kind: 'event', type: 'pv_home', path: '/', ...aud });
      relayHubEvent(context, body, 'PAGE_VIEW');
      return;
    }
    case 'pv_download': {
      const body = JSON.stringify({ source: 'cilock.dev', kind: 'event', type: 'pv_download', path: '/download', ...aud });
      relayHubEvent(context, body, 'DOWNLOAD_PAGE');
      return;
    }
    case 'pv_install_docs': {
      const body = JSON.stringify({ source: 'cilock.dev', kind: 'event', type: 'pv_install_docs', path: '/getting-started/installation', ...aud });
      relayHubEvent(context, body, 'PAGE_VIEW');
      return;
    }
  }
}

/** Sign and POST one hub event in the background; failures are logged, never thrown. */
function relayHubEvent(context: { env: Env; waitUntil: (p: Promise<unknown>) => void }, body: string, tag: string): void {
  const binding = context.env.SALESPOT;
  if (typeof binding?.fetch === 'function') {
    // The entrypoint takes the path only, signs with salespot's own key and forwards to its own origin.
    context.waitUntil(
      binding
        .fetch(ANALYTICS_HUB_DEFAULT, { method: 'POST', headers: { 'content-type': 'application/json' }, body })
        // A refused event (403, 503) resolves the fetch: say so, or lost download counts go unseen.
        .then((res) => { if (!res.ok) console.log(`${tag}_HUB_REFUSED ${res.status}`); })
        .catch((e) => console.log(`${tag}_HUB_ERR ${String(e)}`)),
    );
    return;
  }
  const secret = context.env.CILOCK_ANALYTICS_HUB_KEY;
  if (!secret) {
    console.log(`${tag}_HUB_SKIP CILOCK_ANALYTICS_HUB_KEY unset; event not reported`);
    return;
  }
  const endpoint = context.env.CILOCK_ANALYTICS_HUB || ANALYTICS_HUB_DEFAULT;
  context.waitUntil(
    signHubEvent(secret, body)
      .then((signature) =>
        fetch(endpoint, {
          method: 'POST',
          headers: { 'content-type': 'application/json', [ANALYTICS_SIGNATURE_HEADER]: signature },
          body,
        }),
      )
      .then(() => undefined)
      .catch((e) => console.log(`${tag}_HUB_ERR ${String(e)}`)),
  );
}

/**
 * Signs one hub event: HMAC-SHA256 over "<unix seconds>.<body>", hex, in the
 * `t=<ts>,v1=<hex>` shape the hub parses.
 *
 * The timestamp is INSIDE the signed string rather than merely alongside it, so
 * an observed signature cannot be re-dated; the hub only accepts a few minutes
 * of skew either way.
 */
export async function signHubEvent(secret: string, body: string, nowSeconds?: number): Promise<string> {
  const ts = nowSeconds ?? Math.floor(Date.now() / 1000);
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${ts}.${body}`));
  const hex = [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `t=${ts},v1=${hex}`;
}

/**
 * Serve a single, version-agnostic file straight from the R2 root (no manifest
 * resolution, no download event). Used by the /install.sh{,.sig,.cert} routes and
 * the /policy/* routes. 404 when the object is absent.
 *
 * Every one of these keys is overwritten when a release is promoted to latest,
 * so none may be cached immutably (judge#12620): a cache revalidates against the
 * ETag after five minutes.
 */
export const ROOT_CACHE_CONTROL = 'public, max-age=300, must-revalidate';

export async function serveRootObject(env: Env, method: string, key: string): Promise<Response> {
  if (!env.DIST) return new Response('Distribution not configured', { status: 503 });
  if (method !== 'GET' && method !== 'HEAD') {
    return new Response('Method Not Allowed', { status: 405, headers: { allow: 'GET, HEAD' } });
  }
  const obj = method === 'HEAD' ? await env.DIST.head(key) : await env.DIST.get(key);
  if (!obj) return new Response('Not Found', { status: 404 });

  const name = key.split('/').pop() || key;
  const headers = new Headers();
  writeStoredMetadata(obj as R2Object, headers, name);
  headers.set('etag', (obj as R2Object).httpEtag);
  if (typeof (obj as R2Object).size === 'number') headers.set('content-length', String((obj as R2Object).size));
  headers.set('cache-control', ROOT_CACHE_CONTROL);
  headers.set('x-content-type-options', 'nosniff');

  if (method === 'HEAD') return new Response(null, { status: 200, headers });
  return new Response((obj as R2ObjectBody).body, { status: 200, headers });
}

/**
 * The APT and DNF repositories live in the same bucket under `apt/` and
 * `rpm/` (scripts/release/publish-linux-repos.sh): /apt/<path> serves
 * `apt/<path>`, /rpm/<path> serves `rpm/<path>`. Nothing here is cached
 * immutably, packages included: a release job that is run again for the same
 * version signs its .rpm files again (an OpenPGP signature carries the
 * signing time), overwrites the same URLs, and publishes repodata with the new
 * checksums. A cache holding the first bytes for a year would fail every
 * install against that repodata. Every object revalidates against its ETag
 * after five minutes (ROOT_CACHE_CONTROL), and the metadata is uploaded last.
 */
/** The R2 key a repository path names, or null for anything that is not a plain file path. */
export function repoKey(prefix: 'apt' | 'rpm', pathname: string): string | null {
  if (!pathname.startsWith(`/${prefix}/`)) return null;
  const rest = pathname.slice(prefix.length + 2);
  if (!rest || rest.endsWith('/')) return null;
  const segments = rest.split('/');
  // Plain file paths only: no empty segments, no dot segments, no encoded
  // separators (the path is matched after URL decoding).
  if (segments.some((s) => s === '' || s === '.' || s === '..' || s.includes('\\') || s.includes('%'))) return null;
  return `${prefix}/${rest}`;
}

export async function serveRepoObject(env: Env, method: string, key: string): Promise<Response> {
  return serveRootObject(env, method, key);
}

/**
 * Stream an R2 object as an HTTP response with correct headers. Used by
 * serveDownload. `immutable` enables long-lived caching for versioned paths.
 */
export function r2Response(obj: R2ObjectBody, name: string, opts: { immutable: boolean }): Response {
  const headers = new Headers();
  writeStoredMetadata(obj, headers, name);
  headers.set('etag', obj.httpEtag);
  if (typeof obj.size === 'number') headers.set('content-length', String(obj.size));
  if (isAttachment(name)) {
    const base = name.split('/').pop() || name;
    headers.set('content-disposition', `attachment; filename="${base}"`);
  }
  headers.set(
    'cache-control',
    opts.immutable ? 'public, max-age=31536000, immutable' : 'public, max-age=300',
  );
  headers.set('x-content-type-options', 'nosniff');
  return new Response(obj.body, { status: 200, headers });
}

/**
 * GET/HEAD /dl/<version>/<file>, /dl/latest/<file> and /dl/manifest.json: the body
 * of functions/dl/[[path]].ts, kept here so node --test can drive it.
 *
 * A file is served only when the manifest lists it under that version
 * (manifestLists). The manifest is read once per request (and cached per isolate
 * by loadManifest), and that same read resolves latest/. A manifest that cannot
 * be read is a 503, never a fall-through to the bucket.
 */
export async function serveDownload(context: {
  request: Request;
  env: Env;
  waitUntil: (p: Promise<unknown>) => void;
}): Promise<Response> {
  const { request, env } = context;
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response('Method Not Allowed', { status: 405, headers: { allow: 'GET, HEAD' } });
  }
  if (!env.DIST) return new Response('Distribution not configured', { status: 503 });

  const url = new URL(request.url);
  // Everything after "/dl/".
  const tail = url.pathname.replace(/^\/dl\//, '').replace(/^\/+/, '');
  if (!tail || tail.endsWith('/')) return new Response('Not Found', { status: 404 });

  const manifest = await loadManifest(env);
  // The manifest is served here too, but it isn't a "download": no event.
  if (tail === MANIFEST_KEY) {
    if (!manifest) return new Response('Not Found', { status: 404 });
    return manifestResponse(manifest, request.method);
  }
  if (!manifest) return new Response('Release manifest unavailable', { status: 503 });

  const isLatest = tail.startsWith('latest/');
  if (isLatest && !manifest.latest) return new Response('Not Found', { status: 404 });
  const key = isLatest ? `${manifest.latest}/${tail.slice('latest/'.length)}` : tail;
  if (!manifestLists(manifest, key)) return new Response('Not Found', { status: 404 });

  const obj = request.method === 'HEAD' ? await env.DIST.head(key) : await env.DIST.get(key);
  if (!obj) return new Response('Not Found', { status: 404 });

  const name = key.split('/').pop() || key;

  if (request.method === 'HEAD') {
    const headers = new Headers();
    writeStoredMetadata(obj as R2Object, headers, name);
    headers.set('etag', (obj as R2Object).httpEtag);
    if (typeof (obj as R2Object).size === 'number') headers.set('content-length', String((obj as R2Object).size));
    // latest/ resolves to a moving target, so it must not be cached immutably.
    headers.set('cache-control', isLatest ? 'public, max-age=300' : 'public, max-age=31536000, immutable');
    return new Response(null, { status: 200, headers });
  }

  // Best-effort, non-blocking. `path` is the request path so the dashboard can
  // group by what users actually hit (latest/... vs the concrete version).
  logDownload(context, { path: url.pathname, asset: key, version: versionFromKey(key) });

  return r2Response(obj as R2ObjectBody, name, { immutable: !isLatest });
}
