#!/usr/bin/env node
/**
 * publish-release.mjs — UPLOAD a cilock.dev release to Cloudflare R2.
 *
 * Given a local directory of release artifacts and a version, this script:
 *   1. Uploads the artifacts to the R2 bucket (default cilock-dist) under
 *      <version>/<file>, via the S3 API (rclone).
 *   2. Writes/updates manifest.json with the new version. Only when the version
 *      becomes "latest" (not a pre-release, and >= the live manifest.latest by
 *      semver) does it move the "latest" pointer and promote the version-agnostic
 *      files (install.sh{,.sig,.cert}, install.ps1, the release policy) to canonical root keys.
 *   3. Writes a per-version `verification` block into manifest.json indexing the
 *      OFFLINE-verification material the release publishes alongside the binaries
 *      (the signed policy, the Fulcio CA + Root CA `fulcio-roots.pem`, the TSA
 *      `tsa-chain.pem`, and each binary's per-step DSSE envelopes and required
 *      inventory companions with sha256s). This lets a PUBLIC downloader run
 *      `cilock verify --platform-url ""` with no platform/tenant/Archivista access.
 *
 * VERIFICATION (the publish gate) is still the CALLER's responsibility. In the
 * release fan-out (.github/workflows/release-fanout.yml) the `verify` job verifies
 * every binary ONLINE against the platform-trust policy (`cilock verify
 * --platform-url --enable-archivista`, attestations pulled from Archivista by
 * subject digest) and BLOCKS publish on any failure — this script runs only after
 * that gate. The `verification` block this script writes is the material for a
 * DOWNLOADER's later offline re-verify, NOT a gate on this upload.
 *
 * Usage:
 *   node scripts/publish-release.mjs --dir ./dist/v1.2.0 --version v1.2.0 [options]
 *   npm run publish:release -- --dir ./dist/v1.2.0 --version v1.2.0
 *
 * Options:
 *   --dir <path>        Directory of release artifacts (required).
 *   --version <vX.Y.Z>  Release version (required).
 *   --commit <sha>      Full 40-hex source commit the release was built from
 *                       (required). Recorded as the version's "commit" in
 *                       manifest.json; install.sh prints it as the verify
 *                       command's `-s sha1:<commit>` seed.
 *   --bucket <name>     R2 bucket (default: cilock-dist).
 *   --prefix <p>        Publish under p/ in the bucket: p/manifest.json and
 *                       p/<version>/<file>, never a root key. A release
 *                       rehearsal publishes under rehearsal/<run>-<attempt>
 *                       so the root manifest, latest and install.sh never
 *                       see it and a rebuild of the same commit overwrites
 *                       nothing; --latest with a prefix refuses.
 *   --policy <file>     Release policy file in --dir to publish (default:
 *                       release-policy.json). Uploaded to policy/<file>.
 *   --latest            Require this version to become "latest" (default: it does
 *                       when it is not a pre-release and >= the live latest;
 *                       --latest refuses otherwise; --no-latest to skip).
 *   --dry-run           Plan only; perform no R2 writes.
 *   --remote / --local  accepted for compatibility; ignored.
 *
 * R2 credentials (env, required): R2_S3_ACCESS_KEY_ID / R2_S3_SECRET_ACCESS_KEY /
 *   R2_S3_ENDPOINT. Objects upload with rclone; manifest.json is read and
 *   written through the S3 API directly so its write can be conditional
 *   (#12622). The wrangler fallback is gone: it cannot make that write
 *   conditional.
 */

import { spawnSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';


function parseArgs(argv) {
  const out = { bucket: 'cilock-dist', prefix: '', policy: 'release-policy.json', target: '--remote', latest: undefined, dryRun: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case '--dir': out.dir = argv[++i]; break;
      case '--version': out.version = argv[++i]; break;
      case '--commit': out.commit = argv[++i]; break;
      case '--bucket': out.bucket = argv[++i]; break;
      case '--prefix': out.prefix = argv[++i]; if (!out.prefix) die('--prefix needs a value (omit the flag for the bucket root)'); break;
      case '--policy': out.policy = argv[++i]; break;
      case '--latest': out.latest = true; break;
      case '--no-latest': out.latest = false; break;
      case '--dry-run': out.dryRun = true; break;
      case '--remote': out.target = '--remote'; break;
      case '--local': out.target = '--local'; break;
      default: die(`unknown argument: ${a}`);
    }
  }
  return out;
}

function die(msg) {
  console.error(`publish-release: ERROR: ${msg}`);
  process.exit(1);
}

function run(cmd, args, opts = {}) {
  console.log(`+ ${cmd} ${args.join(' ')}`);
  const r = spawnSync(cmd, args, { stdio: 'inherit', ...opts });
  if (r.error) die(`failed to run ${cmd}: ${r.error.message}`);
  return r.status ?? 1;
}

function sha256Hex(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

function inventoryStatement(payload) {
  // Native parsing validates grammar first. Scan byte offsets, not a reserialized
  // object: internal whitespace, escapes and UTF-8 are part of the commitment.
  const statement = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(payload));
  if (!statement || Array.isArray(statement) || typeof statement !== 'object') throw new Error('expected statement object');
  let i = 0;
  let predicateBytes;
  const whitespace = () => {
    while ([0x20, 0x09, 0x0a, 0x0d].includes(payload[i])) i++;
  };
  const string = () => {
    const start = i++;
    while (payload[i] !== 0x22) {
      if (payload[i] === 0x5c) i++;
      i++;
    }
    const value = JSON.parse(payload.subarray(start, ++i).toString('utf8'));
    for (const char of value) {
      const code = char.codePointAt(0);
      if (code >= 0xd800 && code <= 0xdfff) throw new Error('unpaired Unicode surrogate');
    }
    return value;
  };
  const value = (depth) => {
    if (depth > 128) throw new Error('JSON nesting exceeds 128');
    whitespace();
    const token = payload[i];
    if (token === 0x22) { string(); return; }
    if (token === 0x7b || token === 0x5b) {
      const object = token === 0x7b;
      const end = object ? 0x7d : 0x5d;
      const keys = new Set();
      i++;
      whitespace();
      while (payload[i] !== end) {
        let key;
        if (object) {
          key = string();
          if (keys.has(key)) throw new Error('duplicate JSON key');
          keys.add(key);
          whitespace();
          i++; // Colon; grammar has already been checked by JSON.parse.
          whitespace();
        }
        const start = i;
        value(depth + 1);
        if (depth === 0 && key === 'predicate') predicateBytes = payload.subarray(start, i);
        whitespace();
        if (payload[i] === end) break;
        i++; // Comma.
        whitespace();
      }
      i++;
      return;
    }
    while (i < payload.length && ![0x20, 0x09, 0x0a, 0x0d, 0x2c, 0x7d, 0x5d].includes(payload[i])) i++;
  };
  value(0);
  if (!predicateBytes || !statement.predicate || Array.isArray(statement.predicate) || typeof statement.predicate !== 'object') {
    throw new Error('expected inventory predicate object');
  }
  return { statement, predicateBytes };
}

// Tools published through this lane (release-fanout.yml builds + verifies each).
// The download UIs and install.sh stay cilock-only by design. They filter by
// the cilock- name prefix; jctl's front door is the platform /tools page,
// jade (darwin only, the factory ratification signer, #16342) has none, and
// cilock_action-* (the GitHub Action's binary; the underscore keeps it out of
// every cilock- filter) is fetched only by the action's shim.
const TOOLS = ['cilock', 'jctl', 'jade', 'cilock_action'];
const TOOL_ALT = TOOLS.join('|');

/** tool/os/arch parsed from <tool>-<version>-<os>-<arch>.tar.gz; nulls for non-binaries. */
function parseBinaryName(name) {
  const m = new RegExp(`^(${TOOL_ALT})-[^-]+(?:-[^-]+)*?-(\\w+)-(\\w+)\\.(?:tar\\.gz|tgz|zip)$`).exec(name);
  return m ? { tool: m[1], os: m[2], arch: m[3] } : { tool: null, os: null, arch: null };
}

function isBinaryTarball(name) {
  const { os } = parseBinaryName(name);
  return os !== null;
}

/** A simple "is a pre-release" check: any version with a hyphen (e.g. -rc1, -beta). */
function isPrerelease(version) {
  return version.includes('-');
}

/** Semver precedence of two `[v]X.Y.Z[-pre]` strings: <0, 0, >0; null if either is not semver. */
function compareSemver(a, b) {
  const parse = (s) => /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?$/.exec(s ?? '');
  const x = parse(a), y = parse(b);
  if (!x || !y) return null;
  for (let i = 1; i <= 3; i++) if (Number(x[i]) !== Number(y[i])) return Number(x[i]) - Number(y[i]);
  if (!x[4] || !y[4]) return (x[4] ? -1 : 0) - (y[4] ? -1 : 0); // a release outranks its pre-releases
  const p = x[4].split('.'), q = y[4].split('.');
  for (let i = 0; i < Math.max(p.length, q.length); i++) {
    if (p[i] === undefined || q[i] === undefined) return p[i] === undefined ? -1 : 1;
    const pn = /^\d+$/.test(p[i]), qn = /^\d+$/.test(q[i]);
    if (pn && qn && Number(p[i]) !== Number(q[i])) return Number(p[i]) - Number(q[i]);
    if (pn !== qn) return pn ? -1 : 1;
    if (!pn && p[i] !== q[i]) return p[i] < q[i] ? -1 : 1;
  }
  return 0;
}

// decideLatest: may this publish move manifest.latest and the bucket-ROOT
// install.sh + policy? Only a release that is not a pre-release and is at least
// the current latest by semver (equal = a re-drive converging its own root
// files). An rc or a lower version still lands under <version>/ and in
// manifest.versions, so `CILOCK_VERSION=<it>` installs keep working (#12606,
// #12609). An explicit --latest that cannot be honoured refuses.
function decideLatest(version, flag, currentLatest) {
  if (flag === false) return false;
  let why = null;
  if (isPrerelease(version)) why = 'is a pre-release';
  else if (currentLatest && compareSemver(version, currentLatest) < 0) why = `is lower than manifest.latest=${currentLatest}`;
  if (why && flag === true) die(`--latest refused: ${version} ${why}`);
  if (why) console.log(`   latest:        not promoted — ${version} ${why}`);
  return !why;
}

// buildVerification assembles the per-version `verification` block that lets a
// downloader run `cilock verify --platform-url ""` FULLY OFFLINE — no platform,
// tenant, or Archivista access. It references the published trust material and
// the per-binary DSSE attestation envelopes (BOTH the source-git and build
// envelopes are required for the verify to pass), each with its sha256.
//
//   policy      — canonical root key for the signed release policy.
//   fulcioRoots — <version>/fulcio-roots.pem (Fulcio CA + platform Root CA).
//   tsaChain    — <version>/tsa-chain.pem (RFC3161 TSA cert chain).
//   attestations[] — one entry per binary, with source-git + build, optional sign,
//                    and all required inventory envelopes + sha256s.
//
// Required envelopes and detached companions fail closed before any upload.
// This checks transport completeness, not signatures or policy: those remain
// the caller's verification gate. A local file is never proof of Archivista upload.
function buildVerification(dir, allFiles, version, policyName) {
  const v = {};
  // The canonical policy/<file> key is a mutable latest pointer. Verification
  // for a release must remain bound to that release's immutable policy object.
  if (allFiles.includes(policyName)) v.policy = `${version}/${policyName}`;
  if (allFiles.includes('fulcio-roots.pem')) v.fulcioRoots = `${version}/fulcio-roots.pem`;
  if (allFiles.includes('tsa-chain.pem')) v.tsaChain = `${version}/tsa-chain.pem`;

  const binaries = allFiles.filter(isBinaryTarball);
  const attestations = [];
  for (const tarball of binaries) {
    const { os, arch } = parseBinaryName(tarball);
    const prefix = tarball.replace(/\.(tar\.gz|tgz|zip)$/, '');
    const envelopes = [];
    const steps = ['source-git', 'build'];
    if (allFiles.includes(`${prefix}.sign.att.json`)) steps.push('sign');
    for (const step of steps) {
      const name = `${prefix}.${step}.att.json`;
      if (!allFiles.includes(name)) die(`${tarball}: missing required envelope ${name}`);
      envelopes.push({ step, file: `${version}/${name}`, sha256: sha256Hex(join(dir, name)) });
      const parent = JSON.parse(Buffer.from(JSON.parse(readFileSync(join(dir, name), 'utf8')).payload, 'base64').toString('utf8'));
      for (const kind of ['material', 'product']) {
        const att = parent.predicate?.attestations?.find((a) => a.type === `https://aflock.ai/attestations/${kind}/v0.3`);
        const ref = att?.attestation?.inventory;
        if (!ref) continue; // Inline or empty captured set.
        const inventoryType = 'https://aflock.ai/attestations/file-inventory/v0.1';
        if (ref.schema !== inventoryType || ref.kind !== kind || ref.state !== 'detached') {
          die(`${name}: invalid ${kind} inventory; release chain details must be retained`);
        }
        const companion = `${name}-${kind}-inventory.json`;
        if (!allFiles.includes(companion)) die(`${name}: missing required inventory ${companion}`);
        let statement, predicateBytes;
        try {
          ({ statement, predicateBytes } = inventoryStatement(Buffer.from(JSON.parse(readFileSync(join(dir, companion), 'utf8')).payload, 'base64')));
        } catch (error) {
          die(`${companion}: invalid inventory statement: ${error.message}`);
        }
        if (statement.predicateType !== inventoryType || statement.predicate?.schema !== inventoryType || statement.predicate?.kind !== kind ||
            !Number.isSafeInteger(ref.bytes) || ref.bytes < 1 || ref.bytes > 64 * 1024 * 1024 || predicateBytes.length !== ref.bytes ||
            createHash('sha256').update(predicateBytes).digest('hex') !== ref.digest ||
            !Number.isSafeInteger(ref.fileCount) || ref.fileCount < 1 || ref.fileCount > 1000000 ||
            !Array.isArray(statement.predicate.entries) || statement.predicate.entries.length !== ref.fileCount ||
            !statement.subject?.some((s) => s.name === `inventory:${kind}` && s.digest?.sha256 === ref.digest)) {
          die(`${companion}: inventory does not match its parent reference`);
        }
        // Existing download consumers fetch every envelopes[] entry. Keep the
        // companion here, not in an optional field that older consumers ignore.
        envelopes.push({ step, kind, predicateType: inventoryType, file: `${version}/${companion}`, sha256: sha256Hex(join(dir, companion)) });
      }
    }
    // A command-run/v0.3 skeleton names its trace by digest (_meta.trace) and the
    // verifier refuses it when the companion envelope is not beside it, so a
    // downloader's offline verify needs the companion as much as the parent.
    for (const env of [...envelopes]) {
      if (env.kind) continue;
      const name = env.file.slice(version.length + 1);
      const parent = JSON.parse(Buffer.from(JSON.parse(readFileSync(join(dir, name), 'utf8')).payload, 'base64').toString('utf8'));
      const run = parent.predicate?.attestations?.find((a) => /^https:\/\/aflock\.ai\/attestations\/command-run\/v0\.[23]$/.test(a.type));
      const ref = run?.attestation?._meta?.trace;
      if (!ref) continue; // Inline trace: nothing detached.
      const companion = `${name}-command-run-command-run-trace.json`;
      if (!allFiles.includes(companion)) die(`${name}: missing required trace companion ${companion}`);
      let statement;
      try {
        statement = JSON.parse(Buffer.from(JSON.parse(readFileSync(join(dir, companion), 'utf8')).payload, 'base64').toString('utf8'));
      } catch (error) {
        die(`${companion}: invalid trace companion statement: ${error.message}`);
      }
      if (!statement.subject?.some((s) => s.name === 'command-run-trace' && s.digest?.sha256 === ref.sha256)) {
        die(`${companion}: trace companion does not match its parent reference`);
      }
      envelopes.push({ step: env.step, kind: 'command-run-trace', predicateType: statement.predicateType, file: `${version}/${companion}`, sha256: sha256Hex(join(dir, companion)) });
    }
    const entry = {
      binary: tarball,
      os,
      arch,
      envelopes,
    };
    attestations.push(entry);
  }
  if (attestations.length > 0) v.attestations = attestations;

  // Only emit the block when it carries something an offline verify can use.
  return Object.keys(v).length > 0 ? v : undefined;
}

// --- main -------------------------------------------------------------------

const opts = parseArgs(process.argv.slice(2));
if (!opts.dir) die('--dir is required');
if (!opts.version) die('--version is required');
if (!existsSync(opts.dir) || !statSync(opts.dir).isDirectory()) die(`--dir not a directory: ${opts.dir}`);
if (compareSemver(opts.version, opts.version) === null) die(`--version is not a [v]X.Y.Z[-pre] semver: ${opts.version}`);
// A prefix is a directory path: segments of [A-Za-z0-9_-] joined by single
// slashes, so no dot segment, no empty segment, and never the root. --latest
// cannot be honoured under a prefix, since latest and the root files are what
// a prefix exists to leave alone.
if (opts.prefix !== '' && !/^[A-Za-z0-9_-]+(\/[A-Za-z0-9_-]+)*$/.test(opts.prefix)) die(`--prefix must be path segments of [A-Za-z0-9_-] joined by '/', got: ${JSON.stringify(opts.prefix)}`);
if (opts.prefix !== '' && opts.latest === true) die(`--latest refused: a publish under --prefix ${opts.prefix}/ never moves latest or the root files`);
if (opts.prefix !== '') opts.latest = false;
// Every key this publish writes is under the prefix (the empty prefix is the
// bucket root, the release layout).
const keyOf = (k) => (opts.prefix === '' ? k : `${opts.prefix}/${k}`);
const MANIFEST_KEY = keyOf('manifest.json');
// 4.5.0 verifies source checks from the commit, so a downloader's verify command
// needs the full commit next to the binary; `cilock version` prints only 8 chars.
if (!/^[0-9a-f]{40}$/.test(opts.commit ?? '')) die(`--commit must be the release's full 40-hex lowercase commit, got: ${JSON.stringify(opts.commit ?? null)}`);

const policyPath = join(opts.dir, opts.policy);
if (!existsSync(policyPath)) die(`release policy not found in --dir: ${policyPath}`);

const allFiles = readdirSync(opts.dir).filter((f) => statSync(join(opts.dir, f)).isFile());
const binaries = allFiles.filter(isBinaryTarball);
if (binaries.length === 0) die(`no binary tarballs ({${TOOLS.join(',')}}-*-<os>-<arch>.tar.gz) found in ${opts.dir}`);

// NOTE: no verification here. The release fan-out's `verify` job already verified
// every binary ONLINE against the platform-trust policy (fail-closed) before this
// script runs. The old offline attestation-sidecar verify-then-upload was an alpha
// pattern and has been removed — this is now strictly an uploader.
console.log(`\n== Publishing ${binaries.length} binaries (verified upstream) ==`);

// --- Stage 2: plan the upload + manifest -----------------------------------

console.log(`\n== Stage 2: PLAN upload to r2://${opts.bucket} ==`);

// Version-agnostic root promotions: name in --dir -> canonical root key.
const rootPromotions = {
  'install.sh': 'install.sh',
  'install.ps1': 'install.ps1',
  'install.sh.sig': 'install.sh.sig',
  'install.sh.cert': 'install.sh.cert',
  [opts.policy]: `policy/${opts.policy}`,
};

// Versioned files: everything in --dir lands at <version>/<file>.
const manifestFiles = allFiles.map((name) => {
  const { os, arch } = parseBinaryName(name);
  const entry = { name, sha256: sha256Hex(join(opts.dir, name)), size: statSync(join(opts.dir, name)).size };
  if (os) entry.os = os;
  if (arch) entry.arch = arch;
  return entry;
});

const verification = buildVerification(opts.dir, allFiles, opts.version, opts.policy);
// `commit` is additive (schema stays 1; older consumers ignore it) and sits
// before `files`: install.sh reads it from the version object's own text.
const newVersion = { version: opts.version, commit: opts.commit, released: new Date().toISOString(), files: manifestFiles };
// Per-version offline-verification material (trust roots + per-binary envelopes).
// Backward-compatible: a consumer that doesn't know the field (install.sh reads
// only `latest` + per-file sha256) ignores it. Omitted entirely when absent.
if (verification) newVersion.verification = verification;


const attestedBinaries = verification?.attestations?.length ?? 0;
console.log(`   version:       ${opts.version}`);
console.log(`   commit:        ${opts.commit}`);
console.log(`   files:         ${allFiles.length} -> ${opts.version}/<file>`);
console.log(`   root promote (if latest):  ${Object.entries(rootPromotions).filter(([k]) => allFiles.includes(k)).map(([k, v]) => `${k}->${v}`).join(', ') || '(none present)'}`);
console.log(`   verification:  ${verification ? `policy=${verification.policy ?? '-'} fulcioRoots=${verification.fulcioRoots ? 'yes' : 'no'} tsaChain=${verification.tsaChain ? 'yes' : 'no'} attestedBinaries=${attestedBinaries}` : '(none — no trust/envelopes in --dir)'}`);
console.log(`   latest:        ${opts.latest === false || isPrerelease(opts.version) ? 'no (pre-release or --no-latest)' : 'if >= the live manifest.latest (decided before upload)'}`);

if (opts.dryRun) {
  console.log('\n--dry-run: stopping before any R2 write.');
  console.log('\nManifest entry that WOULD be written:');
  console.log(JSON.stringify(newVersion, null, 2));
  process.exit(0);
}

// --- Stage 3: upload --------------------------------------------------------

console.log('\n== Stage 3: UPLOAD ==');

// Upload backend: the S3 API. R2 "Object Read & Write" tokens are S3
// credentials; objects go up with rclone (--s3-no-check-bucket: the token can
// write objects but not create/inspect the bucket).
const s3 = {
  // .trim(): a secret set via an interactive `gh secret set` prompt can pick up
  // a trailing newline, which corrupts the SigV4 signature and yields an opaque
  // S3 "403 Forbidden" — so normalize defensively.
  keyId: (process.env.R2_S3_ACCESS_KEY_ID || '').trim(),
  secret: (process.env.R2_S3_SECRET_ACCESS_KEY || '').trim(),
  endpoint: (process.env.R2_S3_ENDPOINT || '').trim(),
};
const useS3 = Boolean(s3.keyId && s3.secret && s3.endpoint);
const rcloneEnv = useS3
  ? {
      ...process.env,
      RCLONE_CONFIG_R2_TYPE: 's3',
      RCLONE_CONFIG_R2_PROVIDER: 'Cloudflare',
      RCLONE_CONFIG_R2_ACCESS_KEY_ID: s3.keyId,
      RCLONE_CONFIG_R2_SECRET_ACCESS_KEY: s3.secret,
      RCLONE_CONFIG_R2_ENDPOINT: s3.endpoint,
    }
  : null;
console.log('   upload backend: rclone (S3 API); manifest: S3 API, conditional');

function r2Put(localPath, key) {
  const status = run('rclone', ['copyto', '--s3-no-check-bucket', localPath, `R2:${opts.bucket}/${key}`], { env: rcloneEnv });
  if (status !== 0) die(`upload failed for ${key} (exit ${status}) — bucket may be partially updated; re-run to converge.`);
}

// The manifest is a read-modify-write, so it goes through the S3 API directly
// with a conditional PUT (If-Match on the ETag read in 3a, If-None-Match: * on
// a first publish). Two publishers that read the same manifest cannot both
// write: the second gets 412 and refuses, instead of dropping the first's
// version (#12622). Neither `rclone copyto` nor `wrangler r2 object put` can
// send those headers, so a publish without the S3 credentials refuses before
// it uploads anything.
if (!useS3) die('the manifest needs a conditional write through the R2 S3 API; set R2_S3_ACCESS_KEY_ID, R2_S3_SECRET_ACCESS_KEY and R2_S3_ENDPOINT');

const hmac = (key, data) => createHmac('sha256', key).update(data).digest();
const sha256 = (data) => createHash('sha256').update(data).digest('hex');

// s3Request signs one path-style request with SigV4 (region "auto", as R2
// expects) and returns { status, etag, body }. Network errors refuse.
// accept-encoding is pinned to identity: fetch asks for gzip/br by default, a
// compressed answer carries a weak W/"..." ETag, and the If-Match in stage 4
// compares strongly, so a weak tag 412s against an unchanged manifest (#13576).
async function s3Request(method, key, { body = Buffer.alloc(0), headers = {} } = {}) {
  const base = new URL(s3.endpoint);
  const path = `/${[opts.bucket, ...key.split('/')].map(encodeURIComponent).join('/')}`;
  const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
  const day = amzDate.slice(0, 8);
  const payloadHash = sha256(body);
  const signed = { host: base.host, 'x-amz-content-sha256': payloadHash, 'x-amz-date': amzDate };
  const names = Object.keys(signed).sort();
  const canonical = [method, path, '', ...names.map((n) => `${n}:${signed[n]}`), '', names.join(';'), payloadHash].join('\n');
  const scope = `${day}/auto/s3/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonical)].join('\n');
  const kSigning = ['auto', 's3', 'aws4_request'].reduce((k, part) => hmac(k, part), hmac(`AWS4${s3.secret}`, day));
  const signature = createHmac('sha256', kSigning).update(toSign).digest('hex');
  const auth = `AWS4-HMAC-SHA256 Credential=${s3.keyId}/${scope}, SignedHeaders=${names.join(';')}, Signature=${signature}`;
  let res;
  try {
    res = await fetch(new URL(path, base), { method, body: method === 'PUT' ? body : undefined, headers: { 'accept-encoding': 'identity', ...signed, ...headers, authorization: auth } });
  } catch (e) {
    die(`${method} ${key} failed: ${e.message}`);
  }
  return { status: res.status, etag: res.headers.get('etag'), body: Buffer.from(await res.arrayBuffer()) };
}

// 3a. read the live manifest BEFORE any write: the latest decision depends on
// it. Only an absent manifest means a first publish; any other read failure, or
// a manifest that does not parse, refuses rather than start fresh, which would
// drop history and let a lower version take latest.
console.log('\n== Stage 3a: MANIFEST (read) ==');
let manifest = { schema: 1, latest: '', versions: [] };
// readETag is the version stage 4 may replace (null: there was none).
let readETag = null;
const got = await s3Request('GET', MANIFEST_KEY);
if (got.status === 200) {
  if (!got.etag) die(`${MANIFEST_KEY} came back with no ETag; refusing a write it could not make conditional`);
  // Should something on the path still transform the read, its weak tag names
  // the same object; If-Match needs the strong form. This cannot make the write
  // blind: R2 still compares it against the committed object and 412s on any change.
  readETag = got.etag.replace(/^W\//, '');
  if (readETag !== got.etag) console.log(`   read returned a weak ETag ${got.etag}; conditioning the write on ${readETag}`);
  try { manifest = JSON.parse(got.body.toString('utf8')); } catch (e) { die(`existing ${MANIFEST_KEY} is unparseable (${e.message}); refusing to overwrite it`); }
} else if (got.status === 404) {
  console.log('   no existing manifest; creating a new one');
} else {
  die(`could not read ${MANIFEST_KEY} (HTTP ${got.status}); refusing to publish without the current latest`);
}
if (manifest.latest && compareSemver(manifest.latest, manifest.latest) === null) die(`manifest.latest ${JSON.stringify(manifest.latest)} is not semver; refusing to compare against it`);

// A published version is immutable (#15333): customers pin the binary sha256.
// Same version with the same file set and digests is a harmless re-run (it
// converges a half-finished publish); anything else refuses BEFORE the
// versioned objects below overwrite the bytes people pinned.
const digestMap = (files) => JSON.stringify((Array.isArray(files) ? files : []).map((f) => [f?.name, f?.sha256]).sort());
const existingVersion = Array.isArray(manifest.versions) ? manifest.versions.find((v) => v?.version === opts.version) : undefined;
if (existingVersion && digestMap(existingVersion.files) !== digestMap(newVersion.files)) {
  die(`${opts.version} is already published with different file digests; released versions are immutable (customers pin the sha256). Publish a new version (e.g. a new rc number) instead of rebuilding this one.`);
}
const promoteLatest = decideLatest(opts.version, opts.latest, manifest.latest);

// 3b. versioned objects
for (const name of allFiles) r2Put(join(opts.dir, name), keyOf(`${opts.version}/${name}`));

// 4. merge + write the manifest, keeping history. It goes BEFORE the root
// promotions: a failure between the two then leaves the old root installer with
// a manifest that already lists the new version (the installer reads the
// manifest, so that pairing works), never a new installer with an old manifest.
// A re-run converges the root files (#12622).
console.log('\n== Stage 4: MANIFEST (write) ==');
if (manifest.schema !== 1) manifest.schema = 1;
if (!Array.isArray(manifest.versions)) manifest.versions = [];

// Replace any existing entry for this version, then put the new one at the front.
if (existingVersion?.released) newVersion.released = existingVersion.released; // identical re-run keeps the original release time
manifest.versions = manifest.versions.filter((v) => v.version !== opts.version);
manifest.versions.unshift(newVersion);
if (promoteLatest) manifest.latest = opts.version;
manifest.updated = new Date().toISOString();

// Conditional on the version read in 3a: a manifest another publish wrote in
// between answers 412 and nothing is overwritten.
const condition = readETag ? { 'if-match': readETag } : { 'if-none-match': '*' };
const put = await s3Request('PUT', MANIFEST_KEY, {
  body: Buffer.from(JSON.stringify(manifest, null, 2)),
  headers: { 'content-type': 'application/json', ...condition },
});
if (put.status === 412) {
  // Log enough to tell a real concurrent publish from a request bug (#13576).
  const now = await s3Request('HEAD', MANIFEST_KEY);
  const current = now.status === 200 ? now.etag : `none (HEAD ${now.status})`;
  console.error(`publish-release: 412 on ${MANIFEST_KEY}: sent ${Object.entries(condition).map(([k, v]) => `${k}: ${v}`).join(', ')}; current ETag ${current}; response: ${put.body.toString('utf8').slice(0, 2000) || '(empty)'}`);
  die(`${MANIFEST_KEY} changed since it was read (another publish ran concurrently); refusing to overwrite it. Re-run to merge ${opts.version} into the current manifest.`);
}
if (put.status !== 200) die(`writing ${MANIFEST_KEY} failed (HTTP ${put.status}) — versioned objects are uploaded; re-run to converge.`);

// 5. root promotions (installer + policy), only for the new latest: these
// root keys are what the cilock.dev install one-liner runs.
if (promoteLatest && opts.prefix === '') {
  for (const [name, key] of Object.entries(rootPromotions)) {
    if (allFiles.includes(name)) r2Put(join(opts.dir, name), key);
  }
}

console.log(`\nDONE. Published ${opts.version} (${allFiles.length} files). manifest.latest=${manifest.latest}.`);
console.log(`Verify the live manifest:  curl -fsSL https://cilock.dev/manifest.json | jq .`);
