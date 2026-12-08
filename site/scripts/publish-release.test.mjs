// jade:ring local
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { gzipSync } from 'node:zlib';

const inventoryType = 'https://aflock.ai/attestations/file-inventory/v0.1';
const COMMIT = '0123456789abcdef0123456789abcdef01234567';
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const envelope = (statement) => JSON.stringify({ payloadType: 'application/vnd.in-toto+json', payload: Buffer.from(JSON.stringify(statement)).toString('base64'), signatures: [{ sig: 'fixture' }] });

test('offline manifest carries every required companion and refuses missing/misbound bytes', () => {
  const dir = mkdtempSync(join(tmpdir(), 'release-inventories-'));
  try {
    const write = (name, bytes) => writeFileSync(join(dir, name), bytes);
    write('release-policy.json', '{}');
    const expected = new Map();
    for (const tool of ['cilock', 'jctl', 'jade', 'cilock_action']) {
      const prefix = `${tool}-1.2.3-linux-amd64`;
      write(`${prefix}.tar.gz`, 'archive');
      const names = [];
      for (const step of ['source-git', 'build', 'sign']) {
        const name = `${prefix}.${step}.att.json`;
        names.push(name);
        const attestations = [];
        for (const kind of ['material', 'product']) {
          const predicate = { schema: inventoryType, kind, entries: [{ path: `${tool}/${step}`, fileDigest: 'a'.repeat(64) }] };
          const digest = hash(JSON.stringify(predicate));
          const companion = `${name}-${kind}-inventory.json`;
          names.push(companion);
          write(companion, envelope({ predicateType: inventoryType, subject: [{ name: `inventory:${kind}`, digest: { sha256: digest } }], predicate }));
          attestations.push({ type: `https://aflock.ai/attestations/${kind}/v0.3`, attestation: { inventory: { schema: inventoryType, kind, state: 'detached', digest, bytes: Buffer.byteLength(JSON.stringify(predicate)), fileCount: 1 } } });
        }
        write(name, envelope({ predicateType: 'https://aflock.ai/attestation-collection/v0.1', predicate: { name: step, attestations } }));
      }
      expected.set(`${prefix}.tar.gz`, names);
    }
    const run = () => spawnSync(process.execPath, [new URL('./publish-release.mjs', import.meta.url).pathname, '--dir', dir, '--version', 'v1.2.3', '--commit', COMMIT, '--dry-run'], { encoding: 'utf8' });
    const good = run();
    assert.equal(good.status, 0, good.stderr);
    const manifest = JSON.parse(good.stdout.split('Manifest entry that WOULD be written:\n')[1]);
    assert.equal(manifest.verification.policy, 'v1.2.3/release-policy.json');
    // Every tool the release lane ships gets its offline envelopes, jade included (#16342).
    assert.equal(manifest.verification.attestations.length, expected.size);
    // cilock_action-* (the GitHub Action binary) is parsed as a binary, not a cilock one.
    const action = manifest.files.find((f) => f.name === 'cilock_action-1.2.3-linux-amd64.tar.gz');
    assert.deepEqual([action.os, action.arch], ['linux', 'amd64']);
    for (const att of manifest.verification.attestations) {
      assert.deepEqual(att.envelopes.map((e) => e.file.replace('v1.2.3/', '')), expected.get(att.binary));
      for (const e of att.envelopes) {
        assert.equal(e.sha256, manifest.files.find((f) => `v1.2.3/${f.name}` === e.file).sha256);
        assert.ok(['source-git', 'build', 'sign'].includes(e.step), 'companions must not invent policy steps');
        if (e.kind) assert.equal(e.predicateType, inventoryType);
      }
    }
    const missing = 'jctl-1.2.3-linux-amd64.sign.att.json-material-inventory.json';
    rmSync(join(dir, missing));
    const absent = run();
    assert.notEqual(absent.status, 0, 'a required inventory must not silently disappear from offline verification');
    assert.match(absent.stderr, /missing.*inventory/i);
    write(missing, envelope({ predicateType: inventoryType, predicate: { kind: 'product' }, subject: [] }));
    const mismatched = run();
    assert.notEqual(mismatched.status, 0, 'an unrelated inventory is not a companion');
    assert.match(mismatched.stderr, /inventory.*(match|invalid)/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('companion transport binds exact raw predicate bytes and entry count, not claimed subjects', async (t) => {
  const raw = JSON.stringify({ schema: inventoryType, kind: 'material', entries: [{ path: 'original', fileDigest: 'a'.repeat(64) }] });
  // Non-ASCII is intentional: byte offsets and UTF-16 string offsets differ.
  const noncanonical = `{"entries" : [{"path":"\u00e9/\ud83d\ude80/}\\\"[,\\\\", "fileDigest":"${'a'.repeat(64)}"}],\n "kind":"material", "schema":"${inventoryType}" }`;
  const cases = [
    { name: 'canonical', ok: true },
    { name: 'same-size content tamper', body: raw.replace('original', 'modified') },
    { name: 'whitespace tamper', body: raw.replace('{', '{ ') },
    { name: 'same-size whitespace tamper', raw: raw.replace('{', '{ '), body: raw.replace('}', ' }') },
    { name: 'wrong byte count', ref: { bytes: Buffer.byteLength(raw) + 1 } },
    { name: 'string byte count', ref: { bytes: String(Buffer.byteLength(raw)) } },
    { name: 'missing byte count', ref: { bytes: undefined } },
    { name: 'over-limit byte count', ref: { bytes: 67108865 } },
    { name: 'wrong entry count', ref: { fileCount: 2 } },
    { name: 'string entry count', ref: { fileCount: '1' } },
    { name: 'missing entry count', ref: { fileCount: undefined } },
    { name: 'over-limit entry count', ref: { fileCount: 1000001 } },
    { name: 'empty entries', raw: JSON.stringify({ schema: inventoryType, kind: 'material', entries: [] }), ref: { fileCount: 0 } },
    { name: 'noncanonical UTF-8 predicate', raw: noncanonical, ok: true },
    { name: 'UTF-16 length is not byte count', raw: noncanonical, ref: { bytes: noncanonical.length } },
    { name: 'escaped predicate name', key: '"pred\\u0069cate"', ok: true },
    { name: 'escaped inventory field name', raw: raw.replace('"kind"', '"k\\u0069nd"'), ok: true },
    { name: 'paired Unicode escapes', raw: raw.replace('original', '\\ud83d\\ude80'), ok: true },
    { name: 'literal backslash Unicode text', raw: raw.replace('original', '\\\\ud800'), ok: true },
    { name: 'duplicate predicate', extra: `,"predicate":${raw}` },
    { name: 'escaped duplicate predicate', extra: `,"pred\\u0069cate":${raw}` },
    { name: 'duplicate nested key', raw: raw.replace('"kind":', '"kind":"product","k\\u0069nd":') },
    { name: 'duplicate entry key', raw: raw.replace('"path":', '"path":"other","p\\u0061th":') },
    { name: 'unpaired Unicode escape', raw: raw.replace('original', '\\ud800') },
    { name: 'invalid UTF-8', raw: Buffer.from(raw).map((b, i) => i === raw.indexOf('original') ? 0xff : b) },
    { name: 'trailing JSON value', suffix: '{}' },
    { name: 'excessive nesting', extra: `,"extension":${'['.repeat(129)}null${']'.repeat(129)}` },
  ];
  for (const c of cases) await t.test(c.name, () => {
    const dir = mkdtempSync(join(tmpdir(), 'release-raw-inventory-'));
    try {
      const write = (name, bytes) => writeFileSync(join(dir, name), bytes);
      const prefix = 'cilock-1.2.3-linux-amd64';
      const original = c.raw ?? raw;
      const ref = { schema: inventoryType, kind: 'material', state: 'detached', digest: hash(original), bytes: Buffer.byteLength(original), fileCount: 1, ...c.ref };
      const subject = JSON.stringify([{ name: 'inventory:material', digest: { sha256: ref.digest } }]);
      const payload = Buffer.concat([
        Buffer.from(`{ "subject":${subject}, "predicateType":"${inventoryType}", ${c.key ?? '"predicate"'} : \n`),
        Buffer.from(c.body ?? original), Buffer.from(` \t${c.extra ?? ''}}${c.suffix ?? ''}`),
      ]);
      write('release-policy.json', '{}');
      write(`${prefix}.tar.gz`, 'archive');
      write(`${prefix}.source-git.att.json`, envelope({ predicate: { attestations: [] } }));
      write(`${prefix}.build.att.json`, envelope({ predicate: { attestations: [{ type: 'https://aflock.ai/attestations/material/v0.3', attestation: { inventory: ref } }] } }));
      write(`${prefix}.build.att.json-material-inventory.json`, JSON.stringify({ payload: payload.toString('base64'), signatures: [{ sig: 'not-a-real-signature' }] }));
      const result = spawnSync(process.execPath, [new URL('./publish-release.mjs', import.meta.url).pathname, '--dir', dir, '--version', 'v1.2.3', '--commit', COMMIT, '--dry-run'], { encoding: 'utf8' });
      if (c.ok) assert.equal(result.status, 0, result.stderr);
      else {
        assert.notEqual(result.status, 0, `${c.name} must fail with the original claimed subject intact`);
        assert.match(result.stderr, /inventory.*(match|invalid)|invalid inventory/i);
        assert.doesNotMatch(result.stdout, /Manifest entry that WOULD be written|Stage 3: UPLOAD/);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

test('inline and empty inventories need no companions; incomplete parents fail closed', () => {
  const dir = mkdtempSync(join(tmpdir(), 'release-inline-'));
  try {
    const prefix = 'cilock-1.2.3-windows-amd64';
    writeFileSync(join(dir, 'release-policy.json'), '{}');
    writeFileSync(join(dir, `${prefix}.zip`), 'archive');
    for (const step of ['source-git', 'build']) {
      writeFileSync(join(dir, `${prefix}.${step}.att.json`), envelope({ predicate: { attestations: [{ type: 'https://aflock.ai/attestations/product/v0.3', attestation: { leaves: [], treeSize: 0 } }] } }));
    }
    const run = () => spawnSync(process.execPath, [new URL('./publish-release.mjs', import.meta.url).pathname, '--dir', dir, '--version', 'v1.2.3', '--commit', COMMIT, '--dry-run'], { encoding: 'utf8' });
    const good = run();
    assert.equal(good.status, 0, good.stderr);
    const manifest = JSON.parse(good.stdout.split('Manifest entry that WOULD be written:\n')[1]);
    assert.equal(manifest.verification.attestations[0].envelopes.length, 2);
    rmSync(join(dir, `${prefix}.build.att.json`));
    assert.notEqual(run().status, 0, 'missing parent must fail before publication');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// install.sh reads the full source commit from the version entry and prints it as
// the verify command's second seed (4.5.0 verifies source checks from the commit),
// so the publisher must record exactly the 40-hex commit it was given, and refuse
// to publish without one rather than ship a manifest the command cannot use.
test('manifest entry records the release commit; a missing or malformed --commit refuses', () => {
  const dir = mkdtempSync(join(tmpdir(), 'release-commit-'));
  try {
    const prefix = 'cilock-1.2.3-linux-amd64';
    writeFileSync(join(dir, 'release-policy.json'), '{}');
    writeFileSync(join(dir, `${prefix}.tar.gz`), 'archive');
    for (const step of ['source-git', 'build']) {
      writeFileSync(join(dir, `${prefix}.${step}.att.json`), envelope({ predicate: { attestations: [{ type: 'https://aflock.ai/attestations/product/v0.3', attestation: { leaves: [], treeSize: 0 } }] } }));
    }
    const run = (...commit) => spawnSync(process.execPath, [new URL('./publish-release.mjs', import.meta.url).pathname, '--dir', dir, '--version', 'v1.2.3', ...commit, '--dry-run'], { encoding: 'utf8' });
    const good = run('--commit', COMMIT);
    assert.equal(good.status, 0, good.stderr);
    const entry = JSON.parse(good.stdout.split('Manifest entry that WOULD be written:\n')[1]);
    assert.equal(entry.commit, COMMIT);
    // install.sh splits the served JSON on '{' and reads "commit" from the version
    // object's own line, so the field must precede the first nested object.
    const keys = Object.keys(entry);
    assert.ok(keys.indexOf('commit') < keys.indexOf('files'), `commit must precede files: ${keys}`);
    for (const bad of [[], ['--commit', ''], ['--commit', COMMIT.slice(0, 8)], ['--commit', COMMIT.toUpperCase()], ['--commit', `${COMMIT}0`], ['--commit', `sha1:${COMMIT}`]]) {
      const r = run(...bad);
      assert.notEqual(r.status, 0, `publisher accepted --commit ${JSON.stringify(bad)}`);
      assert.match(r.stderr, /--commit/);
      assert.doesNotMatch(r.stdout, /Manifest entry that WOULD be written/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The real upload path, end to end, against a directory standing in for the
// bucket. Objects go through a fake `rclone copyto SRC DST` on PATH that writes
// `R2:cilock-dist/<key>` into it; manifest.json goes through a fake S3 endpoint
// served from this process over the same directory, honouring If-Match and
// If-None-Match the way R2 does (#12606, #12609, #12622).
const FAKE_RCLONE = [
  '#!/bin/sh',
  'src=$3 dst=$4',
  'key=${dst#R2:cilock-dist/}',
  '[ "$key" = "$FAKE_R2_PUT_FAIL" ] && exit 1',
  'mkdir -p "$(dirname "$FAKE_R2/$key")" && cp "$src" "$FAKE_R2/$key"',
  '',
].join('\n');

const etagOf = (bytes) => `"${createHash('md5').update(bytes).digest('hex')}"`;

// fakeS3 serves GET/HEAD/PUT /cilock-dist/<key> from bucket. opts.getStatus
// forces a read failure; opts.race rewrites manifest.json right after the
// publisher's read, as a concurrent publisher would. opts.compress answers a GET
// that accepts gzip the way a Cloudflare edge does: gzipped body and the ETag
// weakened to W/"...". PUT If-Match always compares strongly, as R2 does (#13576).
const PRECONDITION_FAILED = '<?xml version="1.0" encoding="UTF-8"?><Error><Code>PreconditionFailed</Code><Message>At least one of the pre-conditions you specified did not hold</Message></Error>';
function fakeS3(bucket, opts = {}) {
  let raced = false;
  const server = createServer((req, res) => {
    const key = decodeURIComponent(new URL(req.url, 'http://x').pathname.replace(/^\/cilock-dist\//, ''));
    const file = join(bucket, key);
    const current = existsSync(file) ? readFileSync(file) : null;
    if (!/^AWS4-HMAC-SHA256 Credential=k\/\d{8}\/auto\/s3\/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$/.test(req.headers.authorization ?? '')) {
      res.writeHead(403).end();
      return;
    }
    if (req.method === 'HEAD') {
      if (current) res.writeHead(200, { etag: etagOf(current) }).end();
      else res.writeHead(404).end();
      return;
    }
    if (req.method === 'GET') {
      if (opts.getStatus) { res.writeHead(opts.getStatus).end(); return; }
      if (current && opts.compress && /gzip/.test(req.headers['accept-encoding'] ?? '')) {
        res.writeHead(200, { etag: `W/${etagOf(current)}`, 'content-encoding': 'gzip' }).end(gzipSync(current));
      } else if (current) res.writeHead(200, { etag: etagOf(current) }).end(current);
      else res.writeHead(404).end();
      if (key === 'manifest.json' && opts.race && !raced) { raced = true; writeFileSync(file, opts.race); }
      return;
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const ifMatch = req.headers['if-match'];
      const ifNoneMatch = req.headers['if-none-match'];
      if ((ifMatch && (!current || etagOf(current) !== ifMatch)) || (ifNoneMatch === '*' && current)) {
        res.writeHead(412, { 'content-type': 'application/xml' }).end(PRECONDITION_FAILED);
        return;
      }
      mkdirSync(join(file, '..'), { recursive: true });
      writeFileSync(file, Buffer.concat(chunks));
      res.writeHead(200, { etag: etagOf(Buffer.concat(chunks)) }).end();
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

// latest === null starts from an empty bucket (first publication).
function bucketHarness(latest) {
  const root = mkdtempSync(join(tmpdir(), 'release-bucket-'));
  const bucket = join(root, 'bucket');
  const bin = join(root, 'bin');
  mkdirSync(join(bucket, 'policy'), { recursive: true });
  mkdirSync(bin);
  writeFileSync(join(bin, 'rclone'), FAKE_RCLONE, { mode: 0o755 });
  if (latest !== null) {
    writeFileSync(join(bucket, 'install.sh'), `installer of ${latest}`);
    writeFileSync(join(bucket, 'policy', 'release-policy.json'), `policy of ${latest}`);
    writeFileSync(join(bucket, 'manifest.json'), JSON.stringify({ schema: 1, latest, versions: [{ version: latest }] }));
  }
  // publish runs the real script as a child so this process stays free to
  // serve the fake S3 endpoint. s3 options go to fakeS3; env to the child.
  const publish = async (version, extra = [], env = {}, s3opts = {}, archive = 'archive') => {
    const dir = join(root, version);
    mkdirSync(dir, { recursive: true });
    const prefix = `cilock-${version.slice(1)}-linux-amd64`;
    writeFileSync(join(dir, 'release-policy.json'), `policy of ${version}`);
    writeFileSync(join(dir, 'install.sh'), `installer of ${version}`);
    writeFileSync(join(dir, 'install.ps1'), `windows installer of ${version}`);
    writeFileSync(join(dir, `${prefix}.tar.gz`), archive);
    for (const step of ['source-git', 'build']) {
      writeFileSync(join(dir, `${prefix}.${step}.att.json`), envelope({ predicate: { attestations: [] } }));
    }
    const server = await fakeS3(bucket, s3opts);
    try {
      const child = spawn(process.execPath, [new URL('./publish-release.mjs', import.meta.url).pathname, '--dir', dir, '--version', version, '--commit', COMMIT, ...extra], {
        env: {
          ...process.env,
          PATH: `${bin}:${process.env.PATH}`,
          FAKE_R2: bucket,
          R2_S3_ACCESS_KEY_ID: 'k',
          R2_S3_SECRET_ACCESS_KEY: 's',
          R2_S3_ENDPOINT: `http://127.0.0.1:${server.address().port}`,
          ...env,
        },
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => { stdout += d; });
      child.stderr.on('data', (d) => { stderr += d; });
      const status = await new Promise((resolve) => child.on('close', resolve));
      return { status, stdout, stderr };
    } finally {
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const path = (key) => join(bucket, key);
  const read = (key) => (existsSync(path(key)) ? readFileSync(path(key), 'utf8') : null);
  const manifest = () => JSON.parse(read('manifest.json'));
  return { publish, path, read, manifest, cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

test('an rc publish lands under its version and never replaces the root installer, policy or latest', async () => {
  const b = bucketHarness('v1.2.3');
  try {
    // The fan-out passes --no-latest for an rc; the default must be just as safe.
    for (const [version, extra] of [['v1.3.0-rc.1', ['--no-latest']], ['v1.3.0-rc.2', []]]) {
      const r = await b.publish(version, extra);
      assert.equal(r.status, 0, r.stderr);
      assert.equal(b.read('install.sh'), 'installer of v1.2.3', `${version} replaced the root install.sh`);
      assert.equal(b.read('policy/release-policy.json'), 'policy of v1.2.3', `${version} replaced the root policy`);
      assert.equal(b.read(`${version}/install.sh`), `installer of ${version}`, 'CILOCK_VERSION installs need the versioned copy');
      assert.equal(b.manifest().latest, 'v1.2.3');
      assert.ok(b.manifest().versions.some((v) => v.version === version), 'an rc must stay listed for CILOCK_VERSION installs');
    }
    const forced = await b.publish('v1.3.0-rc.3', ['--latest']);
    assert.notEqual(forced.status, 0, '--latest on a pre-release must refuse, not promote');
    assert.equal(b.read('install.sh'), 'installer of v1.2.3');
  } finally {
    b.cleanup();
  }
});

test('a rehearsal publish lands under its prefix and touches nothing at the root', async () => {
  const b = bucketHarness('v1.2.3');
  try {
    // The fan-out passes --no-latest --prefix rehearsal for a rehearsal version.
    const version = 'v1.3.0-rehearsal.0123abcd';
    const r = await b.publish(version, ['--no-latest', '--prefix', 'rehearsal']);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(b.read('install.sh'), 'installer of v1.2.3', 'a rehearsal replaced the root install.sh');
    assert.equal(b.read('policy/release-policy.json'), 'policy of v1.2.3', 'a rehearsal replaced the root policy');
    assert.deepEqual(b.manifest(), { schema: 1, latest: 'v1.2.3', versions: [{ version: 'v1.2.3' }] }, 'a rehearsal touched the root manifest');
    assert.equal(b.read(`${version}/install.sh`), null, 'a rehearsal wrote a versioned key at the root');
    assert.equal(b.read(`rehearsal/${version}/install.sh`), `installer of ${version}`);
    const staged = JSON.parse(b.read('rehearsal/manifest.json'));
    assert.equal(staged.latest, '', 'a rehearsal manifest never names a latest');
    assert.ok(staged.versions.some((v) => v.version === version));
    // A second rehearsal merges into the prefixed manifest, not the root one.
    const again = await b.publish('v1.3.0-rehearsal.89abcdef', ['--no-latest', '--prefix', 'rehearsal']);
    assert.equal(again.status, 0, again.stderr);
    assert.equal(JSON.parse(b.read('rehearsal/manifest.json')).versions.length, 2);
    assert.equal(b.manifest().versions.length, 1);
    // --latest under a prefix refuses; so does a prefix that is not one segment.
    for (const extra of [['--latest', '--prefix', 'rehearsal'], ['--prefix', '..'], ['--prefix', ''],
      ['--prefix', 'a/../b'], ['--prefix', 'a//b'], ['--prefix', '/a'], ['--prefix', 'a/'], ['--prefix', 'a/.'], ['--latest', '--prefix', 'rehearsal/7-1']]) {
      const bad = await b.publish('v1.3.0-rehearsal.deadbeef', extra);
      assert.notEqual(bad.status, 0, `publisher accepted ${extra.join(' ')}`);
    }
    assert.equal(b.read('install.sh'), 'installer of v1.2.3');
  } finally {
    b.cleanup();
  }
});

// Fan-out 47124096108 (2026-12-03) rebuilt a commit whose rehearsal had already
// published and was refused as a changed release: a rehearsal version names
// only its commit, and a rebuild never has the same digests (every signed
// file differs). Each fan-out run and attempt publishes under its own prefix,
// so a rebuild is a first publish there and nothing is overwritten.
test('a rebuilt rehearsal publishes under its own run prefix and overwrites nothing', async () => {
  const b = bucketHarness('v1.2.3');
  try {
    const version = 'v1.3.0-rehearsal.0123abcd';
    const tarball = `${version}/cilock-${version.slice(1)}-linux-amd64.tar.gz`;
    const first = await b.publish(version, ['--no-latest', '--prefix', 'rehearsal/7001-1'], {}, {}, 'first build');
    assert.equal(first.status, 0, first.stderr);
    const second = await b.publish(version, ['--no-latest', '--prefix', 'rehearsal/7002-1'], {}, {}, 'rebuilt bytes');
    assert.equal(second.status, 0, second.stderr);
    assert.equal(b.read(`rehearsal/7001-1/${tarball}`), 'first build', 'the rebuild overwrote the first rehearsal');
    assert.equal(b.read(`rehearsal/7002-1/${tarball}`), 'rebuilt bytes');
    for (const run of ['7001-1', '7002-1']) {
      assert.deepEqual(JSON.parse(b.read(`rehearsal/${run}/manifest.json`)).versions.map((v) => v.version), [version]);
    }
    // Inside one prefix a version is still immutable, as a release is.
    const clash = await b.publish(version, ['--no-latest', '--prefix', 'rehearsal/7001-1'], {}, {}, 'other bytes');
    assert.notEqual(clash.status, 0, 'a changed version was republished inside one prefix');
    assert.match(clash.stderr, /immutable/);
    assert.equal(b.read(`rehearsal/7001-1/${tarball}`), 'first build');
    // The root is untouched throughout.
    assert.deepEqual(b.manifest(), { schema: 1, latest: 'v1.2.3', versions: [{ version: 'v1.2.3' }] });
    assert.equal(b.read(tarball), null);
  } finally {
    b.cleanup();
  }
});

test('install.ps1 is promoted to the root with install.sh, and never by an rc (#25390)', async () => {
  const b = bucketHarness('v1.2.3');
  try {
    const rc = await b.publish('v1.3.0-rc.1');
    assert.equal(rc.status, 0, rc.stderr);
    assert.equal(b.read('install.ps1'), null, 'an rc promoted install.ps1');
    assert.equal(b.read('v1.3.0-rc.1/install.ps1'), 'windows installer of v1.3.0-rc.1', 'CILOCK_VERSION installs need the versioned copy');
    const ga = await b.publish('v1.3.0');
    assert.equal(ga.status, 0, ga.stderr);
    assert.equal(b.read('install.ps1'), 'windows installer of v1.3.0');
    assert.equal(b.read('v1.3.0/install.ps1'), 'windows installer of v1.3.0');
  } finally {
    b.cleanup();
  }
});

test('latest and the root files move only forward by semver', async () => {
  const b = bucketHarness(null);
  try {
    // A real publish, not a seeded one: re-driving a version needs its digests on record (#15333).
    assert.equal((await b.publish('v1.2.3')).status, 0);
    for (const [older, extra] of [['v1.2.2', []], ['v0.9.9', []], ['v1.2.1', ['--latest']]]) {
      const r = await b.publish(older, extra);
      if (extra.length) assert.notEqual(r.status, 0, `--latest on lower ${older} must refuse`);
      else assert.equal(r.status, 0, r.stderr);
      assert.equal(b.manifest().latest, 'v1.2.3', `${older} moved latest backwards`);
      assert.equal(b.read('install.sh'), 'installer of v1.2.3', `${older} replaced the root install.sh`);
      assert.equal(b.read('policy/release-policy.json'), 'policy of v1.2.3');
    }
    // A re-drive of the current latest converges the root files to it.
    writeFileSync(b.path('install.sh'), 'stale');
    assert.equal((await b.publish('v1.2.3')).status, 0);
    assert.equal(b.read('install.sh'), 'installer of v1.2.3');
    // Numeric, not lexical: 1.10.0 > 1.9.0 > 1.2.3.
    for (const newer of ['v1.10.0', 'v1.9.0']) assert.equal((await b.publish(newer)).status, 0);
    assert.equal(b.manifest().latest, 'v1.10.0');
    assert.equal(b.read('install.sh'), 'installer of v1.10.0');
    assert.equal(b.read('policy/release-policy.json'), 'policy of v1.10.0');
  } finally {
    b.cleanup();
  }
});

test('a ga release outranks an rc of the same version as latest', async () => {
  const b = bucketHarness('v2.0.0-rc.1');
  try {
    assert.equal((await b.publish('v2.0.0')).status, 0);
    assert.equal(b.manifest().latest, 'v2.0.0');
    assert.equal(b.read('install.sh'), 'installer of v2.0.0');
  } finally {
    b.cleanup();
  }
});

test('first publication into an empty bucket creates the manifest and root files', async () => {
  const b = bucketHarness(null);
  try {
    const r = await b.publish('v1.0.0');
    assert.equal(r.status, 0, r.stderr);
    assert.equal(b.manifest().latest, 'v1.0.0');
    assert.equal(b.read('install.sh'), 'installer of v1.0.0');
    assert.equal(b.read('policy/release-policy.json'), 'policy of v1.0.0');
  } finally {
    b.cleanup();
  }
  // An rc into an empty bucket is listed but takes no latest and no root files.
  const rc = bucketHarness(null);
  try {
    assert.equal((await rc.publish('v1.0.0-rc.1')).status, 0);
    assert.equal(rc.manifest().latest, '');
    assert.equal(rc.read('install.sh'), null);
    assert.ok(rc.manifest().versions.some((v) => v.version === 'v1.0.0-rc.1'));
  } finally {
    rc.cleanup();
  }
});

test('a published version is immutable: a different digest refuses before any upload, an identical re-run converges (#15333)', async () => {
  const b = bucketHarness(null);
  try {
    assert.equal((await b.publish('v1.0.0-rc.2')).status, 0);
    const before = b.read('manifest.json');
    const binary = b.read('v1.0.0-rc.2/cilock-1.0.0-rc.2-linux-amd64.tar.gz');
    const r = await b.publish('v1.0.0-rc.2', [], {}, {}, 'a rebuilt binary');
    assert.notEqual(r.status, 0, 'publisher replaced a released version');
    assert.match(r.stderr, /immutable/);
    assert.equal(b.read('v1.0.0-rc.2/cilock-1.0.0-rc.2-linux-amd64.tar.gz'), binary, 'pinned bytes were overwritten');
    assert.equal(b.read('manifest.json'), before, 'manifest rewritten');
    const released = b.manifest().versions[0].released;
    const again = await b.publish('v1.0.0-rc.2');
    assert.equal(again.status, 0, again.stderr);
    assert.equal(b.manifest().versions.length, 1);
    assert.equal(b.manifest().versions[0].released, released);
  } finally {
    b.cleanup();
  }
});

test('a manifest that cannot be read refuses before any upload instead of starting fresh', async () => {
  for (const [label, setup, s3opts] of [
    ['read error', () => ({}), { getStatus: 500 }],
    ['unparseable', (b) => { writeFileSync(b.path('manifest.json'), '{not json'); return {}; }],
    ['unparseable latest', (b) => { writeFileSync(b.path('manifest.json'), JSON.stringify({ schema: 1, latest: 'banana', versions: [] })); return {}; }],
    // Without the S3 credentials the manifest write cannot be conditional.
    ['no S3 credentials', () => ({ R2_S3_ACCESS_KEY_ID: '', R2_S3_SECRET_ACCESS_KEY: '', R2_S3_ENDPOINT: '' })],
  ]) {
    const b = bucketHarness('v1.2.3');
    try {
      const env = setup(b);
      const before = b.read('manifest.json');
      const r = await b.publish('v1.2.4', [], env, s3opts);
      assert.notEqual(r.status, 0, `${label}: publisher went ahead`);
      assert.equal(b.read('install.sh'), 'installer of v1.2.3', `${label}: root install.sh replaced`);
      assert.equal(b.read('v1.2.4/install.sh'), null, `${label}: uploaded before reading the manifest`);
      assert.equal(b.read('manifest.json'), before, `${label}: manifest overwritten`);
    } finally {
      b.cleanup();
    }
  }
});

test('the manifest is written before the root installer, so a failed promotion never pairs a new installer with an old manifest (#12622)', async () => {
  const b = bucketHarness('v1.2.3');
  try {
    const r = await b.publish('v1.2.4', [], { FAKE_R2_PUT_FAIL: 'install.sh' });
    assert.notEqual(r.status, 0, 'a failed upload must fail the publish');
    assert.equal(b.read('install.sh'), 'installer of v1.2.3');
    assert.equal(b.manifest().latest, 'v1.2.4', 'the manifest must already name the version the root files are moving to');
    // A re-run converges the root files.
    assert.equal((await b.publish('v1.2.4')).status, 0);
    assert.equal(b.read('install.sh'), 'installer of v1.2.4');
  } finally {
    b.cleanup();
  }
});

test('a manifest another publish wrote after it was read is never overwritten (#12622)', async () => {
  // The concurrent write lands after the publisher's only read and before its
  // write: only a conditional write can refuse it.
  for (const [label, latest] of [['existing manifest', 'v1.2.3'], ['first publication', null]]) {
    const b = bucketHarness(latest);
    try {
      const theirs = JSON.stringify({ schema: 1, latest: 'v1.2.3', versions: [{ version: 'v1.3.0-rc.1' }, { version: 'v1.2.3' }] });
      const r = await b.publish('v1.2.4', [], {}, { race: theirs });
      assert.notEqual(r.status, 0, `${label}: the publisher wrote over a manifest it did not read`);
      assert.match(r.stderr, /changed since it was read/);
      // A 412 must be diagnosable from the log alone: what we sent, what is
      // there now, and what R2 said (#13576).
      assert.match(r.stderr, /PreconditionFailed/, `${label}: the 412 body is not logged`);
      if (latest) {
        assert.ok(r.stderr.includes(etagOf(Buffer.from(JSON.stringify({ schema: 1, latest, versions: [{ version: latest }] })))), `${label}: the ETag it read is not logged`);
      }
      assert.ok(r.stderr.includes(etagOf(Buffer.from(theirs))), `${label}: the current ETag is not logged`);
      assert.equal(b.read('manifest.json'), theirs, `${label}: the concurrent publish lost its version`);
      assert.equal(b.read('install.sh'), latest ? `installer of ${latest}` : null, `${label}: root files moved without a manifest naming them`);
    } finally {
      b.cleanup();
    }
  }
});

test('an edge that compresses the manifest read and weakens its ETag does not fail an unchanged write (#13576)', async () => {
  // v4.7.0-rc.1: every object uploaded, then the conditional manifest PUT got
  // 412 against a manifest nobody had touched. fetch asks for gzip by default;
  // a compressed answer carries W/"<etag>", and If-Match compares strongly, so
  // the weak tag can never match.
  const b = bucketHarness('v1.2.3');
  try {
    const r = await b.publish('v1.3.0-rc.1', ['--no-latest'], {}, { compress: true });
    assert.equal(r.status, 0, r.stderr);
    assert.ok(b.manifest().versions.some((v) => v.version === 'v1.3.0-rc.1'), 'the rc was not merged into the manifest');
    assert.equal(b.manifest().latest, 'v1.2.3');
    // The fail-closed guarantee survives the same edge: a concurrent write still refuses.
    const theirs = JSON.stringify({ schema: 1, latest: 'v1.2.3', versions: [{ version: 'v9.9.9' }, { version: 'v1.2.3' }] });
    const raced = await b.publish('v1.3.0-rc.2', ['--no-latest'], {}, { compress: true, race: theirs });
    assert.notEqual(raced.status, 0, 'a compressed read must not turn the conditional write into a blind one');
    assert.equal(b.read('manifest.json'), theirs);
  } finally {
    b.cleanup();
  }
});

test('offline manifest carries the command-run trace companion a v0.3 skeleton names and refuses it missing or misbound', () => {
  const dir = mkdtempSync(join(tmpdir(), 'release-trace-'));
  try {
    const write = (name, bytes) => writeFileSync(join(dir, name), bytes);
    const prefix = 'cilock-1.2.3-linux-amd64';
    const traceDigest = hash('trace-predicate');
    write('release-policy.json', '{}');
    write(`${prefix}.tar.gz`, 'archive');
    write(`${prefix}.source-git.att.json`, envelope({ predicateType: 'https://aflock.ai/attestation-collection/v0.1', predicate: { name: 'source-git', attestations: [] } }));
    write(`${prefix}.build.att.json`, envelope({ predicateType: 'https://aflock.ai/attestation-collection/v0.1', predicate: { name: 'build', attestations: [{ type: 'https://aflock.ai/attestations/command-run/v0.3', attestation: { _meta: { trace: { sha256: traceDigest, bytes: 15, type: 'https://aflock.ai/attestations/command-run-trace/v0.2' } } } }] } }));
    const companion = `${prefix}.build.att.json-command-run-command-run-trace.json`;
    const run = () => spawnSync(process.execPath, [new URL('./publish-release.mjs', import.meta.url).pathname, '--dir', dir, '--version', 'v1.2.3', '--commit', COMMIT, '--dry-run'], { encoding: 'utf8' });
    const absent = run();
    assert.notEqual(absent.status, 0, 'a v0.3 skeleton without its companion must not publish');
    assert.match(absent.stderr, /missing required trace companion/);
    write(companion, envelope({ predicateType: 'https://aflock.ai/attestations/command-run-trace/v0.2', subject: [{ name: 'command-run-trace', digest: { sha256: hash('other') } }] }));
    const mismatched = run();
    assert.notEqual(mismatched.status, 0);
    assert.match(mismatched.stderr, /does not match its parent/);
    write(companion, envelope({ predicateType: 'https://aflock.ai/attestations/command-run-trace/v0.2', subject: [{ name: 'command-run-trace', digest: { sha256: traceDigest } }] }));
    const good = run();
    assert.equal(good.status, 0, good.stderr);
    const manifest = JSON.parse(good.stdout.split('Manifest entry that WOULD be written:\n')[1]);
    const envs = manifest.verification.attestations[0].envelopes;
    assert.deepEqual(envs.map((e) => e.file.replace('v1.2.3/', '')), [`${prefix}.source-git.att.json`, `${prefix}.build.att.json`, companion]);
    assert.equal(envs[2].step, 'build');
    assert.equal(envs[2].kind, 'command-run-trace');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
