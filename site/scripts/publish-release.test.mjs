// jade:ring local
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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
    for (const tool of ['cilock', 'jctl']) {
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
// bucket: a fake `rclone copyto SRC DST` on PATH reads `R2:cilock-dist/<key>`
// from it and writes uploads into it (#12606, #12609).
const FAKE_RCLONE = [
  '#!/bin/sh',
  'src=$3 dst=$4',
  'case "$src" in',
  '  R2:*) key=${src#R2:cilock-dist/}',
  '        [ -n "$FAKE_R2_GET_EXIT" ] && exit "$FAKE_R2_GET_EXIT"',
  '        [ -f "$FAKE_R2/$key" ] || exit 3',
  '        cp "$FAKE_R2/$key" "$dst" ;;',
  '  *) key=${dst#R2:cilock-dist/}',
  '     mkdir -p "$(dirname "$FAKE_R2/$key")" && cp "$src" "$FAKE_R2/$key" ;;',
  'esac',
  '',
].join('\n');

// The wrangler fallback (no S3 credentials): `wrangler r2 object get|put
// cilock-dist/<key> --file PATH --remote`. A missing key exits 1 with the
// message wrangler prints, the same exit code as any other failure.
const FAKE_WRANGLER = [
  '#!/bin/sh',
  'key=${4#cilock-dist/}',
  'case "$3" in',
  '  get) [ -n "$FAKE_R2_GET_EXIT" ] && { echo "X [ERROR] A request to the Cloudflare API failed." >&2; exit "$FAKE_R2_GET_EXIT"; }',
  '       [ -f "$FAKE_R2/$key" ] || { echo "X [ERROR] The specified key does not exist." >&2; exit 1; }',
  '       cp "$FAKE_R2/$key" "$6" ;;',
  '  put) mkdir -p "$(dirname "$FAKE_R2/$key")" && cp "$6" "$FAKE_R2/$key" ;;',
  'esac',
  '',
].join('\n');

// latest === null starts from an empty bucket (first publication).
function bucketHarness(latest, backend = 'rclone') {
  const root = mkdtempSync(join(tmpdir(), 'release-bucket-'));
  const bucket = join(root, 'bucket');
  const bin = join(root, 'bin');
  mkdirSync(join(bucket, 'policy'), { recursive: true });
  mkdirSync(bin);
  writeFileSync(join(bin, 'rclone'), FAKE_RCLONE, { mode: 0o755 });
  writeFileSync(join(bin, 'wrangler'), FAKE_WRANGLER, { mode: 0o755 });
  const creds = backend === 'rclone'
    ? { R2_S3_ACCESS_KEY_ID: 'k', R2_S3_SECRET_ACCESS_KEY: 's', R2_S3_ENDPOINT: 'https://r2.invalid' }
    : { R2_S3_ACCESS_KEY_ID: '', R2_S3_SECRET_ACCESS_KEY: '', R2_S3_ENDPOINT: '' };
  if (latest !== null) {
    writeFileSync(join(bucket, 'install.sh'), `installer of ${latest}`);
    writeFileSync(join(bucket, 'policy', 'release-policy.json'), `policy of ${latest}`);
    writeFileSync(join(bucket, 'manifest.json'), JSON.stringify({ schema: 1, latest, versions: [{ version: latest }] }));
  }
  const publish = (version, extra = [], env = {}) => {
    const dir = join(root, version);
    mkdirSync(dir);
    const prefix = `cilock-${version.slice(1)}-linux-amd64`;
    writeFileSync(join(dir, 'release-policy.json'), `policy of ${version}`);
    writeFileSync(join(dir, 'install.sh'), `installer of ${version}`);
    writeFileSync(join(dir, `${prefix}.tar.gz`), 'archive');
    for (const step of ['source-git', 'build']) {
      writeFileSync(join(dir, `${prefix}.${step}.att.json`), envelope({ predicate: { attestations: [] } }));
    }
    const r = spawnSync(process.execPath, [new URL('./publish-release.mjs', import.meta.url).pathname, '--dir', dir, '--version', version, '--commit', COMMIT, ...extra], {
      encoding: 'utf8',
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, FAKE_R2: bucket, ...creds, ...env },
    });
    rmSync(dir, { recursive: true, force: true });
    return r;
  };
  const path = (key) => join(bucket, key);
  const read = (key) => (existsSync(path(key)) ? readFileSync(path(key), 'utf8') : null);
  const manifest = () => JSON.parse(read('manifest.json'));
  return { publish, path, read, manifest, cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

test('an rc publish lands under its version and never replaces the root installer, policy or latest', () => {
  const b = bucketHarness('v1.2.3');
  try {
    // The fan-out passes --no-latest for an rc; the default must be just as safe.
    for (const [version, extra] of [['v1.3.0-rc.1', ['--no-latest']], ['v1.3.0-rc.2', []]]) {
      const r = b.publish(version, extra);
      assert.equal(r.status, 0, r.stderr);
      assert.equal(b.read('install.sh'), 'installer of v1.2.3', `${version} replaced the root install.sh`);
      assert.equal(b.read('policy/release-policy.json'), 'policy of v1.2.3', `${version} replaced the root policy`);
      assert.equal(b.read(`${version}/install.sh`), `installer of ${version}`, 'CILOCK_VERSION installs need the versioned copy');
      assert.equal(b.manifest().latest, 'v1.2.3');
      assert.ok(b.manifest().versions.some((v) => v.version === version), 'an rc must stay listed for CILOCK_VERSION installs');
    }
    const forced = b.publish('v1.3.0-rc.3', ['--latest']);
    assert.notEqual(forced.status, 0, '--latest on a pre-release must refuse, not promote');
    assert.equal(b.read('install.sh'), 'installer of v1.2.3');
  } finally {
    b.cleanup();
  }
});

test('latest and the root files move only forward by semver', () => {
  const b = bucketHarness('v1.2.3');
  try {
    for (const [older, extra] of [['v1.2.2', []], ['v0.9.9', []], ['v1.2.1', ['--latest']]]) {
      const r = b.publish(older, extra);
      if (extra.length) assert.notEqual(r.status, 0, `--latest on lower ${older} must refuse`);
      else assert.equal(r.status, 0, r.stderr);
      assert.equal(b.manifest().latest, 'v1.2.3', `${older} moved latest backwards`);
      assert.equal(b.read('install.sh'), 'installer of v1.2.3', `${older} replaced the root install.sh`);
      assert.equal(b.read('policy/release-policy.json'), 'policy of v1.2.3');
    }
    // A re-drive of the current latest converges the root files to it.
    writeFileSync(b.path('install.sh'), 'stale');
    assert.equal(b.publish('v1.2.3').status, 0);
    assert.equal(b.read('install.sh'), 'installer of v1.2.3');
    // Numeric, not lexical: 1.10.0 > 1.9.0 > 1.2.3.
    for (const newer of ['v1.10.0', 'v1.9.0']) assert.equal(b.publish(newer).status, 0);
    assert.equal(b.manifest().latest, 'v1.10.0');
    assert.equal(b.read('install.sh'), 'installer of v1.10.0');
    assert.equal(b.read('policy/release-policy.json'), 'policy of v1.10.0');
  } finally {
    b.cleanup();
  }
});

test('a ga release outranks an rc of the same version as latest', () => {
  const b = bucketHarness('v2.0.0-rc.1');
  try {
    assert.equal(b.publish('v2.0.0').status, 0);
    assert.equal(b.manifest().latest, 'v2.0.0');
    assert.equal(b.read('install.sh'), 'installer of v2.0.0');
  } finally {
    b.cleanup();
  }
});

test('first publication into an empty bucket creates the manifest and root files on either backend', () => {
  for (const backend of ['rclone', 'wrangler']) {
    const b = bucketHarness(null, backend);
    try {
      const r = b.publish('v1.0.0');
      assert.equal(r.status, 0, `${backend}: ${r.stderr}`);
      assert.equal(b.manifest().latest, 'v1.0.0', backend);
      assert.equal(b.read('install.sh'), 'installer of v1.0.0', backend);
      assert.equal(b.read('policy/release-policy.json'), 'policy of v1.0.0', backend);
    } finally {
      b.cleanup();
    }
  }
  // An rc into an empty bucket is listed but takes no latest and no root files.
  const b = bucketHarness(null);
  try {
    assert.equal(b.publish('v1.0.0-rc.1').status, 0);
    assert.equal(b.manifest().latest, '');
    assert.equal(b.read('install.sh'), null);
    assert.ok(b.manifest().versions.some((v) => v.version === 'v1.0.0-rc.1'));
  } finally {
    b.cleanup();
  }
});

test('a manifest that cannot be read refuses before any upload instead of starting fresh', () => {
  for (const [label, setup, backend] of [
    ['wrangler read error', () => ({ FAKE_R2_GET_EXIT: '1' }), 'wrangler'],
    ['read error', () => ({ FAKE_R2_GET_EXIT: '1' })],
    ['unparseable', (b) => { writeFileSync(b.path('manifest.json'), '{not json'); return {}; }],
    ['unparseable latest', (b) => { writeFileSync(b.path('manifest.json'), JSON.stringify({ schema: 1, latest: 'banana', versions: [] })); return {}; }],
  ]) {
    const b = bucketHarness('v1.2.3', backend);
    try {
      const env = setup(b);
      const before = b.read('manifest.json');
      const r = b.publish('v1.2.4', [], env);
      assert.notEqual(r.status, 0, `${label}: publisher went ahead`);
      assert.equal(b.read('install.sh'), 'installer of v1.2.3', `${label}: root install.sh replaced`);
      assert.equal(b.read('v1.2.4/install.sh'), null, `${label}: uploaded before reading the manifest`);
      assert.equal(b.read('manifest.json'), before, `${label}: manifest overwritten`);
    } finally {
      b.cleanup();
    }
  }
});
