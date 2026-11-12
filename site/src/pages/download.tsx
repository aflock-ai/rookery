import React, {useEffect, useState} from 'react';
import Layout from '@theme/Layout';
import Head from '@docusaurus/Head';
import Heading from '@theme/Heading';
import Link from '@docusaurus/Link';
import TrustCenter from '../components/TrustCenter';
import {fireConversion} from '../lib/adsConversions';
import {pushgateHref} from '../data/pushgate-links';
import styles from './download.module.css';

// CI/lock binaries are distributed ONLY from cilock.dev (Cloudflare R2 + the /dl
// download-analytics Functions), never GitHub. This page reads the same live
// manifest the install script and the TestifySec Platform /tools page consume,
// so it always reflects what actually published — no rebuild per release.
const MANIFEST_URL = '/dl/manifest.json';
const INSTALL_CMD = 'curl -fsSL https://cilock.dev/install.sh | bash';

type ManifestFile = {name: string; sha256: string; size: number; os?: string; arch?: string};
type AttestationEnvelope = {step: string; file: string; sha256: string};
type AttestationEntry = {binary: string; os?: string; arch?: string; envelopes: AttestationEnvelope[]};
// Per-version offline-verification material published alongside the binaries so a
// downloader can `cilock verify --platform-url ""` with NO platform/Archivista
// access. All optional — older versions predate it and the page degrades cleanly.
type Verification = {
  policy?: string;
  fulcioRoots?: string;
  tsaChain?: string;
  attestations?: AttestationEntry[];
};
type ManifestVersion = {
  version: string;
  released?: string;
  commit?: string;
  files: ManifestFile[];
  verification?: Verification;
};
type Manifest = {schema: number; latest: string; updated?: string; versions: ManifestVersion[]};

const PLATFORM_LABEL: Record<string, string> = {
  'linux-amd64': 'Linux · x86-64',
  'linux-arm64': 'Linux · ARM64',
  'darwin-amd64': 'macOS · Intel',
  'darwin-arm64': 'macOS · Apple Silicon',
  'windows-amd64': 'Windows · x86-64',
  'windows-arm64': 'Windows · ARM64',
};


function fmtReleaseDate(d?: string): string | null {
  if (!d) return null;
  const t = Date.parse(d);
  if (Number.isNaN(t)) return null;
  return new Date(t).toLocaleDateString(undefined, {year: 'numeric', month: 'short', day: 'numeric'});
}

function fmtSize(bytes: number): string {
  if (!bytes) return '';
  const mb = bytes / (1024 * 1024);
  return mb >= 1 ? `${mb.toFixed(1)} MB` : `${Math.round(bytes / 1024)} KB`;
}

// Best-effort OS/arch guess from the browser, to highlight the right binary.
// arm-vs-intel on macOS isn't reliably exposed, so we default Apple to arm64
// (every Mac since 2020) and note the Intel option in the table. Windows
// defaults to x86-64 for the same reason.
function detectPlatform(): string | null {
  if (typeof navigator === 'undefined') return null;
  const ua = (navigator.userAgent || '').toLowerCase();
  const plat = (navigator.platform || '').toLowerCase();
  const isArm = /aarch64|arm64/.test(ua);
  if (/mac/.test(ua) || /mac/.test(plat)) return 'darwin-arm64';
  if (/linux/.test(ua) || /linux/.test(plat)) return isArm ? 'linux-arm64' : 'linux-amd64';
  if (/win/.test(ua) || /win/.test(plat)) return 'windows-amd64';
  return null;
}

function CopyCmd({
  cmd,
  big,
  onCopy,
}: {
  cmd: string;
  big?: boolean;
  onCopy?: () => void;
}): React.ReactElement {
  const [copied, setCopied] = useState(false);
  return (
    <div className={`${styles.cmd} ${big ? styles.cmdBig : ''}`}>
      <pre className={styles.cmdCode}>
        <code>{cmd}</code>
      </pre>
      <button
        type="button"
        className={styles.copyBtn}
        onClick={() => {
          if (typeof navigator !== 'undefined' && navigator.clipboard) {
            navigator.clipboard.writeText(cmd).then(() => {
              setCopied(true);
              setTimeout(() => setCopied(false), 1600);
              onCopy?.();
            });
          }
        }}>
        {copied ? 'Copied ✓' : 'Copy'}
      </button>
    </div>
  );
}

// This page is cilock's download surface. The manifest also carries jctl
// artifacts (released through the same fan-out, surfaced on the platform /tools
// page instead), so every binary/attestation lookup filters by the cilock- name
// prefix — os/arch alone is ambiguous across tools.
const isCilockFile = (name: string) => name.startsWith('cilock-');

function binFor(ver: ManifestVersion, platform: string): ManifestFile | undefined {
  return ver.files.find((f) => isCilockFile(f.name) && f.os && f.arch && `${f.os}-${f.arch}` === platform);
}

// The keyless policy signer identity baked into the release fan-out
// (release-fanout.yml RELEASE_POLICY_SIGNER_EMAIL + the platform Fulcio OIDC

const BREW_FORMULA_URL = 'https://raw.githubusercontent.com/aflock-ai/homebrew-tap/main/Formula/cilock.rb';
const COSIGN_ISSUER = 'https://token.actions.githubusercontent.com';

// Verification commands for one archive. Every command here was run against the
// published v4.10.0 artifacts before it was written down; the version, file names
// and commit are filled in from the live manifest.
function verifyCmds(ver: ManifestVersion, archive: string): {sum: string; sig: string; prov: string} {
  const base = `https://cilock.dev/dl/${ver.version}`;
  const stem = archive.replace(/\.(tar\.gz|zip)$/, '');
  const tag = ver.version.replace(/\./g, '\\.');
  const commit = ver.commit ? `sha1:${ver.commit}` : 'sha1:<commit from /dl/manifest.json>';
  return {
    sum: [
      `curl -fsSLO ${base}/${archive}`,
      `curl -fsSLO ${base}/${archive}.sha256`,
      `grep " ${archive}\\$" ${archive}.sha256 | shasum -a 256 -c -`,
    ].join('\n'),
    sig: [
      `tar xzf ${archive} cilock`,
      `curl -fsSLO ${base}/${stem}.cosign.bundle`,
      `cosign verify-blob \\`,
      `  --bundle ${stem}.cosign.bundle \\`,
      `  --certificate-identity-regexp '^https://github\\.com/testifysec/judge/\\.github/workflows/release-fanout\\.yml@refs/(heads/main|tags/${tag})$' \\`,
      `  --certificate-oidc-issuer ${COSIGN_ISSUER} \\`,
      `  cilock`,
    ].join('\n'),
    prov: [
      `curl -fsSLO ${base}/${stem}.build.att.json`,
      `curl -fsSLO ${base}/${stem}.source-git.att.json`,
      `curl -fsSL https://cilock.dev/policy/release-policy.json -o release-policy.json`,
      `TRUSTED_CILOCK=/path/to/a/cilock/you/already/trust`,
      `"$TRUSTED_CILOCK" verify ./cilock \\`,
      `  --policy release-policy.json \\`,
      `  --attestations ${stem}.build.att.json \\`,
      `  --attestations ${stem}.source-git.att.json \\`,
      `  -s ${commit} \\`,
      `  --platform-url ""`,
    ].join('\n'),
  };
}

function ReleaseBanner({ver, isPre}: {ver?: ManifestVersion; isPre: boolean}): React.ReactElement {
  const v = ver?.version;
  const released = fmtReleaseDate(ver?.released);
  return (
    <section className={styles.banner} aria-label={`CI/lock ${v ?? ''} release`}>
      <div className={styles.bannerGlow} aria-hidden="true" />
      <div className={styles.bannerHead}>
        <span className={styles.bannerMark}>
          <span className={styles.bannerLogo} aria-hidden="true">▲</span> CI/lock
        </span>
        {v && <span className={styles.bannerVer}>{v}</span>}
        {isPre && <span className={styles.preBadge}>pre-release</span>}
        {released && <span className={styles.bannerDate}>released {released}</span>}
      </div>
      <div className={styles.bannerActions}>
        <CopyCmd cmd={INSTALL_CMD} />
      </div>
    </section>
  );
}

function DownloadInner(): React.ReactElement {
  const [manifest, setManifest] = useState<Manifest | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [platform, setPlatform] = useState<string | null>(null);
  const [pick, setPick] = useState<string | null>(null);
  const [brewVersion, setBrewVersion] = useState<string | null>(null);

  useEffect(() => {
    setPlatform(detectPlatform());
    fetch(MANIFEST_URL, {cache: 'no-cache'})
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((m: Manifest) => setManifest(m))
      .catch((e) => setError(String(e)));
    // The tap's formula names the version Homebrew installs; show that, not a guess.
    fetch(BREW_FORMULA_URL)
      .then((r) => (r.ok ? r.text() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((t) => setBrewVersion(/^\s*version "([^"]+)"/m.exec(t)?.[1] ?? null))
      .catch(() => setBrewVersion(null));
  }, []);

  // Headline = the manifest's `latest` when it is a stable release, else the newest
  // stable, else the newest version overall (a pre-release).
  const isPre = (s: string) => s.includes('-');
  const byNewest = [...(manifest?.versions ?? [])].sort((a, b) =>
    (b.released ?? '').localeCompare(a.released ?? ''),
  );
  const ver =
    byNewest.find((v) => v.version === manifest?.latest && !isPre(v.version)) ??
    byNewest.find((v) => !isPre(v.version)) ??
    byNewest[0];
  const headlinePre = ver ? isPre(ver.version) : false;
  const others = byNewest.filter((v) => v.version !== ver?.version);
  const binaries = (ver?.files ?? []).filter((f) => isCilockFile(f.name) && f.os && f.arch);
  const unixBinaries = binaries.filter((f) => f.os !== 'windows');
  const mine = ver && platform ? binFor(ver, platform) : undefined;
  const dlBase = ver ? `/dl/${ver.version}` : '/dl';
  // The verify commands are filled in for one Linux/macOS archive: the one picked,
  // else the detected one, else linux-amd64.
  const target =
    (ver &&
      (binFor(ver, pick ?? '') ??
        (mine && mine.os !== 'windows' ? mine : undefined) ??
        binFor(ver, 'linux-amd64'))) ||
    undefined;
  const cmds = ver && target ? verifyCmds(ver, target.name) : null;

  return (
    <main className={styles.wrap}>
      <Heading as="h1" className={styles.title}>
        Download CI/lock
      </Heading>

      <ReleaseBanner ver={ver} isPre={headlinePre} />

      <p className={styles.lede}>
        Static, single-file binaries for Linux, macOS and Windows, served from cilock.dev. Each
        one is checked against a signed release policy before it is uploaded, and carries a
        Sigstore signature you can check yourself. One caveat up front: the macOS and Windows
        binaries are not signed with an Apple or Microsoft certificate. Details are under{' '}
        <a href="#how-we-sign">How we sign</a>.
      </p>

      <section className={styles.section}>
        <Heading as="h2" className={styles.sectionTitle}>
          Install
        </Heading>
        <Heading as="h3" className={styles.subTitle}>
          Linux and macOS
        </Heading>
        <CopyCmd cmd={INSTALL_CMD} big onCopy={() => fireConversion('installCopy', 20)} />
        <p className={styles.sectionHint}>
          The script picks your OS and architecture and installs the latest stable release (set{' '}
          <code>CILOCK_VERSION</code> for another one). Before it installs anything it checks the
          archive's SHA-256 against the manifest, then checks the Sigstore signature on the binary
          with <code>openssl</code> against a Sigstore root and Rekor key pinned inside the script.
          It refuses to install unless the signer is <code>release-fanout.yml</code> in{' '}
          <code>testifysec/judge</code>, run at that version's tag or on <code>main</code>. It does not
          run <code>cilock verify</code>; that is the last step under{' '}
          <a href="#verify">Verify your download</a>. The script itself comes from cilock.dev, so
          read it first: <code>curl -fsSL https://cilock.dev/install.sh</code>.
        </p>
        <Heading as="h3" className={styles.subTitle}>
          Windows
        </Heading>
        <p className={styles.sectionHint}>
          There is no install script for Windows. Download the <code>.zip</code> for your
          architecture from the table below. It holds <code>cilock.exe</code>. The{' '}
          <Link to="https://testifysec.com/docs/cilock/getting-started/installation#manual-download">
            PowerShell recipe in the install docs
          </Link>{' '}
          downloads it and checks the SHA-256 before extracting.
        </p>
      </section>

      <section className={styles.section} id="gate-your-agent">
        <Heading as="h2" className={styles.sectionTitle}>
          Next: gate your coding agent's pushes
        </Heading>
        <p className={styles.sectionHint}>
          Pushgate stands between a coding agent and GitHub. It refuses a push that cilock did not
          sign, and it checks the evidence cilock recorded against your policy before the push
          reaches the repository. Watch one gated push in a sandbox first. It needs no account.
        </p>
        <p>
          <Link to={pushgateHref('/try', 'download')}>Try Pushgate with no account →</Link>
        </p>
      </section>

      <section className={styles.section}>
        <Heading as="h2" className={styles.sectionTitle}>
          Package managers
        </Heading>
        <table className={styles.table}>
          <thead>
            <tr>
              <th>Channel</th>
              <th>Platforms</th>
              <th>Install</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Homebrew tap</td>
              <td>macOS, Linux (x86-64, ARM64)</td>
              <td>
                <code>brew install aflock-ai/tap/cilock</code>
              </td>
              <td>Live{brewVersion ? `, formula at v${brewVersion}` : ''}</td>
            </tr>
            <tr>
              <td>install.sh</td>
              <td>Linux, macOS</td>
              <td>
                <code>{INSTALL_CMD}</code>
              </td>
              <td>Live{manifest?.latest ? `, installs ${manifest.latest}` : ''}</td>
            </tr>
            <tr>
              <td>Direct download</td>
              <td>Linux, macOS, Windows</td>
              <td>
                <a href="#releases">Archives below</a>
              </td>
              <td>Live{ver ? `, ${ver.version}` : ''}</td>
            </tr>
            <tr>
              <td>GitHub Action</td>
              <td>GitHub Actions runners</td>
              <td>
                <Link to="https://testifysec.com/docs/cilock/getting-started/installation#3-github-action">
                  aflock-ai/cilock-action
                </Link>
              </td>
              <td>Live; pin it to a full commit SHA</td>
            </tr>
            <tr>
              <td>APT and DNF repositories</td>
              <td>Debian, Ubuntu, Fedora, RHEL</td>
              <td>None yet</td>
              <td>
                Not published. On 2026-11-12 neither <code>cilock.dev/apt</code>, <code>cilock.dev/rpm</code>{' '}
                nor the repository signing key <code>cilock.dev/cilock.asc</code> was being served.
              </td>
            </tr>
          </tbody>
        </table>
        <p className={styles.muted} style={{marginTop: '0.6rem'}}>
          Homebrew pins every download by SHA-256, and its formula points at the same archives on
          cilock.dev. Upgrade with <code>brew upgrade cilock</code>.
        </p>
      </section>

      <section className={styles.section} id="releases">
        <Heading as="h2" className={styles.sectionTitle}>
          {ver ? (
            <>
              {headlinePre ? 'Latest pre-release' : 'Latest release'}: {ver.version}
              {headlinePre && <span className={styles.preBadge}>pre-release</span>}
            </>
          ) : (
            'Latest release'
          )}
        </Heading>

        {headlinePre && (
          <p className={styles.sectionHint}>
            No stable release yet. This is the most recent release candidate. Pin it explicitly
            with <code>CILOCK_VERSION={ver?.version}</code>. Release candidates are signed by the
            TestifySec staging platform.
          </p>
        )}

        {error && (
          <p className={styles.muted}>
            Couldn't load the live manifest ({error}). Browse all artifacts directly at{' '}
            <a href="/dl/manifest.json">/dl/manifest.json</a>.
          </p>
        )}
        {!manifest && !error && <p className={styles.status}>Loading the latest release…</p>}

        {mine && ver && (
          <div className={styles.detected} style={{marginBottom: '1.5rem'}}>
            <div>
              <div className={styles.detectedLabel}>Detected for your machine</div>
              <div className={styles.detectedName}>{PLATFORM_LABEL[platform!] ?? platform}</div>
              <div className={styles.detectedArch}>
                {mine.name} · {fmtSize(mine.size)}
              </div>
            </div>
            <a className={styles.dlBtn} href={`${dlBase}/${mine.name}`}>
              Download
            </a>
          </div>
        )}

        {binaries.length > 0 && (
          <>
            <table className={styles.table}>
              <thead>
                <tr>
                  <th>Platform</th>
                  <th>File</th>
                  <th>Size</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {binaries.map((f) => {
                  const key = `${f.os}-${f.arch}`;
                  return (
                    <tr key={f.name} className={key === platform ? styles.rowMine : undefined}>
                      <td>{PLATFORM_LABEL[key] ?? key}</td>
                      <td>
                        <code>{f.name}</code>
                      </td>
                      <td className={styles.size}>{fmtSize(f.size)}</td>
                      <td>
                        <a href={`${dlBase}/${f.name}`}>Download</a>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <div className={styles.assetLinks}>
              <span className={styles.muted}>Beside each archive:</span>
              <span>
                <code>.sha256</code>
              </span>
              <span>
                <code>.cosign.bundle</code>
              </span>
              <span>
                <code>.build.att.json</code>
              </span>
              <span>
                <code>.source-git.att.json</code>
              </span>
              <span>
                <code>.vsa.json</code>
              </span>
              <a href="/policy/release-policy.json">release policy</a>
              <a href="/dl/manifest.json">full manifest</a>
            </div>
          </>
        )}
      </section>

      {/* Supply Chain Trust Center: the visual provenance story for the headline
          build. Renders only when the release published verification material. */}
      {ver?.verification && (
        <TrustCenter
          version={ver.version}
          verification={ver.verification}
          platform={platform}
          verEnv={headlinePre ? 'staging' : 'production'}
          binarySha256={mine?.sha256}
        />
      )}

      <section className={styles.section} id="how-we-sign">
        <Heading as="h2" className={styles.sectionTitle}>
          How we sign
        </Heading>
        <p className={styles.sectionHint}>
          Two separate signatures cover a release, from two different trust roots, plus a policy
          gate in front of both.
        </p>
        <ol className={styles.steps}>
          <li>
            <strong>Build evidence, signed by the TestifySec platform.</strong> The release
            workflow (<code>release-fanout.yml</code> in <code>testifysec/judge</code>, on GitHub
            Actions) builds each binary under <code>cilock run</code>. cilock records a{' '}
            <code>source-git</code> and a <code>build</code> attestation and signs each one
            keyless: the workflow's GitHub OIDC token is exchanged for a short-lived certificate
            from the TestifySec platform Fulcio, and an RFC 3161 timestamp from the platform TSA
            lets the signature verify after the certificate expires. No long-lived signing key is
            involved. These two files sit beside every archive.
          </li>
          <li>
            <strong>A signed release policy decides what may publish.</strong> The policy
            (<a href="/policy/release-policy.json">release-policy.json</a>) names the workflow
            identity, repository and steps a valid release must have. It is itself signed with a
            short-lived platform certificate for <code>cole@testifysec.com</code>. Before a binary
            is uploaded the pipeline runs <code>cilock verify</code> against it, and an archive
            that fails does not publish.
          </li>
          <li>
            <strong>Sigstore signature on the binary.</strong> After that gate, the same workflow
            signs the <code>cilock</code> binary inside each archive with{' '}
            <code>cosign sign-blob</code> against public Sigstore (Fulcio and Rekor), using its
            GitHub identity. The bundle is the <code>.cosign.bundle</code> file. The release
            pipeline re-verifies each bundle against the final bytes before publishing; if Sigstore
            is unreachable the archive ships without a bundle and with a{' '}
            <code>.cosign.failed</code> marker. v4.10.0 has a bundle for all six cilock archives; earlier
            releases (v4.9.0 and before) have them for Linux only.
          </li>
        </ol>
        <p className={styles.sectionHint}>
          <strong>What is not signed today.</strong>
        </p>
        <ul className={styles.trustPoints}>
          <li>
            <strong>No Apple signature or notarization.</strong> The macOS binaries carry only the
            ad-hoc signature the Go linker adds. <code>spctl --assess --type execute</code> rejects
            the v4.10.0 Apple Silicon binary. Each macOS archive ships a <code>.sign.skipped</code>{' '}
            marker that says so.
          </li>
          <li>
            <strong>No Authenticode signature</strong> on <code>cilock.exe</code>, for the same
            reason. Windows archives ship the same marker. Both gaps exist because signed
            publishing is switched off in the release workflow
            (<code>RELEASE_SIGNED_PUBLISH_ENABLED</code> defaults to <code>false</code>) and no OS
            signing credentials are configured.
          </li>
          <li>
            <strong>The manifest and <code>install.sh</code> are not signed.</strong>{' '}
            <code>/dl/manifest.json</code> and the <code>.sha256</code> files catch a broken
            download, not a swapped one. The script's own protection is the Sigstore check
            described above. <code>install.sh.sig</code> does not exist.
          </li>
          <li>
            <strong>The <code>.vsa.json</code> files are plain JSON</strong>, not signed
            envelopes: a record of the pipeline's own verify result, not proof you can check.
          </li>
          <li>
            <strong>APT and DNF metadata</strong> will be signed with an OpenPGP key held in AWS
            KMS, through the release signer. Nothing is published there yet (see the table
            above).
          </li>
        </ul>
        <p className={styles.muted}>
          <strong>What it proves:</strong> who built the binary, from which commit, and that the
          release passed its policy. <strong>What it doesn't prove:</strong> that the code is free
          of defects, or that the release runner was uncompromised.
        </p>
      </section>

      <section className={styles.section} id="verify">
        <Heading as="h2" className={styles.sectionTitle}>
          Verify your download
        </Heading>
        <p className={styles.sectionHint}>
          Three checks, each stronger than the last. The commands are filled in for{' '}
          {target ? <code>{target.name}</code> : 'a Linux or macOS archive'}.
          {unixBinaries.length > 1 && (
            <>
              {' '}
              Switch archive:{' '}
              <select
                className={styles.pick}
                aria-label="Archive to verify"
                value={target?.name ?? ''}
                onChange={(e) => {
                  const f = unixBinaries.find((b) => b.name === e.target.value);
                  setPick(f ? `${f.os}-${f.arch}` : null);
                }}>
                {unixBinaries.map((f) => (
                  <option key={f.name} value={f.name}>
                    {PLATFORM_LABEL[`${f.os}-${f.arch}`] ?? f.name}
                  </option>
                ))}
              </select>
            </>
          )}
        </p>

        <Heading as="h3" className={styles.subTitle}>
          1. SHA-256
        </Heading>
        <p className={styles.sectionHint}>
          Confirms the archive matches the published checksum. The <code>.sha256</code> file also
          lists the attestation files, so the command picks out the archive's own line. On Linux,{' '}
          <code>sha256sum -c -</code> works in place of <code>shasum -a 256 -c -</code>.
        </p>
        {cmds ? <CopyCmd cmd={cmds.sum} /> : <p className={styles.status}>Loading…</p>}

        <Heading as="h3" className={styles.subTitle}>
          2. Sigstore signature
        </Heading>
        <p className={styles.sectionHint}>
          Needs <a href="https://docs.sigstore.dev/cosign/system_config/installation/">cosign</a>.
          This checks the signature on the extracted binary and its Rekor log entry. The identity
          pattern accepts the workflow run at this version's tag or on <code>main</code>:
          v4.10.0 was signed from a run on <code>main</code>.
        </p>
        {cmds ? <CopyCmd cmd={cmds.sig} /> : null}

        <Heading as="h3" className={styles.subTitle}>
          3. Build provenance against the release policy
        </Heading>
        <p className={styles.sectionHint}>
          Checks the binary against the signed policy and the two attestations. Run it with a{' '}
          <code>cilock</code> you already trust, such as a prior install, and not the one you just
          downloaded: a tampered binary can report success about itself. The verifier must be a
          release-built cilock, which carries the platform Fulcio and TSA roots; a source build
          stops with "must supply a public key, CA certificates, a verifier, or a cilock built with
          embedded policy trust". <code>--platform-url ""</code> keeps it fully offline.
        </p>
        {cmds ? <CopyCmd cmd={cmds.prov} /> : null}
        <p className={styles.muted} style={{marginTop: '0.6rem'}}>
          Success ends with <code>Verification succeeded</code> and a line binding the binary's
          SHA-256 to the <code>build</code> step. On Windows, extract <code>cilock.exe</code> from
          the zip and use the <code>windows</code> files; cosign and cilock verify take it the
          same way. Air-gapped variant with explicit trust roots:{' '}
          <Link to="https://testifysec.com/docs/cilock/getting-started/verify-a-release-offline">
            Verify a release offline
          </Link>
          . All the options, including macOS quarantine:{' '}
          <Link to="https://testifysec.com/docs/cilock/getting-started/verify-the-cilock-binary">
            Verify the cilock binary
          </Link>
          .
        </p>
      </section>

      {/* Other releases: previous builds and pre-releases, de-emphasized. */}
      {others.length > 0 && (
        <section className={styles.section}>
          <Heading as="h2" className={styles.sectionTitle}>
            Other releases
          </Heading>
          <p className={styles.sectionHint}>
            Previous builds and release candidates. Pre-releases are not the default install.
            Expand a version to grab a specific archive; each has the same files beside it.
          </p>
          {others.map((v) => {
            const pre = isPre(v.version);
            const vbase = `/dl/${v.version}`;
            const bins = v.files.filter((f) => isCilockFile(f.name) && f.os && f.arch);
            const day = v.released ? v.released.slice(0, 10) : '';
            return (
              <details key={v.version} className={styles.verItem}>
                <summary className={styles.verSummary}>
                  <code>{v.version}</code>
                  {pre && <span className={styles.preBadge}>pre-release</span>}
                  {day && <span className={styles.muted}> · {day}</span>}
                </summary>
                <div className={styles.verFiles}>
                  {bins.map((f) => (
                    <a key={f.name} href={`${vbase}/${f.name}`}>
                      {PLATFORM_LABEL[`${f.os}-${f.arch}`] ?? `${f.os}-${f.arch}`}
                    </a>
                  ))}
                </div>
              </details>
            );
          })}
        </section>
      )}

      <section className={styles.section}>
        <Heading as="h2" className={styles.sectionTitle}>
          License
        </Heading>
        <p className={styles.sectionHint}>
          CI/lock is open source under the{' '}
          <a href="https://github.com/aflock-ai/rookery/blob/main/LICENSE">Apache License 2.0</a>.
          You can build your own binary from{' '}
          <Link to="https://testifysec.com/docs/cilock/ecosystem/rookery">rookery</Link>. The
          default release ships the <code>file</code>, <code>fulcio</code> and <code>piv</code>{' '}
          signers; everything else is opt-in.
        </p>
      </section>

      {manifest?.updated && (
        <p className={styles.status} style={{marginTop: '2.5rem'}}>
          <span className={styles.dot} /> Live manifest · updated {manifest.updated}
        </p>
      )}
    </main>
  );
}

// Social-share / Open Graph metadata. Social crawlers (LinkedIn, X, Slack,
// Discord, iMessage…) do NOT execute JavaScript, so the unfurl card is built
// ENTIRELY from these static tags — the client-rendered release banner above is
// invisible to them. Rules baked in here:
//   • og:image is an ABSOLUTE https URL — relative/non-https images are silently
//     dropped by LinkedIn + X.
//   • It's a PER-RELEASE card on a VERSIONED filename (/img/og/v3.5.1.png). The
//     versioned path is the cache fix: static/_headers marks /img/* immutable, so a
//     fixed filename + LinkedIn's ~7-day snapshot = a guaranteed-stale card; a new
//     filename each release means the immutable header works FOR us (always fresh,
//     never mis-announces a version). Bump this to the current version each release
//     (the card is regenerated from the HTML template in static/img/og/).
//   • twitter:card=summary_large_image → the edge-to-edge banner, not a thumbnail.
//   • All copy is public + trust-forward — no platform URL, customer, or internal
//     detail (matches the page's privacy rule).
const OG_URL = 'https://cilock.dev/download/';
const OG_IMAGE = 'https://cilock.dev/img/og/v3.5.1.png';
const OG_TITLE = 'CI/lock — prove what your pipeline actually ran';
const OG_DESCRIPTION =
  'CI/lock wraps any command in your pipeline and signs cryptographic proof of exactly what ran — then blocks the release if a human-signed policy says no. Keyless, portable, verifiable offline.';
const OG_IMAGE_ALT =
  'CI/lock v3.5.1 — signed pipeline evidence; keyless Fulcio + TSA, verifiable offline';

export default function DownloadPage(): React.ReactElement {
  return (
    <Layout title="Download CI/lock" description={OG_DESCRIPTION}>
      <Head>
        <meta property="og:type" content="website" />
        <meta property="og:site_name" content="CI/lock" />
        <meta property="og:url" content={OG_URL} />
        <meta property="og:title" content={OG_TITLE} />
        <meta property="og:description" content={OG_DESCRIPTION} />
        <meta property="og:image" content={OG_IMAGE} />
        <meta property="og:image:type" content="image/png" />
        <meta property="og:image:width" content="1200" />
        <meta property="og:image:height" content="630" />
        <meta property="og:image:alt" content={OG_IMAGE_ALT} />
        <meta name="twitter:card" content="summary_large_image" />
        <meta name="twitter:title" content={OG_TITLE} />
        <meta name="twitter:description" content={OG_DESCRIPTION} />
        <meta name="twitter:image" content={OG_IMAGE} />
        <meta name="twitter:image:alt" content={OG_IMAGE_ALT} />
      </Head>
      <DownloadInner />
    </Layout>
  );
}
