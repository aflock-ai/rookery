# Cilock install script for Windows (PowerShell 5.1 and 7).
#
#   powershell -ExecutionPolicy Bypass -c "irm https://cilock.dev/install.ps1 | iex"
#
# It makes the same checks as install.sh, before it installs anything:
#   1. the archive's SHA-256 against cilock.dev/dl/manifest.json (else the
#      version's checksums-sha256.txt). That only catches a broken download:
#      nothing signs the manifest, and it comes from the same server.
#   2. the Sigstore signature the release workflow made over cilock.exe
#      (cilock-<ver>-windows-<arch>.cosign.bundle), with .NET's own ECDSA,
#      against the trust root pinned below and never fetched: Rekor's signed
#      entry timestamp, the Fulcio certificate chain and its validity at the
#      logged time, the signer (release-fanout.yml in testifysec/judge at this
#      version's tag, or on main) and the signature itself.
#   3. that the verified cilock.exe reports the version requested.
# Any failure refuses, and nothing is installed. Windows needs (2): cilock.exe
# carries no Authenticode signature, so there is nothing to fall back to.
# The reasoning, and what it does not cover, is in the judge repo at
# docs/design/planned/installer-signature-verification.md. This script itself
# comes from cilock.dev, so (2) holds only if the script you run is this one.
#
# Environment variables:
#   CILOCK_VERSION        Version (e.g. v4.13.0). Defaults to the manifest's
#                         latest, which must be a stable vX.Y.Z; pre-releases
#                         are installed only by name.
#   CILOCK_INSTALL_SCOPE  user (default): %LOCALAPPDATA%\cilock\bin and the
#                         user PATH, no administrator. machine: %ProgramFiles%\cilock
#                         and the machine PATH; run from an elevated PowerShell.
#   CILOCK_BIN_DIR        Install directory instead of the scope's default. It is
#                         not added to PATH unless CILOCK_MODIFY_PATH=1.
#   CILOCK_MODIFY_PATH    1 adds the directory to the persistent and session
#                         PATH, 0 leaves PATH alone. Default: 1 for the scope's
#                         own directory, 0 for CILOCK_BIN_DIR.
#   CILOCK_DIST_BASE      Distribution origin (default https://cilock.dev).
#
# Written for `irm | iex`: everything runs inside one script block, errors are
# thrown (an `exit` would close the caller's window) and no variable leaks out
# except PATH, which the current session gets so cilock runs straight away.
& {
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Windows PowerShell 5.1 on an older .NET may not offer TLS 1.2 by default.
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

# Sigstore's public-good instance, as its TUF root lists it: the same pinned
# trust root as install.sh. If Sigstore rotates one, this script refuses until
# it is updated.
# BEGIN pinned trust root
$FULCIO_ROOT = @'
-----BEGIN CERTIFICATE-----
MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO/4wCgYIKoZIzj0EAwMw
KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y
MTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3Jl
LmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7
XeFT4rb3PQGwS4IajtLk3/OlnpgangaBclYpsYBr5i+4ynB07ceb3LP0OIOZdxex
X69c5iVuyJRQ+Hz05yi+UF3uBWAlHpiS5sh0+H2GHE7SXrk1EC5m1Tr19L9gg92j
YzBhMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRY
wB5fkUWlZql6zJChkyLQKsXF+jAfBgNVHSMEGDAWgBRYwB5fkUWlZql6zJChkyLQ
KsXF+jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp+13NWBNa+EDsDP8G1WWg1tCM
WP/WHPqpaVo0jhsweNFZgSs0eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3/VtWB5b9
TNMea7Ix/stJ5TfcLLeABLE4BNJOsQ4vnBHJ
-----END CERTIFICATE-----
'@
$FULCIO_INTERMEDIATE = @'
-----BEGIN CERTIFICATE-----
MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMw
KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y
MjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3Jl
LmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0C
AQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV7
7LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS
0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYB
BQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjp
KFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZI
zj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJR
nZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsP
mygUY7Ii2zbdCdliiow=
-----END CERTIFICATE-----
'@
$REKOR_KEY = @'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----
'@
$REKOR_LOG_ID = 'c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d'
# END pinned trust root

# Who must have signed: the release workflow at the tag being installed, or on
# main, where every release is dispatched with the tag as input. A main-ref
# certificate does not name the version, so the verified binary's own
# `cilock version` binds it (step 3).
$RELEASE_SIGNER = 'https://github.com/testifysec/judge/.github/workflows/release-fanout.yml@refs/tags/'
$RELEASE_SIGNER_MAIN = 'https://github.com/testifysec/judge/.github/workflows/release-fanout.yml@refs/heads/main'
$RELEASE_ISSUER = 'https://token.actions.githubusercontent.com'

function Say([string]$m) { Write-Host $m }
function Fail([string]$m) { throw "error: $m" }

# Hex of a byte array, lowercase, the way the manifest and Rekor write digests.
function Hex([byte[]]$b) { ([BitConverter]::ToString($b) -replace '-', '').ToLowerInvariant() }
function Slice([byte[]]$b, [int]$at, [int]$n) { $o = New-Object byte[] $n; [Array]::Copy($b, $at, $o, 0, $n); , $o }
function Same([byte[]]$a, [byte[]]$b) { ($a.Length -eq $b.Length) -and ((Hex $a) -ceq (Hex $b)) }
function FileSha256([string]$path) {
  $s = [IO.File]::OpenRead($path)
  try { , ([Security.Cryptography.SHA256]::Create().ComputeHash($s)) } finally { $s.Dispose() }
}
function Unbase64([string]$s, [string]$what) {
  if ($s -cnotmatch '^[A-Za-z0-9+/=]+$') { Fail "signature check failed: $what is not base64" }
  try { , [Convert]::FromBase64String($s) } catch { Fail "signature check failed: $what is not base64" }
}
function PemBytes([string]$pem) {
  $m = [regex]::Match($pem, '-----BEGIN ([A-Z ]+)-----([A-Za-z0-9+/=\s]+)-----END \1-----')
  if (-not $m.Success) { Fail 'signature check failed: not a PEM block' }
  , [Convert]::FromBase64String(($m.Groups[2].Value -replace '\s', ''))
}

# Der reads the DER element at $at: its tag, where its contents start, their
# length and where the next element starts. Lengths past the buffer refuse.
function Der([byte[]]$b, [int]$at) {
  if ($at + 2 -gt $b.Length) { Fail 'signature check failed: truncated DER' }
  $len = [int]$b[$at + 1]; $hdr = 2
  if ($len -ge 0x80) {
    $n = $len -band 0x7f
    if ($n -lt 1 -or $n -gt 3 -or $at + 2 + $n -gt $b.Length) { Fail 'signature check failed: bad DER length' }
    $len = 0
    for ($i = 0; $i -lt $n; $i++) { $len = ($len -shl 8) -bor [int]$b[$at + 2 + $i] }
    $hdr = 2 + $n
  }
  if ($at + $hdr + $len -gt $b.Length) { Fail 'signature check failed: truncated DER' }
  [pscustomobject]@{ Tag = [int]$b[$at]; At = $at; Body = $at + $hdr; Len = $len; Next = $at + $hdr + $len }
}

# P1363 turns a DER ECDSA signature into the r||s form .NET verifies, each
# half $size bytes. Anything but SEQUENCE { INTEGER, INTEGER } refuses.
function P1363([byte[]]$d, [int]$size) {
  $seq = Der $d 0
  if ($seq.Tag -ne 0x30 -or $seq.Next -ne $d.Length) { Fail 'signature check failed: malformed ECDSA signature' }
  $out = New-Object byte[] (2 * $size)
  $int = Der $d $seq.Body
  foreach ($half in 0, 1) {
    if ($int.Tag -ne 2) { Fail 'signature check failed: malformed ECDSA signature' }
    $v = Slice $d $int.Body $int.Len
    $skip = 0; while ($skip -lt $v.Length - 1 -and $v[$skip] -eq 0) { $skip++ }
    $n = $v.Length - $skip
    if ($n -gt $size) { Fail 'signature check failed: malformed ECDSA signature' }
    [Array]::Copy($v, $skip, $out, ($half + 1) * $size - $n, $n)
    if ($half -eq 0) { $int = Der $d $int.Next }
  }
  if ($int.Next -ne $seq.Next) { Fail 'signature check failed: malformed ECDSA signature' }
  , $out
}

function Cert([string]$pem) { New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]](PemBytes $pem)) }
function EcKey($cert) { [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert) }

# SignedBy succeeds only if $issuer's P-384 key made $cert's ECDSA-SHA384
# signature, checked over the DER by hand as install.sh does, so no system
# certificate store has a say.
function SignedBy($cert, $issuer) {
  $der = $cert.RawData
  $c = Der $der 0; $tbs = Der $der $c.Body; $alg = Der $der $tbs.Next; $sig = Der $der $alg.Next
  if ($c.Tag -ne 0x30 -or $c.Next -ne $der.Length -or $tbs.Tag -ne 0x30 -or $sig.Tag -ne 3 -or $sig.Next -ne $c.Next) { return $false }
  # AlgorithmIdentifier SEQUENCE { OID ecdsa-with-SHA384 }, no parameters.
  if ((Hex (Slice $der $alg.At ($alg.Next - $alg.At))) -cne '300a06082a8648ce3d040303') { return $false }
  if ($der[$sig.Body] -ne 0) { return $false }
  $key = EcKey $issuer
  if ($null -eq $key -or $key.KeySize -ne 384) { return $false }
  $hash = [Security.Cryptography.SHA384]::Create().ComputeHash($der, $tbs.At, $tbs.Next - $tbs.At)
  $key.VerifyHash($hash, (P1363 (Slice $der ($sig.Body + 1) ($sig.Len - 1)) 48))
}
function ValidAt($cert, [DateTime]$t) { ($cert.NotBefore.ToUniversalTime() -le $t) -and ($t -le $cert.NotAfter.ToUniversalTime()) }

# Ext returns the raw value of $cert's one extension $oid; none or two refuse.
function Ext($cert, [string]$oid) {
  $e = @($cert.Extensions | Where-Object { $_.Oid.Value -ceq $oid })
  if ($e.Count -ne 1) { return $null }
  , $e[0].RawData
}

# VerifyBundle checks the Sigstore bundle the release workflow made for $bin,
# offline, against the pinned trust root. Each value it relies on is pinned or
# covered by a signature it has already checked. The order is install.sh's.
function VerifyBundle([string]$bin, [string]$bundlePath, [string]$version) {
  $wantSigner = $RELEASE_SIGNER + $version
  try { $bundle = [IO.File]::ReadAllText($bundlePath) | ConvertFrom-Json } catch { Fail 'signature check failed: the bundle is not JSON' }
  $entries = @($bundle.verificationMaterial.tlogEntries)
  if ($entries.Count -ne 1 -or $null -eq $entries[0]) { Fail 'signature check failed: the bundle does not hold exactly one Rekor v1 entry with a signed entry timestamp' }
  $e = $entries[0]
  $body = [string]$e.canonicalizedBody; $setSig = [string]$e.inclusionPromise.signedEntryTimestamp
  $index = [string]$e.logIndex; $itime = [string]$e.integratedTime
  if (-not $body -or -not $setSig) { Fail 'signature check failed: the bundle does not hold exactly one Rekor v1 entry with a signed entry timestamp' }
  if ($index -cnotmatch '^[0-9]+$' -or $itime -cnotmatch '^[0-9]{1,12}$') { Fail "signature check failed: the bundle's log index or log time is not a number" }
  $bodyBytes = Unbase64 $body 'the Rekor entry body'

  # 1. Rekor signed this entry body, at this time and index, in this log.
  $set = [Text.Encoding]::UTF8.GetBytes('{"body":"' + $body + '","integratedTime":' + $itime + ',"logID":"' + $REKOR_LOG_ID + '","logIndex":' + $index + '}')
  $spki = PemBytes $REKOR_KEY
  # The pinned key is a P-256 SubjectPublicKeyInfo: a fixed header, then 04||X||Y.
  if ($spki.Length -ne 91 -or (Hex (Slice $spki 0 27)) -cne '3059301306072a8648ce3d020106082a8648ce3d03010703420004') { Fail 'the pinned Rekor key is not a P-256 key' }
  $q = New-Object Security.Cryptography.ECPoint
  $q.X = Slice $spki 27 32; $q.Y = Slice $spki 59 32
  $p = New-Object Security.Cryptography.ECParameters
  $p.Curve = [Security.Cryptography.ECCurve+NamedCurves]::nistP256; $p.Q = $q
  $rekor = [Security.Cryptography.ECDsa]::Create($p)
  $setHash = [Security.Cryptography.SHA256]::Create().ComputeHash($set)
  if (-not $rekor.VerifyHash($setHash, (P1363 (Unbase64 $setSig 'the signed entry timestamp') 32))) {
    Fail 'signature check failed: the signed entry timestamp does not verify with the pinned rekor.sigstore.dev key'
  }
  Say "  signature: Rekor entry $index has a valid signed entry timestamp from the pinned rekor.sigstore.dev key"

  # 2. Everything else comes from that body: digest, signature, certificate.
  $entryText = [Text.Encoding]::UTF8.GetString($bodyBytes)
  if (-not $entryText.StartsWith('{"apiVersion":"0.0.1","kind":"hashedrekord",', [StringComparison]::Ordinal)) { Fail 'signature check failed: the Rekor entry is not a hashedrekord v0.0.1 entry' }
  $entry = $entryText | ConvertFrom-Json
  if ($entry.spec.data.hash.algorithm -cne 'sha256' -or [string]$entry.spec.data.hash.value -cnotmatch '^[0-9a-f]{64}$') { Fail 'signature check failed: the Rekor entry carries no sha256 digest' }
  $signedSha = [string]$entry.spec.data.hash.value
  $binarySig = Unbase64 ([string]$entry.spec.signature.content) 'the signature'
  $leafPem = [Text.Encoding]::ASCII.GetString((Unbase64 ([string]$entry.spec.signature.publicKey.content) 'the certificate'))

  # 3. The certificate: issued by the pinned intermediate, which the pinned
  # root issued, each valid at the time Rekor logged the entry.
  $root = Cert $FULCIO_ROOT; $inter = Cert $FULCIO_INTERMEDIATE
  try { $leaf = Cert $leafPem } catch { Fail 'signature check failed: the Rekor entry holds no certificate' }
  $at = [DateTimeOffset]::FromUnixTimeSeconds([long]$itime).UtcDateTime
  if (-not (Same $leaf.IssuerName.RawData $inter.SubjectName.RawData) -or -not (SignedBy $leaf $inter)) {
    Fail 'signature check failed: the signing certificate is not issued by the pinned Sigstore Fulcio intermediate'
  }
  if (-not (SignedBy $inter $root) -or -not (ValidAt $leaf $at) -or -not (ValidAt $inter $at) -or -not (ValidAt $root $at)) {
    Fail "signature check failed: the signing certificate was not valid when Rekor logged it (Unix time $itime)"
  }
  Say "  signature: certificate issued by the pinned Sigstore Fulcio intermediate, valid at the logged time (Unix time $itime)"

  # 4. The signer: the release workflow, at this version's tag or on main, on
  # GitHub Actions. Exactly one SAN, a URI ([6] IA5String); exactly one EKU,
  # code signing; the Fulcio issuer extension, as raw text.
  $san = Ext $leaf '2.5.29.17'; $sanUri = $null
  if ($null -ne $san) {
    $seq = Der $san 0; $gn = Der $san $seq.Body
    if ($seq.Tag -eq 0x30 -and $seq.Next -eq $san.Length -and $gn.Tag -eq 0x86 -and $gn.Next -eq $seq.Next) {
      $sanUri = [Text.Encoding]::ASCII.GetString($san, $gn.Body, $gn.Len)
    }
  }
  # PowerShell's -eq and -ne ignore case; a ref is case-sensitive, so refs/heads/Main
  # is another branch. Every text comparison below is ordinal (-ceq, -cne, -cmatch).
  if ($sanUri -ceq $RELEASE_SIGNER_MAIN) { $wantSigner = $RELEASE_SIGNER_MAIN }
  elseif ($sanUri -cne $wantSigner) { Fail "signature check failed: the signer is not $wantSigner or $RELEASE_SIGNER_MAIN (the certificate names $sanUri)" }
  $iss = Ext $leaf '1.3.6.1.4.1.57264.1.1'
  $issText = if ($null -ne $iss) { [Text.Encoding]::UTF8.GetString($iss) } else { '' }
  if ($issText -cne $RELEASE_ISSUER) { Fail "signature check failed: the signer's OIDC issuer is not $RELEASE_ISSUER (the certificate names $issText)" }
  $eku = Ext $leaf '2.5.29.37'
  if ($null -eq $eku -or (Hex $eku) -cne '300a06082b06010505070303') { Fail 'signature check failed: the certificate is not for code signing' }
  Say "  signature: signer is $wantSigner (issuer $RELEASE_ISSUER)"

  # 5. The binary: its digest is the signed one, and the signature verifies.
  $digest = FileSha256 $bin; $gotSha = Hex $digest
  if ($gotSha -cne $signedSha) { Fail "signature check failed: cilock's SHA-256 $gotSha is not the signed one ($signedSha)" }
  $leafKey = EcKey $leaf
  if ($null -eq $leafKey -or $leafKey.KeySize -ne 256 -or -not $leafKey.VerifyHash($digest, (P1363 $binarySig 32))) {
    Fail 'signature check failed: the ECDSA signature over cilock does not verify'
  }
  Say "  signature: cilock's SHA-256 $gotSha is the signed one, and its ECDSA signature verifies"
  $gotSha
}

# FirstOnPath names the cilock.exe a new terminal would run instead of the one
# in $dir: the first one in a directory that comes before $dir on the machine
# PATH and then the user PATH, which is the order Windows joins them in.
function FirstOnPath([string]$dir) {
  $entries = @()
  foreach ($k in @(
      { [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment') },
      { [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment') })) {
    try {
      $key = & $k
      if ($key) { try { $entries += [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -split ';' } finally { $key.Dispose() } }
    } catch { return $null }
  }
  foreach ($e in $entries) {
    $x = [Environment]::ExpandEnvironmentVariables($e).TrimEnd('\')
    if (-not $x) { continue }
    if ($x -eq $dir.TrimEnd('\')) { return $null }
    # Advisory only: an entry that cannot be read (a disconnected drive) is skipped.
    try { if (Test-Path -LiteralPath (Join-Path $x 'cilock.exe')) { return (Join-Path $x 'cilock.exe') } } catch { }
  }
  $null
}

# InstalledRecord returns the version this installer recorded for $exe in
# cilock.install beside it, only while the recorded SHA-256 is still the file's,
# or nothing. The installed file is never run: a binary this installer did not
# verify might be anything a checkout placed there.
function InstalledRecord([string]$exe) {
  $rec = Join-Path (Split-Path -Parent $exe) 'cilock.install'
  if (-not (Test-Path -LiteralPath $rec)) { return $null }
  # Delete sharing, so a concurrent install can still move a new record in.
  $fs = New-Object IO.FileStream ($rec, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
  try { $text = (New-Object IO.StreamReader ($fs)).ReadToEnd() } finally { $fs.Dispose() }
  $f = $text.Trim() -split ' '
  if ($f.Count -ne 2 -or $f[0] -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' -or $f[1] -cne (Hex (FileSha256 $exe))) { return $null }
  $f[0]
}

# NoDowngrade refuses, unless CILOCK_VERSION names the release, to replace a
# cilock.exe this installer recorded as newer, or one it has no record of:
# "latest" is unsigned, so a stale or hostile mirror could serve an older,
# genuinely signed release.
function NoDowngrade([string]$dest, [string]$versionClean) {
  if ($env:CILOCK_VERSION -or -not (Test-Path -LiteralPath $dest)) { return }
  $have = InstalledRecord $dest
  if (-not $have) { Fail "$dest exists and this installer has no record of it; set CILOCK_VERSION=v$versionClean to replace it on purpose" }
  if ((CompareVersion $have $versionClean) -gt 0) {
    Fail "$dest is cilock $have, newer than the $versionClean the manifest calls latest; refusing to downgrade. Set CILOCK_VERSION=v$versionClean to install it on purpose."
  }
}

# CompareVersion orders two X.Y.Z[-pre] versions: a release outranks its
# pre-releases, and pre-releases compare by their text.
function CompareVersion([string]$a, [string]$b) {
  $pa = $a -split '-', 2; $pb = $b -split '-', 2
  $c = ([version]$pa[0]).CompareTo([version]$pb[0])
  if ($c -ne 0) { return $c }
  if ($pa.Count -eq 1 -and $pb.Count -eq 1) { return 0 }
  if ($pa.Count -eq 1) { return 1 }
  if ($pb.Count -eq 1) { return -1 }
  [string]::CompareOrdinal($pa[1], $pb[1])
}

# RestrictedProbe runs `<exe> version` without the installer's privileges and
# returns its stdout; the exit code goes to $code, stderr to $stderr. As
# LocalSystem the probe runs as NT AUTHORITY\LocalService; otherwise as this
# user's LUA-filtered token (Administrators deny-only, no privileges). Both at
# medium integrity, with an allowlisted environment and only the two output
# pipes inherited. Named limit: the second keeps the user's own SID, so the
# probe can read that user's own files. $dir holds the probe's copy of the
# binary, readable by Users, and is its working directory.
$PROBE_SOURCE = @'
using System; using System.IO; using System.IO.Pipes; using System.Runtime.InteropServices; using System.Text;
public static class CilockProbeV6 {
  [StructLayout(LayoutKind.Sequential)] struct SidAttr { public IntPtr Sid; public uint Attributes; }
  [StructLayout(LayoutKind.Sequential)] struct Label { public SidAttr L; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct StartupInfo {
    public int cb; public string lpReserved, lpDesktop, lpTitle;
    public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }
  [StructLayout(LayoutKind.Sequential)] struct StartupInfoEx { public StartupInfo Info; public IntPtr AttributeList; }
  [StructLayout(LayoutKind.Sequential)] struct ProcInfo { public IntPtr hProcess, hThread; public int pid, tid; }
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr value, IntPtr size, IntPtr prev, IntPtr ret);
  [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool CreateRestrictedToken(IntPtr t, uint flags, uint nd, SidAttr[] d, uint np, IntPtr p, uint nr, SidAttr[] r, out IntPtr nt);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool ConvertStringSidToSid(string s, out IntPtr sid);
  [DllImport("advapi32.dll")] static extern int GetLengthSid(IntPtr sid);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr t, int cls, IntPtr buf, int len, out int ret);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr t, int cls, ref Label l, int len);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LogonUser(string user, string domain, string pw, int type, int provider, out IntPtr tok);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessAsUser(IntPtr t, string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref StartupInfoEx si, out ProcInfo pi);
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out int code);
  [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint code);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr h);
  static Exception Err(string what) { return new Exception(what + " failed (Win32 error " + Marshal.GetLastWin32Error() + ")"); }
  static IntPtr Sid(string s) { IntPtr p; if (!ConvertStringSidToSid(s, out p)) throw Err("ConvertStringSidToSid " + s); return p; }
  // Token builds the probe token. Measured on Windows Server 2025 (wintest,
  // 2026-12-08, run r14): a token with restricting SIDs or WRITE_RESTRICTED
  // dies in DLL initialisation (0xC0000142), so neither is used.
  //   LocalSystem caller: NT AUTHORITY\LocalService (LogonUser, service logon;
  //   SYSTEM holds SeTcbPrivilege), lowered to medium integrity. It is not the
  //   installer's identity, so it cannot read what only SYSTEM may; all its
  //   privileges but SeChangeNotifyPrivilege are removed.
  //   Any other caller: this process's token, LUA-filtered (Administrators
  //   deny-only, no privileges), medium integrity. NAMED LIMIT: it keeps the
  //   caller's own user SID, so the probe can read that user's own files; that
  //   is the identity that runs cilock afterwards anyway.
  static void Medium(IntPtr tok, System.Collections.Generic.List<IntPtr> sids) {
    IntPtr medium = Sid("S-1-16-8192"); sids.Add(medium);
    var label = new Label { L = new SidAttr { Sid = medium, Attributes = 0x20 } };
    if (!SetTokenInformation(tok, 25, ref label, Marshal.SizeOf(typeof(Label)) + GetLengthSid(medium))) throw Err("SetTokenInformation");
  }
  public static IntPtr Token(bool asLocalService, System.Collections.Generic.List<IntPtr> sids) {
    IntPtr tok;
    if (asLocalService) {
      IntPtr ls;
      if (!LogonUser("LocalService", "NT AUTHORITY", null, 5, 0, out ls)) throw Err("LogonUser LocalService");
      // DISABLE_MAX_PRIVILEGE: LocalService holds SeImpersonatePrivilege and
      // others by default; the probe keeps only SeChangeNotifyPrivilege.
      try { if (!CreateRestrictedToken(ls, 0x1, 0, null, 0, IntPtr.Zero, 0, null, out tok)) throw Err("CreateRestrictedToken LocalService"); }
      finally { CloseHandle(ls); }
      try { Medium(tok, sids); } catch { CloseHandle(tok); throw; }
      return tok;
    }
    IntPtr self;
    // TOKEN_ASSIGN_PRIMARY | DUPLICATE | QUERY | ADJUST_DEFAULT: the restricted
    // token takes this handle's access, and lowering its integrity needs 0x80.
    if (!OpenProcessToken(GetCurrentProcess(), 0x0001 | 0x0002 | 0x0008 | 0x0080, out self)) throw Err("OpenProcessToken");
    try {
      IntPtr admins = Sid("S-1-5-32-544"); sids.Add(admins);
      if (!CreateRestrictedToken(self, 0x1 | 0x4, 1, new SidAttr[] { new SidAttr { Sid = admins } }, 0, IntPtr.Zero, 0, null, out tok)) throw Err("CreateRestrictedToken");
      try { Medium(tok, sids); } catch { CloseHandle(tok); throw; }
      return tok;
    } finally { CloseHandle(self); }
  }
  // Run starts the probe with exactly the environment in env ("NAME=value"
  // entries; nothing of this process's environment, so no credential in it
  // reaches the probe) and inheriting exactly its two output pipes
  // (PROC_THREAD_ATTRIBUTE_HANDLE_LIST), nothing else this process holds.
  public static string Run(string exe, string args, string dir, bool asLocalService, string[] env, out int code, out string stderr) {
    var sids = new System.Collections.Generic.List<IntPtr>(); var hg = new System.Collections.Generic.List<IntPtr>();
    IntPtr tok = IntPtr.Zero, attrs = IntPtr.Zero, handles = IntPtr.Zero, block = IntPtr.Zero;
    try {
      tok = Token(asLocalService, sids);
      if (string.IsNullOrEmpty(dir)) dir = null;
      var sorted = (string[])env.Clone(); Array.Sort(sorted, StringComparer.OrdinalIgnoreCase);
      block = Marshal.StringToHGlobalUni(string.Join("\0", sorted) + "\0");
      using (var o = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable))
      using (var e = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable)) {
        var si = new StartupInfoEx(); si.Info.cb = Marshal.SizeOf(typeof(StartupInfoEx)); si.Info.dwFlags = 0x100;
        si.Info.hStdOutput = o.ClientSafePipeHandle.DangerousGetHandle();
        si.Info.hStdError = e.ClientSafePipeHandle.DangerousGetHandle();
        IntPtr size = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
        attrs = Marshal.AllocHGlobal(size);
        if (!InitializeProcThreadAttributeList(attrs, 1, 0, ref size)) { Marshal.FreeHGlobal(attrs); attrs = IntPtr.Zero; throw Err("InitializeProcThreadAttributeList"); }
        handles = Marshal.AllocHGlobal(2 * IntPtr.Size);
        Marshal.WriteIntPtr(handles, 0, si.Info.hStdOutput); Marshal.WriteIntPtr(handles, IntPtr.Size, si.Info.hStdError);
        if (!UpdateProcThreadAttribute(attrs, 0, (IntPtr)0x20002, handles, (IntPtr)(2 * IntPtr.Size), IntPtr.Zero, IntPtr.Zero)) throw Err("UpdateProcThreadAttribute");
        si.AttributeList = attrs;
        ProcInfo pi;
        // CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT
        if (!CreateProcessAsUser(tok, exe, new StringBuilder("\"" + exe + "\" " + args), IntPtr.Zero, IntPtr.Zero, true, 0x08000000 | 0x80000 | 0x400, block, dir, ref si, out pi)) throw Err("CreateProcessAsUser");
        o.DisposeLocalCopyOfClientHandle(); e.DisposeLocalCopyOfClientHandle();
        try {
          var ro = new StreamReader(o).ReadToEndAsync(); var re = new StreamReader(e).ReadToEndAsync();
          if (WaitForSingleObject(pi.hProcess, 60000) != 0) { TerminateProcess(pi.hProcess, 1); throw new Exception("the probe did not exit within 60 s"); }
          GetExitCodeProcess(pi.hProcess, out code);
          if (!ro.Wait(10000) || !re.Wait(10000)) throw new Exception("the probe kept its output open");
          stderr = re.Result;
          return ro.Result;
        } finally { CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
      }
    } finally {
      if (tok != IntPtr.Zero) CloseHandle(tok);
      if (attrs != IntPtr.Zero) { DeleteProcThreadAttributeList(attrs); Marshal.FreeHGlobal(attrs); }
      if (handles != IntPtr.Zero) Marshal.FreeHGlobal(handles);
      if (block != IntPtr.Zero) Marshal.FreeHGlobal(block);
      foreach (var p in sids) LocalFree(p);
      foreach (var p in hg) Marshal.FreeHGlobal(p);
    }
  }
}
'@
# ProbeEnvironment is the whole environment the probe gets: what a Windows
# program needs to start, the two switches install.sh also sets, and any
# CILOCK_TEST_* switch (install_test.ps1's stand-in reads them; cilock does
# not). Nothing else of this process's environment, which may hold credentials.
function ProbeEnvironment([string]$dir) {
  $root = [Environment]::GetEnvironmentVariable('SystemRoot')
  $e = @("SystemRoot=$root", "windir=$root", "SystemDrive=$([Environment]::GetEnvironmentVariable('SystemDrive'))",
    "PATH=$root\System32;$root", "TEMP=$dir", "TMP=$dir", 'CILOCK_SKIP_VERSION_CHECK=true', 'CILOCK_NO_TELEMETRY=1')
  foreach ($k in [Environment]::GetEnvironmentVariables().Keys) { if ([string]$k -cmatch '^CILOCK_TEST_[A-Z_]+$') { $e += "$k=$([Environment]::GetEnvironmentVariable($k))" } }
  , [string[]]$e
}

function RestrictedProbe([string]$exe, [string]$dir, [ref]$code, [ref]$stderr) {
  if (-not ('CilockProbeV6' -as [type])) {
    # Windows PowerShell 5.1 compiles against .NET Framework, where the pipe types live in System.Core.
    if ($PSVersionTable.PSVersion.Major -lt 6) { Add-Type -TypeDefinition $PROBE_SOURCE -ReferencedAssemblies System.Core -ErrorAction Stop }
    else { Add-Type -TypeDefinition $PROBE_SOURCE -ErrorAction Stop }
  }
  $c = 0; $e = ''; $system = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ceq 'S-1-5-18'
  $out = [CilockProbeV6]::Run($exe, 'version', $dir, $system, (ProbeEnvironment $dir), [ref]$c, [ref]$e); $code.Value = $c; $stderr.Value = $e; $out
}

# PeMachine reads the machine type from a PE header, or -1 for a file that has none.
function PeMachine([string]$path) {
  $f = [IO.File]::OpenRead($path)
  try { $b = New-Object byte[] 4096; $n = $f.Read($b, 0, $b.Length) } finally { $f.Dispose() }
  if ($n -lt 64 -or $b[0] -ne 0x4d -or $b[1] -ne 0x5a) { return -1 }
  $off = [BitConverter]::ToInt32($b, 0x3c)
  if ($off -lt 0 -or $off + 6 -gt $n -or $b[$off] -ne 0x50 -or $b[$off + 1] -ne 0x45 -or $b[$off + 2] -ne 0 -or $b[$off + 3] -ne 0) { return -1 }
  [int][BitConverter]::ToUInt16($b, $off + 4)
}

# Nothing is verified until the bundle is, and a mirror controls the archive
# and its checksum, so every download and the extraction stop at $MAX_BYTES.
$MAX_BYTES = 512MB

# CopyCapped copies $in to $out and throws past $max bytes.
function CopyCapped($in, $out, [long]$max) {
  $buf = New-Object byte[] 81920; $total = 0
  while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
    $total += $n
    if ($total -gt $max) { throw "more than $max bytes" }
    $out.Write($buf, 0, $n)
  }
}

function Fetch([string]$url, [string]$out) {
  $req = [Net.WebRequest]::Create($url)
  $resp = $req.GetResponse()
  try {
    if ($resp.ContentLength -gt $MAX_BYTES) { throw "$url is larger than $MAX_BYTES bytes" }
    $in = $resp.GetResponseStream(); $fs = [IO.File]::Create($out)
    try { CopyCapped $in $fs $MAX_BYTES } finally { $fs.Dispose(); $in.Dispose() }
  } finally { $resp.Dispose() }
}

# Locked runs $body holding the named mutex, waiting up to five minutes.
function Locked([string]$name, [scriptblock]$body) {
  $m = New-Object Threading.Mutex ($false, $name)
  try { $held = $m.WaitOne([TimeSpan]::FromMinutes(5)) } catch [Threading.AbandonedMutexException] { $held = $true }
  if (-not $held) { $m.Dispose(); Fail "another cilock install still holds $name after five minutes" }
  try { & $body } finally { $m.ReleaseMutex(); $m.Dispose() }
}

# AddToPath reads, edits and writes the whole PATH value, so installs into the
# same scope take turns, or the last write would drop the other's directory.
function AddToPath([string]$dir, [string]$scope) {
  Locked "Global\cilock-install-path-$scope" { AddToPathLocked $dir $scope }
}
function AddToPathLocked([string]$dir, [string]$scope) {
  if ($scope -eq 'machine') {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
  } else {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
  }
  try {
    # Read unexpanded and write back as REG_EXPAND_SZ, so entries like
    # %USERPROFILE%\bin keep working ([Environment]::SetEnvironmentVariable
    # would rewrite the value as REG_SZ).
    $old = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $have = @($old -split ';' | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') })
    if ($have -contains $dir.TrimEnd('\')) { Say "  PATH: $dir is already on the $scope PATH"; return }
    $new = if ($old) { $old.TrimEnd(';') + ';' + $dir } else { $dir }
    $key.SetValue('Path', $new, [Microsoft.Win32.RegistryValueKind]::ExpandString)
  } finally { $key.Dispose() }
  # Setting any variable through .NET broadcasts WM_SETTINGCHANGE, so new
  # terminals see the new PATH without a sign-out.
  $target = if ($scope -eq 'machine') { 'Machine' } else { 'User' }
  [Environment]::SetEnvironmentVariable('CILOCK_INSTALL_PATH_REFRESH', '1', $target)
  [Environment]::SetEnvironmentVariable('CILOCK_INSTALL_PATH_REFRESH', $null, $target)
  Say "  PATH: added $dir to the $scope PATH (new terminals pick it up)"
}

$distBase = if ($env:CILOCK_DIST_BASE) { $env:CILOCK_DIST_BASE.TrimEnd('/') } else { 'https://cilock.dev' }
if ($distBase -notmatch '^(https://[^/?#@\s]+|http://(127\.0\.0\.1|localhost)(:[0-9]+)?)(/[^?#@\s]*)?$') {
  Fail "CILOCK_DIST_BASE must be an https URL (or http on 127.0.0.1/localhost): $distBase"
}
if ($env:OS -ne 'Windows_NT') { Fail 'install.ps1 installs cilock on Windows only; on Linux or macOS run: curl -fsSL https://cilock.dev/install.sh | sh' }
# The OS's architecture, not this process's: x64 PowerShell emulated on ARM64
# still gets the native build where .NET reports it. The variables are a fallback.
$machineArch = ''
# The machine-wide PROCESSOR_ARCHITECTURE in the registry is the native one even
# when this PowerShell is x64 emulated on ARM64; .NET's OSArchitecture is next.
try { $machineArch = [string][Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'PROCESSOR_ARCHITECTURE', '') } catch { }
if (-not $machineArch) { try { $machineArch = [string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture } catch { } }
if (-not $machineArch) { $machineArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { [string]$env:PROCESSOR_ARCHITECTURE } }
switch ($machineArch) {
  'X64' { $arch = 'amd64' }
  'AMD64' { $arch = 'amd64' }
  'Arm64' { $arch = 'arm64' }
  default { Fail "unsupported architecture: '$machineArch' (supported: x64, ARM64)" }
}
$scope = if ($env:CILOCK_INSTALL_SCOPE) { $env:CILOCK_INSTALL_SCOPE.ToLowerInvariant() } else { 'user' }
if ($scope -ne 'user' -and $scope -ne 'machine') { Fail "CILOCK_INSTALL_SCOPE must be user or machine, not $scope" }
if ($scope -eq 'machine') {
  $admin = $false
  try {
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  } catch { }
  if (-not $admin) { Fail 'CILOCK_INSTALL_SCOPE=machine installs for every user and needs an elevated PowerShell (Run as administrator). Without it, unset CILOCK_INSTALL_SCOPE for a per-user install.' }
}
$binDir = if ($env:CILOCK_BIN_DIR) { $env:CILOCK_BIN_DIR }
  # ProgramW6432 is the native Program Files even in 32-bit PowerShell, where
  # ProgramFiles names Program Files (x86); both shells must find one install.
  elseif ($scope -eq 'machine') { Join-Path $(if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }) 'cilock' }
  else { Join-Path (Join-Path $env:LOCALAPPDATA 'cilock') 'bin' }
# Relative to PowerShell's location, which Set-Location moves and the process's
# working directory (what GetFullPath reads) does not.
$binDir = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($binDir))

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('cilock-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  # Refuse before the download when the directory cannot take the install.
  try {
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $probe = Join-Path $binDir ('.cilock-write-' + [Guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllText($probe, ''); [IO.File]::Delete($probe)
  } catch { Fail "cannot write the install directory ${binDir} ($($_.Exception.Message)): set CILOCK_BIN_DIR to a directory this user can write, or run an elevated PowerShell with CILOCK_INSTALL_SCOPE=machine" }

  try { Fetch "$distBase/dl/manifest.json" "$tmp/manifest.json"; $manifest = [IO.File]::ReadAllText("$tmp/manifest.json") | ConvertFrom-Json }
  catch { Fail "could not fetch $distBase/dl/manifest.json" }
  $version = if ($env:CILOCK_VERSION) { $env:CILOCK_VERSION } else { [string]$manifest.latest }
  if (-not $version) { Fail "could not resolve latest version from $distBase/dl/manifest.json (set CILOCK_VERSION to install a specific or pre-release version)" }
  # Nothing signs "latest", so it may name only a stable release; a pre-release
  # installs only when CILOCK_VERSION asks for it by name.
  if (-not $env:CILOCK_VERSION -and $version -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$') {
    Fail "the manifest's latest, '$version', is a pre-release or not a release tag; set CILOCK_VERSION to install it on purpose"
  }
  # The version names files and the signer's tag, so it is a tag, nothing else.
  if ($version -cnotmatch '^v[0-9][A-Za-z0-9.-]*$') { Fail "version '$version' is not a release tag like v4.6.2" }
  $versionClean = $version.Substring(1)
  Say "installing cilock $version for windows/$arch to $binDir"
  $dest = Join-Path $binDir 'cilock.exe'
  # Before anything is downloaded or run, so an older release a mirror calls
  # latest never even executes for its version check. Under the install lock,
  # so a concurrent upgrade is never seen half done.
  $lockName = 'Global\cilock-install-' + (Hex ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($dest.ToLowerInvariant())))).Substring(0, 32)
  Locked $lockName { NoDowngrade $dest $versionClean }

  $archive = "cilock-$versionClean-windows-$arch.zip"
  $base = "$distBase/dl/$version"
  Say "  downloading $archive from $base"
  try { Fetch "$base/$archive" "$tmp/$archive" } catch { Fail "could not download $base/$archive ($($_.Exception.Message))" }

  $listed = @($manifest.versions | ForEach-Object { $_.files } | Where-Object { $_.name -ceq $archive })
  if ($listed.Count -gt 0) {
    Say '  verifying SHA256 against the release manifest'
    $wantSha = if ($listed.Count -eq 1) { [string]$listed[0].sha256 } else { '' }
  } else {
    Say '  verifying SHA256 against checksums-sha256.txt'
    try { Fetch "$base/checksums-sha256.txt" "$tmp/checksums-sha256.txt" } catch { Fail "no sha256 for $archive in the manifest and $base/checksums-sha256.txt is missing" }
    $lines = @(Get-Content -LiteralPath "$tmp/checksums-sha256.txt" | ForEach-Object { , ($_ -split '\s+') } | Where-Object { $_.Count -ge 2 -and ($_[1] -ceq $archive -or $_[1] -ceq "*$archive") })
    $wantSha = if ($lines.Count -eq 1) { $lines[0][0] } else { '' }
  }
  if ($wantSha -cnotmatch '^[0-9a-f]{64}$') { Fail "checksum verification failed (the published sha256 for $archive is not exactly one 64-hex-digit digest)" }
  $gotSha = Hex (FileSha256 "$tmp/$archive")
  if ($gotSha -cne $wantSha) { Fail "checksum verification failed (${archive}: expected sha256 $wantSha, got $gotSha)" }

  # Only the one member: nothing in the archive is trusted yet.
  Say '  extracting cilock.exe'
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [IO.Compression.ZipFile]::OpenRead("$tmp/$archive")
  try {
    $member = @($zip.Entries | Where-Object { $_.FullName -ceq 'cilock.exe' })
    if ($member.Count -ne 1) { Fail "$archive does not hold exactly one cilock.exe" }
    $in = $member[0].Open(); $fs = [IO.File]::Create("$tmp/cilock.exe")
    try { CopyCapped $in $fs $MAX_BYTES } catch { Fail "cilock.exe in $archive expands past $MAX_BYTES bytes; refusing" } finally { $fs.Dispose(); $in.Dispose() }
    # Off Windows (only a test sets OS=Windows_NT there) the file needs its execute bit.
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { [IO.File]::SetUnixFileMode("$tmp/cilock.exe", [IO.UnixFileMode]'UserRead, UserWrite, UserExecute') }
  } finally { $zip.Dispose() }

  # The signature over the extracted binary. The manifest and the archive came
  # from one server; the bundle's trust root did not.
  $bundle = "cilock-$versionClean-windows-$arch.cosign.bundle"
  Say "  checking the Sigstore signature in $bundle"
  try { Fetch "$base/$bundle" "$tmp/$bundle" } catch { Fail "no Sigstore bundle at $base/$bundle; refusing to install a binary with no signature" }
  $signedSha = VerifyBundle "$tmp/cilock.exe" "$tmp/$bundle" $version

  # The signature names no architecture: a genuine amd64 cilock.exe served as
  # the arm64 one would verify and run under emulation. The PE header binds it.
  # Only a Windows host loads PE files; elsewhere ($env:OS set by a test) the
  # header is not checked.
  if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    $want = @{ amd64 = 0x8664; arm64 = 0xAA64 }[$arch]
    $got = PeMachine "$tmp/cilock.exe"
    if ($got -ne $want) { Fail ("cilock.exe is not a windows/$arch executable (PE machine type 0x{0:x4}, want 0x{1:x4}); refusing" -f $got, $want) }
    Say "  architecture: cilock.exe is a windows/$arch executable"
  }

  # The signature proves the release workflow built it; this proves it is the
  # release requested, so a genuinely signed older binary is refused.
  # Windows PowerShell 5.1 turns a native command's stderr into a terminating
  # error under 'Stop', so the binary runs under 'Continue'.
  # Under irm | iex this is the caller's session, so its own values come back after.
  $saved = @{}
  foreach ($n in 'CILOCK_SKIP_VERSION_CHECK', 'CILOCK_NO_TELEMETRY') { $saved[$n] = [Environment]::GetEnvironmentVariable($n) }
  $env:CILOCK_SKIP_VERSION_CHECK = 'true'; $env:CILOCK_NO_TELEMETRY = '1'; $ErrorActionPreference = 'Continue'
  # A mirror can serve an older, genuinely signed release that only running it
  # tells apart (#25407). On Windows the probe always runs under a restricted
  # token: Administrators deny-only, no privileges, medium integrity. So it
  # never runs as admin, whatever the scope and however this shell was started
  # (Cole, 2026-12-08: an elevated shell with the default user scope too).
  $probeError = $null
  try {
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
      $code = 0
      try {
        # The probe's own copy, in a directory Users may read and run from,
        # checked against the signed digest before it runs.
        $probeDir = [IO.Path]::GetFullPath("$tmp/probe")
        New-Item -ItemType Directory -Path $probeDir | Out-Null
        $acl = Get-Acl -LiteralPath $probeDir
        # LocalService is in Users; the caller's own token reads it anyway.
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule ((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-545'), 'ReadAndExecute', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        Set-Acl -LiteralPath $probeDir -AclObject $acl
        Copy-Item -LiteralPath "$tmp/cilock.exe" -Destination "$probeDir/cilock.exe"
        if ((Hex (FileSha256 "$probeDir/cilock.exe")) -cne $signedSha) { throw 'the probe copy does not hash to the signed digest' }
        $probeErr = ''
        $text = RestrictedProbe ([IO.Path]::GetFullPath("$probeDir/cilock.exe")) $probeDir ([ref]$code) ([ref]$probeErr)
        # A probe that said nothing is reported with its exit status, not as "no version".
        if (-not $text -and $code -ne 0) { throw ("cilock version exited 0x{0:X8} with no output on stdout and {1} characters on stderr{2}" -f $code, $probeErr.Length, $(if ($probeErr) { ': ' + $probeErr.Substring(0, [Math]::Min(200, $probeErr.Length)) } else { '' })) }
      } catch { $probeError = $_.Exception.Message; throw }
      $reported = [string](@($text -split "`r?`n") | Select-Object -First 1); $vcode = $code
    } else { $reported = [string](@(& "$tmp/cilock.exe" version 2>$null) | Select-Object -First 1); $vcode = $LASTEXITCODE }
  } catch { $reported = ''; $vcode = -1 }
  finally {
    $ErrorActionPreference = 'Stop'
    foreach ($n in $saved.Keys) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) }
  }
  if ($probeError) { Fail "version check failed: could not run cilock under a restricted token ($probeError); refusing" }
  if ($reported -cne "cilock $versionClean") {
    $shown = if ($reported) { $reported -replace '^cilock ', '' } else { 'no version' }
    Fail "version check failed: cilock reports $shown, not the requested $versionClean"
  }
  if ($vcode -ne 0) { Fail "version check failed: cilock version exited $vcode" }
  Say "  version: cilock reports $versionClean, the version requested"

  Say "  installing to $dest"
  # Two installers into one directory take turns, each with its own staged file.
  $run = [Guid]::NewGuid().ToString('N')
  $lock = New-Object Threading.Mutex ($false, $lockName)
  try { $held = $lock.WaitOne([TimeSpan]::FromMinutes(5)) } catch [Threading.AbandonedMutexException] { $held = $true }
  if (-not $held) { $lock.Dispose(); Fail "another install into $binDir has not finished after five minutes" }
  $state = @{ keepOld = $false }
  try {
    # Again under the lock: another install may have finished since the first check.
    NoDowngrade $dest $versionClean
    # The binary and its record change together: the old binary is kept as
    # .old until the record is in place, and comes back if either step fails.
    $record = Join-Path $binDir 'cilock.install'
    # The bytes that move in, and the digest recorded, are the signed ones.
    Copy-Item -LiteralPath "$tmp/cilock.exe" -Destination "$dest.$run.new" -Force
    $staged = Hex (FileSha256 "$dest.$run.new")
    if ($staged -cne $signedSha) { Fail "the staged $dest.$run.new hashes to $staged, not the signed $signedSha; refusing" }
    [IO.File]::WriteAllText("$record.$run.new", "$versionClean $signedSha")
    $hadOld = Test-Path -LiteralPath $dest
    $restore = {
      if (-not $hadOld) { Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue; return }
      try {
        if (Test-Path -LiteralPath $dest) { [IO.File]::Delete($dest) }
        Move-Item -LiteralPath "$dest.$run.old" -Destination $dest
      } catch { $state.keepOld = $true; Say "  the previous cilock.exe could not be put back; it is at $dest.$run.old" }
    }
    if (-not $hadOld) { Move-Item -LiteralPath "$dest.$run.new" -Destination $dest }
    else {
      # One atomic swap when nothing has the old file open; a running cilock.exe
      # (cilockd) can only be renamed, so then it moves aside first.
      try { [IO.File]::Replace("$dest.$run.new", $dest, "$dest.$run.old") }
      catch {
        # ReplaceFile can fail after it moved the original to the backup name
        # (ERROR_UNABLE_TO_MOVE_REPLACEMENT_2): then only the new file moves in.
        if (-not (Test-Path -LiteralPath $dest) -and (Test-Path -LiteralPath "$dest.$run.old")) {
          try { Move-Item -LiteralPath "$dest.$run.new" -Destination $dest } catch { & $restore; throw }
        } else {
          Say "  $dest is in use; moving it aside"
          Remove-Item -LiteralPath "$dest.$run.old" -Force -ErrorAction SilentlyContinue
          Move-Item -LiteralPath $dest -Destination "$dest.$run.old"
          try { Move-Item -LiteralPath "$dest.$run.new" -Destination $dest } catch { & $restore; throw }
        }
      }
    }
    try {
      if (Test-Path -LiteralPath $record) { [IO.File]::Replace("$record.$run.new", $record, [Management.Automation.Language.NullString]::Value) }
      else { [IO.File]::Move("$record.$run.new", $record) }
    } catch {
      Say "  could not record the install ($($_.Exception.Message)); putting the previous cilock.exe back"
      & $restore; throw
    }
  } finally {
    Remove-Item -LiteralPath "$dest.$run.new", "$record.$run.new" -Force -ErrorAction SilentlyContinue
    if (-not $state.keepOld) { Remove-Item -LiteralPath "$dest.$run.old" -Force -ErrorAction SilentlyContinue }
    $lock.ReleaseMutex(); $lock.Dispose()
  }
  # install.sh also links git-remote-pushgate; the Pushgate transport does not
  # run on Windows yet (#11537), so there is nothing to link.

  # PATH changes only for the installer's own directory, which holds nothing
  # else. A directory you chose (CILOCK_BIN_DIR) may hold other programs, such
  # as a checkout's bin\git.exe, so it goes on PATH only when you ask.
  $modifyPath = if ($env:CILOCK_MODIFY_PATH) { $env:CILOCK_MODIFY_PATH -eq '1' } else { -not $env:CILOCK_BIN_DIR }
  if (-not $modifyPath) { Say "  PATH: not changed; run $dest by its full path, or set CILOCK_MODIFY_PATH=1 to add $binDir" }
  else {
    # The binary is in place by now; a PATH that cannot be written is reported, not fatal.
    try { AddToPath $binDir $scope }
    catch { Say "  warning: cilock is installed at $dest, but the $scope PATH could not be updated ($($_.Exception.Message)); add $binDir to PATH yourself" }
    $first = FirstOnPath $binDir
    if ($first) { Say "  warning: new terminals will run $first, which comes before $binDir on PATH. Run $dest by its full path, or remove that copy." }
  }
  if ($modifyPath) {
    # This session runs the new cilock first, whatever else PATH holds.
    $sep = [IO.Path]::PathSeparator
    $env:Path = (@($binDir) + @($env:Path -split $sep | Where-Object { $_ -and $_.TrimEnd('\') -ne $binDir.TrimEnd('\') })) -join $sep
  }

  $commit = @($manifest.versions | Where-Object { $_.version -ceq $version } | ForEach-Object { [string]$_.commit })
  $seed = if ($commit.Count -eq 1 -and $commit[0] -cmatch '^[0-9a-f]{40}$') { $commit[0] } else { "<full 40-hex commit of $version>" }
  $stem = "cilock-$versionClean-windows-$arch"
  Say ''
  Say "cilock $version installed."
  Say '  PS> cilock version'
  Say ''
  Say 'Verify provenance with an INDEPENDENTLY TRUSTED cilock, a DIFFERENT binary'
  Say "from the one just installed: 'cilock' now resolves to $dest, and a"
  Say 'compromised binary verifying itself simply reports success.'
  Say '  $TRUSTED_CILOCK = "C:\path\to\a\cilock\you\already\trust.exe"'
  Say "  Invoke-WebRequest -UseBasicParsing $distBase/policy/release-policy.json -OutFile release-policy.json"
  Say "  Invoke-WebRequest -UseBasicParsing $base/$stem.build.att.json -OutFile $stem.build.att.json"
  Say "  Invoke-WebRequest -UseBasicParsing $base/$stem.source-git.att.json -OutFile $stem.source-git.att.json"
  Say "  & `$TRUSTED_CILOCK verify '$($dest -replace "'", "''")' --policy release-policy.json ``"
  Say "    --attestations $stem.build.att.json --attestations $stem.source-git.att.json ``"
  Say "    -s sha1:$seed --platform-url="
} finally {
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
}
