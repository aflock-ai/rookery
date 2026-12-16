# Regression test for install.ps1: runs the real installer against a loopback
# HTTP "distribution" and a stand-in Sigstore this harness generates (no
# network, no secrets). It mirrors install_test.sh for the Windows installer:
#
#   pwsh -NoProfile -File install_test.ps1            # Linux, macOS or Windows
#   powershell -NoProfile -File install_test.ps1      # Windows PowerShell 5.1
#
# Each case runs the installer once per PowerShell in -Shells (default: every
# one of pwsh and powershell.exe that is on PATH), and once through `iex`, as
# the documented one-liner runs it. Per shell, the installer must:
#   1. install with the manifest's per-file sha256 and print every check,
#      upgrade in place, refuse to downgrade a newer recorded install or to
#      replace (or run) an unrecorded cilock.exe unless CILOCK_VERSION asks,
#      finish the record of an install a restart stopped after cilock.exe
#      moved in (and drop a pending record that names other bytes),
#      keep a %VAR% PATH entry and add the directory once (Windows), and read a relative CILOCK_BIN_DIR from PowerShell's
#      location;
#   2. refuse a tampered archive (sha256 mismatch) and install nothing;
#   3. fall back to checksums-sha256.txt when the manifest has no sha256, and
#      refuse when that file has no line, or two, for the archive;
#   4. refuse a manifest sha256 that is not 64 lowercase hex digits, or an
#      archive the manifest lists twice;
#   5. refuse an archive without exactly one cilock.exe;
#  13. refuse unless the Sigstore bundle verifies against the pinned root: a
#      binary swapped with its manifest digest, another signer (tag, branch,
#      repository, or a case variant of any), another issuer, a look-alike CA, a forged or out-of-window
#      log time, a signature over other bytes, a certificate not for code
#      signing, a missing bundle, a signed OLDER binary served as this
#      version, or (Windows only) the other architecture's build; a main-ref
#      certificate installs; a pre-release that only the
#      unsigned "latest" names refuses, and installs when CILOCK_VERSION names it;
#  16. take the version from the release statement (#25407): a missing,
#      unsigned, tampered, foreign-signed or malformed statement, and one for
#      another version, all refuse;
#   N. never run the cilock.exe it downloads, in any case above (#25407): every
#      stand-in writes the file CILOCK_TEST_GROUPS_OUT names when it runs;
#   9. print the provenance command with this version's manifest commit, or a
#      placeholder when it records none;
#  10. refuse on a host that is not Windows, naming install.sh;
# and in every case remove its staging directory. P: the trust root pinned in
# install.ps1 is byte-for-byte the one pinned in install.sh.
#
# On Windows the stand-in cilock.exe must be a real executable: pass -Fakes,
# a directory of cilock-<v>.exe printing "cilock <v>" for 9.9.9, 9.9.8 and
# 9.9.10-rc.1, 9.9.11 (and cilock-9.9.9-otherarch.exe, the other architecture's
# build, for the PE check), or have `go` on PATH and the harness builds them.
param([string]$Shells, [string]$Fakes)  # -Shells: comma-separated
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$isWin = $env:OS -eq 'Windows_NT'
$work = Join-Path ([IO.Path]::GetTempPath()) ('install-ps1-test-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$VERSION = 'v9.9.9'; $CLEAN = '9.9.9'; $RC = 'v9.9.10-rc.1'
$COMMIT = '0123456789abcdef0123456789abcdef01234567'
$ARCH = if ([string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'arm64' } else { 'amd64' }
$ARCHIVE = "cilock-$CLEAN-windows-$ARCH.zip"
$IDENTITY = 'https://github.com/testifysec/judge/.github/workflows/release-fanout.yml@refs/tags/'
$MAIN = 'https://github.com/testifysec/judge/.github/workflows/release-fanout.yml@refs/heads/main'
$script:failed = 0

$shellList = if ($Shells) { @($Shells -split ',') } else { @(@('pwsh', 'powershell') | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue }) }
if (-not $shellList) { throw 'no pwsh or powershell on PATH' }
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue

function Hex([byte[]]$b) { ([BitConverter]::ToString($b) -replace '-', '').ToLowerInvariant() }
function Pem([string]$label, [byte[]]$der) {
  $b = [Convert]::ToBase64String($der) -replace '(.{64})', "`$1`n"
  "-----BEGIN $label-----`n$($b.TrimEnd("`n"))`n-----END $label-----"
}
function Sha256File([string]$p) { Hex ([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($p))) }
# DerSig turns .NET's r||s signature into the DER form cosign writes.
function DerSig([byte[]]$rs) {
  $n = $rs.Length / 2; $parts = @()
  foreach ($h in 0, 1) {
    $v = [byte[]]$rs[($h * $n)..($h * $n + $n - 1)]
    $i = 0; while ($i -lt $v.Length - 1 -and $v[$i] -eq 0) { $i++ }
    $v = [byte[]]$v[$i..($v.Length - 1)]
    if ($v[0] -ge 0x80) { $v = [byte[]](@(0) + $v) }
    $parts += , ([byte[]](@(2, $v.Length) + $v))
  }
  $body = [byte[]]($parts[0] + $parts[1])
  [byte[]](@(0x30, $body.Length) + $body)
}

# --- a stand-in Sigstore: Fulcio root and intermediate (good and evil), Rekor key
$now = [DateTimeOffset]::UtcNow
function NewCa([string]$name) {
  $k = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP384)
  $r = New-Object Security.Cryptography.X509Certificates.CertificateRequest ('O=sigstore.dev, CN=sigstore', $k, [Security.Cryptography.HashAlgorithmName]::SHA384)
  $r.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509BasicConstraintsExtension ($true, $false, 0, $true)))
  $root = $r.CreateSelfSigned($now.AddDays(-30), $now.AddDays(30))
  $ik = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP384)
  $ir = New-Object Security.Cryptography.X509Certificates.CertificateRequest ('O=sigstore.dev, CN=sigstore-intermediate', $ik, [Security.Cryptography.HashAlgorithmName]::SHA384)
  $ir.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509BasicConstraintsExtension ($true, $true, 0, $true)))
  $int = $ir.Create($root, $now.AddDays(-29), $now.AddDays(29), [byte[]](2))
  @{ Root = $root; Int = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::CopyWithPrivateKey($int, $ik) }
}
$ca = @{ good = (NewCa good); evil = (NewCa evil) }
$rekor = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
$rp = $rekor.ExportParameters($false)
function Hex2([string]$h) { [byte[]]($h -split '(..)' | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) }) }
$spki = [byte[]]((Hex2 '3059301306072a8648ce3d020106082a8648ce3d03010703420004') + $rp.Q.X + $rp.Q.Y)
$logId = Hex ([Security.Cryptography.SHA256]::Create().ComputeHash($spki))

# The installer under test: install.ps1 with its pinned root swapped for ours.
$src = [IO.File]::ReadAllText((Join-Path $here 'install.ps1'))
$block = [regex]::Match($src, '(?s)# BEGIN pinned trust root\r?\n.*?# END pinned trust root')
if (-not $block.Success) { throw 'install.ps1 has no pinned trust root block to swap' }
$standIn = "# BEGIN pinned trust root`n`$FULCIO_ROOT = @'`n$(Pem CERTIFICATE $ca.good.Root.RawData)`n'@`n" +
  "`$FULCIO_INTERMEDIATE = @'`n$(Pem CERTIFICATE $ca.good.Int.RawData)`n'@`n" +
  "`$REKOR_KEY = @'`n$(Pem 'PUBLIC KEY' $spki)`n'@`n`$REKOR_LOG_ID = '$logId'`n# END pinned trust root"
$installer = Join-Path $work 'install.ps1'
# The size cap shrinks to 8 MB here (the stand-ins are under 3 MB), so the
# oversize cases stay small.
if (([regex]::Matches($src, '(?m)^\$MAX_BYTES = 512MB$')).Count -ne 1) { throw 'install.ps1 has no single $MAX_BYTES = 512MB line to swap' }
[IO.File]::WriteAllText($installer, ($src.Replace($block.Value, $standIn) -replace '(?m)^\$MAX_BYTES = 512MB$', '$MAX_BYTES = 8MB'))

# SignBundle writes a Sigstore v0.3 bundle for $bin as cosign sign-blob does
# (hashedrekord, Rekor v1 signed entry timestamp), with overrides.
function SignBundle([string]$bin, [string]$out, [string]$san = "$IDENTITY$VERSION", [string]$issuer = 'https://token.actions.githubusercontent.com',
    [string]$caName = 'good', [long]$t = $now.ToUnixTimeSeconds(), [long]$claim = -1, [string]$sigOf = $bin, [string]$eku = '1.3.6.1.5.5.7.3.3') {
  $k = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
  $r = New-Object Security.Cryptography.X509Certificates.CertificateRequest ('CN=leaf', $k, [Security.Cryptography.HashAlgorithmName]::SHA384)
  $sb = New-Object Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder; $sb.AddUri([uri]$san)
  $r.CertificateExtensions.Add($sb.Build($true))
  $oids = New-Object Security.Cryptography.OidCollection; [void]$oids.Add((New-Object Security.Cryptography.Oid $eku))
  $r.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension ($oids, $false)))
  $r.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509Extension ('1.3.6.1.4.1.57264.1.1', [Text.Encoding]::UTF8.GetBytes($issuer), $false)))
  $leaf = $r.Create($ca[$caName].Int, $now.AddMinutes(-10), $now.AddMinutes(10), [byte[]](7))
  $bytes = [IO.File]::ReadAllBytes($sigOf)
  $sig = [Convert]::ToBase64String((DerSig $k.SignData($bytes, [Security.Cryptography.HashAlgorithmName]::SHA256)))
  $cert = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes((Pem CERTIFICATE $leaf.RawData) + "`n"))
  $body = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(('{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{"data":{"hash":{"algorithm":"sha256","value":"' + (Sha256File $bin) + '"}},"signature":{"content":"' + $sig + '","publicKey":{"content":"' + $cert + '"}}}}')))
  $set = [Text.Encoding]::UTF8.GetBytes('{"body":"' + $body + '","integratedTime":' + $t + ',"logID":"' + $logId + '","logIndex":42}')
  $setSig = [Convert]::ToBase64String((DerSig $rekor.SignData($set, [Security.Cryptography.HashAlgorithmName]::SHA256)))
  if ($claim -lt 0) { $claim = $t }
  [IO.File]::WriteAllText($out, '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial":{"certificate":{"rawBytes":"' + $cert + '"}, "tlogEntries":[{"logIndex":"42", "kindVersion":{"kind":"hashedrekord", "version":"0.0.1"}, "integratedTime":"' + $claim + '", "inclusionPromise":{"signedEntryTimestamp":"' + $setSig + '"}, "canonicalizedBody":"' + $body + '"}]}, "messageSignature":{"messageDigest":{"algorithm":"SHA2_256", "digest":"AA=="}, "signature":"' + $sig + '"}}')
}

# --- the stand-in cilock.exe, this version and an older one
function FakeExe([string]$version, [string]$out) {
  if ($Fakes) { Copy-Item (Join-Path $Fakes "cilock-$version.exe") $out; return }
  if (-not $isWin) {
    [IO.File]::WriteAllText($out, "#!/bin/sh`n[ -z `"`${CILOCK_TEST_GROUPS_OUT:-}`" ] || echo ran >> `"`$CILOCK_TEST_GROUPS_OUT`"`necho `"cilock $version`"`n"); & chmod +x $out; return
  }
  $go = Join-Path $work "fake-$version"; New-Item -ItemType Directory $go | Out-Null
  [IO.File]::WriteAllText("$go/main.go", "package main`nimport (`"fmt`"; `"os`")`nfunc main() { if p := os.Getenv(`"CILOCK_TEST_GROUPS_OUT`"); p != `"`" { _ = os.WriteFile(p, []byte(`"ran`"), 0o644) }; fmt.Println(`"cilock $version`") }`n")
  [IO.File]::WriteAllText("$go/go.mod", "module fake`ngo 1.21`n")
  Push-Location $go; try { $env:GOOS = 'windows'; & go build -o $out . ; if ($LASTEXITCODE) { throw 'go build failed' } } finally { Pop-Location }
}
$bins = Join-Path $work 'bins'; New-Item -ItemType Directory $bins | Out-Null
FakeExe $CLEAN "$bins/cilock.exe"
New-Item -ItemType Directory "$bins/older", "$bins/rc" | Out-Null
FakeExe '9.9.8' "$bins/older/cilock.exe"
FakeExe $RC.Substring(1) "$bins/rc/cilock.exe"
New-Item -ItemType Directory "$bins/newer" | Out-Null
FakeExe '9.9.11' "$bins/newer/cilock.exe"
# A cilock.exe some checkout placed in the bin dir; on a POSIX host it leaves a
# mark when run, so the harness can tell it never ran.
New-Item -ItemType Directory "$bins/planted" | Out-Null
$plantedMark = Join-Path $work 'planted-ran'
if ($isWin) { Copy-Item "$bins/newer/cilock.exe" "$bins/planted/cilock.exe" }
else { [IO.File]::WriteAllText("$bins/planted/cilock.exe", "#!/bin/sh`ntouch '$plantedMark'`necho `"cilock 9.9.1`"`n"); & chmod +x "$bins/planted/cilock.exe" }
if ($Fakes -and (Test-Path (Join-Path $Fakes "cilock-$CLEAN-otherarch.exe"))) {
  New-Item -ItemType Directory "$bins/otherarch" | Out-Null; FakeExe "$CLEAN-otherarch" "$bins/otherarch/cilock.exe"
}
$rnd = New-Object byte[] (12MB); (New-Object Random 7).NextBytes($rnd); [IO.File]::WriteAllBytes("$bins/random.bin", $rnd)
New-Item -ItemType Directory "$bins/bomb" | Out-Null; [IO.File]::WriteAllBytes("$bins/bomb/cilock.exe", (New-Object byte[] (20MB)))
New-Item -ItemType Directory "$bins/swapped" | Out-Null
[IO.File]::WriteAllBytes("$bins/swapped/cilock.exe", [byte[]]([IO.File]::ReadAllBytes("$bins/cilock.exe") + [byte[]](0x0a)))
if (-not $isWin) { & chmod +x "$bins/swapped/cilock.exe" }

function Zip([string]$out, [hashtable]$members) {
  $z = [IO.Compression.ZipFile]::Open($out, 'Create')
  try { foreach ($m in $members.Keys) { [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z, $members[$m], $m) } } finally { $z.Dispose() }
}

# --- the loopback distribution: a TCP listener in its own runspace serves $dist
# over HTTP/1.1, one request per connection. Not HttpListener: on Windows that
# needs a URL reservation (netsh http add urlacl) an unelevated account lacks.
# The body goes out chunked, with no Content-Length, so the installer's size
# cap is met while it reads, as it would be from a server that sends none.
$dist = Join-Path $work 'dist'
$listener = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0); $listener.Start()
$port = $listener.LocalEndpoint.Port
$rs = [PowerShell]::Create()
[void]$rs.AddScript({ param($l, $root)
    while ($true) {
      try { $c = $l.AcceptTcpClient() } catch { break }
      try {
        $s = $c.GetStream(); $r = New-Object IO.StreamReader ($s, [Text.Encoding]::ASCII)
        $target = ([string]$r.ReadLine() -split ' ')[1]
        while ($r.ReadLine()) { }
        $p = Join-Path $root ([Uri]::UnescapeDataString(($target -split '\?')[0]).TrimStart('/') -replace '/', [IO.Path]::DirectorySeparatorChar)
        $ascii = [Text.Encoding]::ASCII
        if ($target -and (Test-Path -LiteralPath $p -PathType Leaf)) {
          $b = [IO.File]::ReadAllBytes($p)
          $h = $ascii.GetBytes("HTTP/1.1 200 OK`r`nTransfer-Encoding: chunked`r`nConnection: close`r`n`r`n")
          $s.Write($h, 0, $h.Length)
          if ($b.Length) { $h = $ascii.GetBytes(('{0:x}' -f $b.Length) + "`r`n"); $s.Write($h, 0, $h.Length); $s.Write($b, 0, $b.Length); $h = $ascii.GetBytes("`r`n"); $s.Write($h, 0, $h.Length) }
          $h = $ascii.GetBytes("0`r`n`r`n"); $s.Write($h, 0, $h.Length)
        } else { $h = $ascii.GetBytes("HTTP/1.1 404 Not Found`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"); $s.Write($h, 0, $h.Length) }
        $s.Flush()
      } catch { } finally { $c.Close() }
    } }).AddArgument($listener).AddArgument($dist)
$handle = $rs.BeginInvoke()

# Release builds $dist for one case. $files maps a dl/<version>/ name to a
# source path; $manifestSha is the archive's manifest digest ('' = none).
# The release statement names $stFor's digest (default $exe) under $stVer
# (default $ver), signed on main as releases are; $stMode is good, none,
# unsigned, tampered or bad-header, and $stSan overrides its signer.
function Release([string]$exe, [string]$bundleFrom, [string]$manifestSha = 'auto', $checksums = $null, [string]$commit = $COMMIT, [hashtable]$zipMembers = $null, [switch]$dupe, [string]$ver = $VERSION,
    [string]$stFor = '', [string]$stVer = '', [string]$stMode = 'good', [string]$stSan = $MAIN) {
  if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
  $ARCHIVE = "cilock-$($ver.Substring(1))-windows-$ARCH.zip"; $BUNDLE = "cilock-$($ver.Substring(1))-windows-$ARCH.cosign.bundle"
  $d = Join-Path (Join-Path $dist 'dl') $ver; New-Item -ItemType Directory -Force $d | Out-Null
  if (-not $zipMembers) { $zipMembers = @{ 'cilock.exe' = $exe } }
  Zip "$d/$ARCHIVE" $zipMembers
  if ($manifestSha -eq 'auto') { $manifestSha = Sha256File "$d/$ARCHIVE" }
  if ($bundleFrom) { Copy-Item $bundleFrom "$d/$BUNDLE" }
  if ($stMode -ne 'none') {
    if (-not $stFor) { $stFor = $exe }; if (-not $stVer) { $stVer = $ver }
    $st = "$d/cilock-$($ver.Substring(1)).statement"; $sha = Sha256File $stFor; $sv = $stVer.Substring(1)
    $head = if ($stMode -eq 'bad-header') { 'cilock-release-statement v2' } else { 'cilock-release-statement v1' }
    [IO.File]::WriteAllText($st, "$head`ncilock $sv linux amd64 cilock $sha`ncilock $sv windows $ARCH cilock.exe $sha`n")
    if ($stMode -ne 'unsigned') { SignBundle $st "$st.cosign.bundle" -san $stSan }
    if ($stMode -eq 'tampered') { [IO.File]::AppendAllText($st, "cilock $sv windows $ARCH cilock.exe $sha`n") }
  }
  if ($null -ne $checksums) { [IO.File]::WriteAllText("$d/checksums-sha256.txt", $checksums.Replace('@SHA@', (Sha256File "$d/$ARCHIVE"))) }
  $files = @(@{ name = "$BUNDLE.unrelated"; sha256 = ('f' * 64) })
  if ($manifestSha) { $files += @{ name = $ARCHIVE; sha256 = $manifestSha } }
  if ($dupe) { $files += @{ name = $ARCHIVE; sha256 = ('e' * 64) } }
  $v = [ordered]@{ version = $ver }; if ($commit) { $v.commit = $commit }; $v.files = $files
  $other = [ordered]@{ version = 'v9.9.7-test'; commit = ('fedcba9876543210' * 3).Substring(0, 40); files = @() }
  [IO.File]::WriteAllText("$dist/dl/manifest.json", (@{ latest = $ver; versions = @($other, $v) } | ConvertTo-Json -Depth 6))
}

$stage = Join-Path $work 'stage'
# Any stand-in the installer runs writes here (case N), in a directory Everyone
# may write on Windows, so a run under another identity (the restricted token
# or LocalService the removed version probe used) still leaves the mark.
$ranDir = Join-Path $work 'ran-dir'; New-Item -ItemType Directory $ranDir | Out-Null
if ($isWin) {
  $acl = Get-Acl -LiteralPath $ranDir
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule ((New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'), 'Modify', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
  Set-Acl -LiteralPath $ranDir -AclObject $acl
}
$ranMark = Join-Path $ranDir 'ran'
function Run([string]$shell, [string]$mode = 'file', [hashtable]$envs = @{}, [string]$after = '', [string]$before = '', [switch]$sameBin) {
  if (-not $sameBin) { $script:bin = Join-Path $work ('bin-' + [Guid]::NewGuid().ToString('N')) }
  if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }; New-Item -ItemType Directory $stage | Out-Null
  $set = @{ OS = 'Windows_NT'
    CILOCK_DIST_BASE = "http://127.0.0.1:$port"; CILOCK_BIN_DIR = $script:bin; CILOCK_MODIFY_PATH = '0'
    CILOCK_VERSION = $null; CILOCK_INSTALL_SCOPE = $null; NO_COLOR = '1'; TERM = 'dumb'; TMP = $stage; TEMP = $stage; TMPDIR = $stage
    CILOCK_TEST_GROUPS_OUT = $ranMark }
  foreach ($k in $envs.Keys) { $set[$k] = $envs[$k] }
  $saved = @{}; foreach ($k in $set.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $set[$k]) }
  $ErrorActionPreference = 'Continue'   # 5.1: a child's stderr under 'Stop' would throw here
  try {
    # -EncodedCommand: Windows strips the inner double quotes of a -Command
    # argument on its way to a child process.
    $cmd = "$before; Get-Content -Raw -LiteralPath '$installer' | Invoke-Expression; $after"
    if ($mode -eq 'iex') { $out = & $shell -NoProfile -NonInteractive -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))) 2>&1 }
    else { $out = & $shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $installer 2>&1 }
    $script:code = $LASTEXITCODE
  } finally { foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) } }
  $script:out = ($out | ForEach-Object { "$_" }) -join "`n"
}
function Check([string]$label, [bool]$ok, [string]$why) {
  if (@(Get-ChildItem -Force $stage).Count -ne 0) { $ok = $false; $why += ' (and left its staging directory behind)' }
  if ($ok) { Write-Host "PASS[$label]: $why" } else { Write-Host "FAIL[$label]: $why"; ($script:out -split "`n") | ForEach-Object { Write-Host "    | $_" }; $script:failed++ }
}
function Installed { Test-Path -LiteralPath (Join-Path $script:bin 'cilock.exe') }
# Seed puts $exe in the current bin with the record this installer writes.
function Seed([string]$exe, [string]$v) {
  Copy-Item $exe (Join-Path $script:bin 'cilock.exe') -Force
  [IO.File]::WriteAllText((Join-Path $script:bin 'cilock.install'), "$v $(Sha256File $exe)")
}
# PathCase (Windows, INSTALL_TEST_PATH_CASE=1 only: it rewrites this user's
# PATH, so only on a disposable host or CI runner): the default update keeps an existing
# %VAR% entry unexpanded, stays REG_EXPAND_SZ, and adds the directory once over
# two installs. This user's PATH is restored afterwards.
function PathCase([string]$sh, [string]$tag) {
  $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
  $had = $k.GetValueNames() -contains 'Path'
  $orig = $k.GetValue('Path', '', 'DoNotExpandEnvironmentNames'); $kind = if ($had) { $k.GetValueKind('Path') } else { $null }
  try {
    $keep = '%SystemRoot%\w1-install-test-keep'
    $k.SetValue('Path', $keep, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    Run $sh 'file' @{ CILOCK_MODIFY_PATH = '1' }
    $c1 = $code
    Run $sh 'file' @{ CILOCK_MODIFY_PATH = '1'; CILOCK_VERSION = $VERSION } -sameBin
    $raw = $k.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $n = @($raw -split ';' | Where-Object { $_ -eq $script:bin }).Count
    Check "path/$tag" ($c1 -eq 0 -and $code -eq 0 -and $raw.StartsWith("$keep;") -and $n -eq 1 -and $k.GetValueKind('Path') -eq 'ExpandString') "the user PATH keeps $keep unexpanded, stays REG_EXPAND_SZ and gains the directory once over two installs"
  } finally {
    if ($had) { $k.SetValue('Path', $orig, $kind) } else { $k.DeleteValue('Path', $false) }
    $k.Dispose()
  }
}
# pwsh wraps an error to the console width, so compare with whitespace collapsed.
function Flat([string]$s) { ($s -replace '[\s|]+', ' ') }
function Refused([string]$text) { $script:code -ne 0 -and -not (Installed) -and (Flat $script:out).Contains((Flat $text)) }

$b = Join-Path $work 'bundles'; New-Item -ItemType Directory $b | Out-Null
SignBundle "$bins/cilock.exe" "$b/good"
SignBundle "$bins/cilock.exe" "$b/main" -san $MAIN
SignBundle "$bins/older/cilock.exe" "$b/older" -san $MAIN
SignBundle "$bins/rc/cilock.exe" "$b/rc" -san $MAIN
if (Test-Path "$bins/otherarch") { SignBundle "$bins/otherarch/cilock.exe" "$b/otherarch" }
$bad = [ordered]@{
  'other-tag' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -san "${IDENTITY}v9.9.8" }; want = 'signer is not' }
  'other-branch' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -san ($MAIN -replace 'main$', 'feature') }; want = 'signer is not' }
  'other-repo' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -san ("$IDENTITY$VERSION" -replace 'testifysec/judge', 'evil/judge') }; want = 'signer is not' }
  'main-case' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -san ($MAIN -replace 'main$', 'Main') }; want = 'signer is not' }
  'tag-case' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -san ("$IDENTITY$VERSION" -replace 'testifysec', 'TestifySec') }; want = 'signer is not' }
  'issuer-case' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -issuer 'https://Token.actions.githubusercontent.com' }; want = 'issuer is not' }
  'issuer' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -issuer 'https://issuer.example' }; want = 'issuer is not' }
  'bad-sig' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -sigOf "$bins/older/cilock.exe" }; want = 'ECDSA signature over cilock does not verify' }
  'not-codesign' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -eku '1.3.6.1.5.5.7.3.1' }; want = 'not for code signing' }
  'evil-ca' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -caName evil }; want = 'not issued by the pinned' }
  'forged-time' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -claim 1700000000 }; want = 'signed entry timestamp does not verify' }
  'before-cert' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -t $now.AddDays(-1).ToUnixTimeSeconds() }; want = 'not valid when Rekor logged it' }
  'after-cert' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -t $now.AddDays(1).ToUnixTimeSeconds() }; want = 'not valid when Rekor logged it' }
  'before-ca' = @{ f = { SignBundle "$bins/cilock.exe" "$b/x" -t 1000000000 }; want = 'not valid when Rekor logged it' }
}

try {
  foreach ($sh in $shellList) {
    $tag = Split-Path -Leaf $sh
    Release "$bins/cilock.exe" "$b/good"
    foreach ($mode in 'file', 'iex') {
      Run $sh $mode
      $ok = $code -eq 0 -and (Installed) -and $out.Contains('verifying SHA256 against the release manifest') -and $out.Contains('valid signed entry timestamp') -and
        $out.Contains('valid at the logged time') -and $out.Contains("signer is $IDENTITY$VERSION") -and $out.Contains('its ECDSA signature verifies') -and $out.Contains("names cilock $CLEAN for windows/$ARCH")
      Check "1/$tag/$mode" $ok 'installs with the manifest sha256 and prints every check'
    }
    Check "9/$tag" ($out.Contains("-s sha1:$COMMIT")) "the provenance command seeds this version's manifest commit"
    Check "9q/$tag" ($out.Contains("verify '$($script:bin)") -and $out.Contains("cilock.exe' --policy") -and $out.Contains('--platform-url=')) 'the printed command quotes the install path and passes an explicit empty platform URL'
    Run $sh 'iex' @{ CILOCK_NO_TELEMETRY = 'keep-me' } 'Write-Output "after: [$env:CILOCK_NO_TELEMETRY] [$env:CILOCK_SKIP_VERSION_CHECK]"'
    Check "1e/$tag" ($code -eq 0 -and $out.Contains('after: [keep-me] []')) "the caller's CILOCK_NO_TELEMETRY survives an iex install, and nothing is left set"
    # An upgrade over a cilock.exe this installer recorded replaces it in one
    # step, without moving it aside, and leaves only the record beside it.
    Seed "$bins/older/cilock.exe" '9.9.8'
    Run $sh 'file' -sameBin
    Check "1u/$tag" ($code -eq 0 -and (Sha256File (Join-Path $script:bin 'cilock.exe')) -eq (Sha256File "$bins/cilock.exe") -and -not $out.Contains('is in use') -and @(Get-ChildItem -Force $script:bin | Where-Object { $_.Name -ne 'cilock.exe' -and $_.Name -ne 'cilock.install' }).Count -eq 0) 'an upgrade over an older recorded cilock.exe replaces it in place and leaves no staging file'
    # No silent downgrade: a newer recorded cilock.exe stops an unversioned
    # install, and CILOCK_VERSION overrides it.
    Seed "$bins/newer/cilock.exe" '9.9.11'
    Run $sh 'file' -sameBin
    Check "1d/$tag" ($code -ne 0 -and (Flat $out).Contains('refusing to downgrade') -and -not $out.Contains('downloading') -and (Sha256File (Join-Path $script:bin 'cilock.exe')) -eq (Sha256File "$bins/newer/cilock.exe")) 'an unversioned install refuses to replace a newer cilock.exe'
    Run $sh 'file' @{ CILOCK_VERSION = $VERSION } -sameBin
    Check "1d2/$tag" ($code -eq 0 -and (Sha256File (Join-Path $script:bin 'cilock.exe')) -eq (Sha256File "$bins/cilock.exe")) 'CILOCK_VERSION installs the older release on purpose'
    # A cilock.exe with no record (one a checkout placed there) is never run, and
    # is replaced only when CILOCK_VERSION asks; a record whose digest no longer
    # matches counts as none.
    Copy-Item "$bins/planted/cilock.exe" (Join-Path $script:bin 'cilock.exe') -Force
    Remove-Item -Force -ErrorAction SilentlyContinue $plantedMark
    Run $sh 'file' -sameBin
    Check "1p/$tag" ($code -ne 0 -and (Flat $out).Contains('has no record of it') -and -not (Test-Path $plantedMark)) 'an unrecorded cilock.exe is refused without being run'
    Run $sh 'file' @{ CILOCK_VERSION = $VERSION } -sameBin
    Check "1p2/$tag" ($code -eq 0 -and (Sha256File (Join-Path $script:bin 'cilock.exe')) -eq (Sha256File "$bins/cilock.exe") -and -not (Test-Path $plantedMark)) 'CILOCK_VERSION replaces it, still without running it'
    # 1i: a restart between replacing cilock.exe and replacing its record (#25415)
    # leaves the new binary, the old record and the pending record the install
    # wrote first. The next unpinned install finishes the record, not refuses.
    $exeAt = Join-Path $script:bin 'cilock.exe'; $recAt = Join-Path $script:bin 'cilock.install'
    $onlyBinAndRecord = { @(Get-ChildItem -Force $script:bin | Where-Object { $_.Name -ne 'cilock.exe' -and $_.Name -ne 'cilock.install' }).Count -eq 0 }
    Seed "$bins/older/cilock.exe" '9.9.8'
    Copy-Item "$bins/cilock.exe" $exeAt -Force
    [IO.File]::WriteAllText("$recAt.pending", "$CLEAN $(Sha256File "$bins/cilock.exe")")
    Run $sh 'file' -sameBin
    Check "1i/$tag" ($code -eq 0 -and $out.Contains("recovered the record of an interrupted install of cilock $CLEAN") -and [IO.File]::ReadAllText($recAt) -eq "$CLEAN $(Sha256File "$bins/cilock.exe")" -and (& $onlyBinAndRecord)) 'an install a restart stopped after cilock.exe moved in is finished by the next unpinned install'
    # Stopped before cilock.exe moved: the pending record names other bytes, so
    # it is dropped and the old record still holds.
    Seed "$bins/older/cilock.exe" '9.9.8'
    [IO.File]::WriteAllText("$recAt.pending", "$CLEAN $(Sha256File "$bins/cilock.exe")")
    Run $sh 'file' -sameBin
    Check "1i-before/$tag" ($code -eq 0 -and -not $out.Contains('recovered') -and (Sha256File $exeAt) -eq (Sha256File "$bins/cilock.exe") -and (& $onlyBinAndRecord)) 'a pending record for bytes that never moved in is dropped, and the upgrade goes on'
    # A pending record is no record for a binary it does not name: an unrecorded
    # cilock.exe beside a pending record for other bytes still refuses.
    Copy-Item "$bins/planted/cilock.exe" $exeAt -Force; Remove-Item -Force $recAt
    [IO.File]::WriteAllText("$recAt.pending", "9.9.11 $(Sha256File "$bins/newer/cilock.exe")")
    Remove-Item -Force -ErrorAction SilentlyContinue $plantedMark
    Run $sh 'file' -sameBin
    Check "1i-other/$tag" ($code -ne 0 -and (Flat $out).Contains('has no record of it') -and -not (Test-Path "$recAt.pending") -and -not (Test-Path $plantedMark)) 'a pending record naming other bytes recovers nothing'
    # A malformed pending record is dropped too.
    Seed "$bins/older/cilock.exe" '9.9.8'
    Copy-Item "$bins/cilock.exe" $exeAt -Force
    [IO.File]::WriteAllText("$recAt.pending", "v$CLEAN $(Sha256File "$bins/cilock.exe")")
    Run $sh 'file' -sameBin
    Check "1i-malformed/$tag" ($code -ne 0 -and (Flat $out).Contains('has no record of it') -and -not (Test-Path "$recAt.pending")) 'a malformed pending record recovers nothing'
    if ($isWin) {
      # A record held open without delete sharing stops the record move: the
      # install fails and the previous cilock.exe and record stay as they were.
      Seed "$bins/older/cilock.exe" '9.9.8'
      $recPath = Join-Path $script:bin 'cilock.install'; $recBefore = [IO.File]::ReadAllText($recPath)
      $h = [IO.File]::Open($recPath, 'Open', 'Read', 'Read')
      try { Run $sh 'file' -sameBin } finally { $h.Dispose() }
      Check "1h/$tag" ($code -ne 0 -and (Sha256File (Join-Path $script:bin 'cilock.exe')) -eq (Sha256File "$bins/older/cilock.exe") -and [IO.File]::ReadAllText($recPath) -eq $recBefore -and @(Get-ChildItem -Force $script:bin | Where-Object { $_.Name -ne 'cilock.exe' -and $_.Name -ne 'cilock.install' }).Count -eq 0) 'a record that cannot be replaced puts the previous cilock.exe back'
    } else { Write-Host "NOT RUN[1h/$tag]: needs Windows file sharing semantics" }
    # Elevated Windows harness: a machine-scope install, the path that used to
    # run the version probe under another identity; case N reads its mark.
    $elevated = $false
    if ($isWin) { try { $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { } }
    if ($elevated) {
      Release "$bins/cilock.exe" "$b/good"
      Run $sh 'file' @{ CILOCK_INSTALL_SCOPE = 'machine' }
      Check "machine/$tag" ($code -eq 0 -and (Installed) -and $out.Contains("names cilock $CLEAN for windows/$ARCH")) 'an elevated machine-scope install binds the version from the statement'
    } else { Write-Host "NOT RUN[machine/$tag]: needs an elevated Windows harness" }
    if ($isWin -and $env:INSTALL_TEST_PATH_CASE -eq '1') { PathCase $sh $tag }
    else { Write-Host "NOT RUN[path/$tag]: it rewrites this user's persistent PATH; set INSTALL_TEST_PATH_CASE=1 on a disposable Windows host or runner" }
    # A relative CILOCK_BIN_DIR is read from PowerShell's location after
    # Set-Location, not from the process's working directory.
    $locB = Join-Path $work ('loc-' + [Guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $locB | Out-Null
    Run $sh 'iex' @{ CILOCK_BIN_DIR = './relbin' } '' "Set-Location -LiteralPath '$locB'"
    $script:bin = Join-Path $locB 'relbin'
    Check "1r/$tag" ($code -eq 0 -and (Installed)) "a relative CILOCK_BIN_DIR installs under the location Set-Location chose"
    Release "$bins/cilock.exe" "$b/good" -commit ''
    Run $sh; Check "9b/$tag" ($code -eq 0 -and $out.Contains("<full 40-hex commit of $VERSION>")) 'no commit recorded: a placeholder, not a guess'

    Release "$bins/cilock.exe" "$b/good" -manifestSha ('0' * 64)
    Run $sh; Check "2/$tag" (Refused 'checksum verification failed') 'a tampered archive is refused'
    Release "$bins/cilock.exe" "$b/good" -manifestSha '' -checksums "@SHA@  $ARCHIVE`n"
    Run $sh; Check "3/$tag" ($code -eq 0 -and (Installed) -and $out.Contains('against checksums-sha256.txt')) 'falls back to checksums-sha256.txt'
    Release "$bins/cilock.exe" "$b/good" -manifestSha '' -checksums "@SHA@  other.zip`n"
    Run $sh; Check "3b/$tag" (Refused 'not exactly one 64-hex-digit digest') 'checksums-sha256.txt without the archive refuses'
    Release "$bins/cilock.exe" "$b/good" -manifestSha '' -checksums "@SHA@  $ARCHIVE`n@SHA@ *$ARCHIVE`n"
    Run $sh; Check "3c/$tag" (Refused 'not exactly one 64-hex-digit digest') 'two listings for the archive refuse'
    Release "$bins/cilock.exe" "$b/good" -manifestSha ''
    Run $sh; Check "3d/$tag" (Refused 'checksums-sha256.txt is missing') 'no manifest sha256 and no checksums file refuses'
    Release "$bins/cilock.exe" "$b/good" -manifestSha ('A' * 64)
    Run $sh; Check "4/$tag" (Refused 'not exactly one 64-hex-digit digest') 'an uppercase or malformed manifest sha256 refuses'
    Release "$bins/cilock.exe" "$b/good" -dupe
    Run $sh; Check "4b/$tag" (Refused 'not exactly one 64-hex-digit digest') 'a manifest listing the archive twice refuses'
    Release "$bins/cilock.exe" "$b/good" -zipMembers @{ 'bin/cilock.exe' = "$bins/cilock.exe" }
    Run $sh; Check "5/$tag" (Refused 'does not hold exactly one cilock.exe') 'an archive without cilock.exe at its root refuses'

    # Oversize: an archive past the cap stops the download, and a small archive
    # whose cilock.exe expands past it stops the extraction, both before any check.
    Release "$bins/cilock.exe" "$b/good" -zipMembers @{ 'cilock.exe' = "$bins/cilock.exe"; 'pad.bin' = "$bins/random.bin" }
    Run $sh; Check "13-big/$tag" ((Refused 'could not download') -and (Flat $out).Contains('8388608')) 'an archive past the size cap is refused while downloading'
    Release "$bins/bomb/cilock.exe" "$b/good"
    Run $sh; Check "13-bomb/$tag" (Refused 'expands past') 'a cilock.exe that expands past the cap is refused while extracting'
    Release "$bins/swapped/cilock.exe" "$b/good"
    Run $sh; Check "13-swapped/$tag" (Refused 'is not the signed one') 'a binary swapped together with its manifest digest refuses'
    Release "$bins/cilock.exe" $null
    Run $sh; Check "13-missing/$tag" (Refused 'no Sigstore bundle') 'a missing bundle refuses'
    Release "$bins/cilock.exe" "$b/main"
    Run $sh; Check "13-main/$tag" ($code -eq 0 -and (Installed) -and $out.Contains("signer is $MAIN")) 'a main-ref certificate installs'
    Release "$bins/older/cilock.exe" "$b/older" -stFor "$bins/cilock.exe"
    Run $sh; Check "13-older/$tag" (Refused "does not name cilock $CLEAN for windows/$ARCH") 'a signed older binary served as this version refuses by the release statement'
    foreach ($name in $bad.Keys) {
      & $bad[$name].f; Release "$bins/cilock.exe" "$b/x"
      Run $sh; Check "13-$name/$tag" (Refused $bad[$name].want) "refuses: $($bad[$name].want)"
    }
    if ($isWin -and $Fakes -and (Test-Path (Join-Path $Fakes "cilock-$CLEAN-otherarch.exe"))) {
      Release "$bins/otherarch/cilock.exe" "$b/otherarch"
      Run $sh; Check "13-otherarch/$tag" (Refused "is not a windows/$ARCH executable") 'a genuinely signed build for the other architecture refuses'
    } else { Write-Host "NOT RUN[13-otherarch/$tag]: needs a Windows host and -Fakes with cilock-$CLEAN-otherarch.exe" }
    Release "$bins/rc/cilock.exe" "$b/rc" -ver $RC
    Run $sh; Check "pre-latest/$tag" (Refused "latest, '$RC', is a pre-release") "a pre-release named by the manifest's latest refuses"
    Run $sh 'file' @{ CILOCK_VERSION = $RC }
    Check "pre-pinned/$tag" ($code -eq 0 -and (Installed) -and $out.Contains("names cilock $($RC.Substring(1)) for windows/$ARCH")) 'the same pre-release installs when CILOCK_VERSION names it'
    # 16. the release statement binds the version.
    Release "$bins/cilock.exe" "$b/main" -stMode none
    Run $sh; Check "16-missing/$tag" (Refused 'no release statement at') 'a release with no statement refuses'
    Release "$bins/cilock.exe" "$b/main" -stMode unsigned
    Run $sh; Check "16-unsigned/$tag" (Refused 'no Sigstore bundle for the release statement') 'an unsigned statement refuses'
    Release "$bins/cilock.exe" "$b/main" -stMode tampered
    Run $sh; Check "16-tampered/$tag" (Refused 'is not the signed one') 'a statement edited after signing refuses'
    Release "$bins/cilock.exe" "$b/main" -stSan ($MAIN -replace 'main$', 'feature')
    Run $sh; Check "16-other-signer/$tag" (Refused 'signer is not') 'a statement another workflow ref signed refuses'
    Release "$bins/cilock.exe" "$b/main" -stVer 'v9.9.8'
    Run $sh; Check "16-other-version/$tag" (Refused "does not name cilock $CLEAN for windows/$ARCH") 'a statement for another version refuses'
    Release "$bins/cilock.exe" "$b/main" -stMode bad-header
    Run $sh; Check "16-bad-header/$tag" (Refused 'is not a cilock-release-statement v1') 'a statement of another format refuses'
    Release "$bins/cilock.exe" "$b/good"
    Run $sh 'file' @{ OS = $null }
    Check "10/$tag" (Refused 'install.sh') 'a host that is not Windows is refused and pointed at install.sh'
  }

  # N: no installer run above ran a cilock.exe it downloaded.
  $script:out = if (Test-Path $ranMark) { [IO.File]::ReadAllText($ranMark) } else { '' }
  Check 'N' (-not (Test-Path $ranMark)) 'no installer run executed the cilock.exe it downloaded'
  # Control: the stand-in run directly does leave the mark, so N can fail.
  $control = Join-Path $work 'ran-control'
  $env:CILOCK_TEST_GROUPS_OUT = $control
  try { & "$bins/cilock.exe" | Out-Null } finally { Remove-Item Env:\CILOCK_TEST_GROUPS_OUT }
  $script:out = ''; Check 'N-control' (Test-Path $control) 'the stand-in cilock.exe, run directly, leaves the mark case N looks for'

  # P: the pinned root is install.sh's, byte for byte.
  $sh = [IO.File]::ReadAllText((Join-Path $here 'install.sh'))
  $ps = [regex]::Match($src, '(?s)# BEGIN pinned trust root.*?# END pinned trust root').Value
  $same = $true
  foreach ($n in 'FULCIO_ROOT', 'FULCIO_INTERMEDIATE', 'REKOR_KEY') {
    $a = [regex]::Match($sh, "(?s)$n='(-----BEGIN.*?-----END [A-Z ]+-----)'").Groups[1].Value
    $p = [regex]::Match($ps, "(?s)\`$$n = @'\r?\n(-----BEGIN.*?-----END [A-Z ]+-----)").Groups[1].Value -replace "`r", ''
    if (-not $a -or $a -cne $p) { $same = $false }
  }
  $id = [regex]::Match($sh, 'REKOR_LOG_ID=([0-9a-f]{64})').Groups[1].Value
  if (-not $id -or -not $ps.Contains("'$id'")) { $same = $false }
  $script:out = ''; Check 'P' $same 'install.ps1 pins the same Sigstore trust root as install.sh'
} finally {
  $listener.Stop(); $rs.Dispose()
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
if ($script:failed) { Write-Host "$($script:failed) case(s) failed"; exit 1 }
Write-Host 'all install.ps1 cases passed'
