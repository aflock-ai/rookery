#!/usr/bin/env bash
#
# Smoke test for install.sh: runs the real installer against a local file://
# "distribution" (no network).
#
# The documented invocation is `curl -fsSL https://cilock.dev/install.sh | sh`,
# so the shebang is never read and the script runs under whatever `sh` the host
# has: dash on Debian/Ubuntu, busybox ash on Alpine, bash on macOS/Fedora. So
#   0. `shellcheck -s sh` must find no construct outside POSIX sh, and
# every case below feeds the script on STDIN, through a pipe, to each shell in
# INSTALL_TEST_SHELLS (default "bash sh dash"). A listed shell that is not on
# PATH FAILS the run; it is never skipped. Per shell, the installer must:
#   1. install using the manifest's per-file sha256 when the aggregate
#      checksums-sha256.txt is ABSENT, and say it checked against the release
#      manifest (nothing signs that manifest);
#   2. refuse a tampered archive (sha256 mismatch);
#   3. still install via checksums-sha256.txt when the manifest lacks a sha256;
#   4. read the archive sha256 from files[] "name", not an envelope "binary";
#   5. refuse when checksums-sha256.txt has no line for the archive (with no
#      pipefail, and a BSD `sha256sum -c` that exits 0 on empty input, nothing
#      else stops this);
#   6. refuse a manifest sha256 that is not 64 hex digits (BSD `sha256sum -c`
#      exits 0 on an "improperly formatted" line);
#   9. print the provenance command with `-s sha1:<commit>` taken from THIS
#      version's manifest "commit", never from another version's entry, and print a fill-in placeholder, not a guess,
#      when this version records none or a malformed one;
#  10. on a Windows shell (uname -s MINGW64_NT/MSYS_NT/CYGWIN_NT), refuse but
#      name the windows .zip, cilock.exe and the installation page's recipe;
#  11. install, and refuse a tampered archive, with only sha256sum, only
#      shasum or only openssl to hash with, and with no openssl refuse and
#      name it (it checks the signature);
#  12. for every CILOCK_BIN_DIR state (exists, missing, exists but locked,
#      missing under a locked parent, missing under a regular file), with sudo
#      absent from PATH and with a recording sudo present: install without sudo
#      whenever this user can write or create the directory (root in a docker
#      build with no sudo is exactly "missing" + "absent", #13614), escalate
#      only through a sudo that exists, and without one refuse with an error
#      naming the directory, never "sudo: not found"; the git-remote-pushgate
#      link escalates exactly as the install does; the escalation is announced
#      before the download; a sudo that refuses fails with an error naming the
#      directory and CILOCK_BIN_DIR, not sudo's own message alone; and with no
#      terminal (#14621) a sudo that needs a password refuses BEFORE the
#      download, while a passwordless sudo, a NOPASSWD rule scoped to the exact
#      install commands (listable, or hidden by listpw=always), an askpass
#      helper and CILOCK_SUDO_NOPROMPT=1 all still get to run;
#  13. refuse unless the binary's Sigstore bundle verifies against the trust
#      root pinned in the script: a binary swapped together with its manifest
#      digest, a signer other than release-fanout.yml at this version's tag,
#      another issuer, a look-alike CA, a forged or out-of-validity log time,
#      a missing bundle, and a "latest" that points at an older unsigned
#      version all refuse, and the happy path prints each check it made;
#  14. on darwin, require `codesign --verify --strict` with team BV6FQB74F8
#      when the binary is Developer ID signed or the manifest says it is, and
#      refuse a darwin binary that carries no signature at all;
#  16. take the version from the release statement (#25407): a file the
#      release workflow signs like a binary, naming each cilock binary's
#      version, platform, file name and SHA-256. A missing, unsigned,
#      tampered, foreign-signed or malformed statement, one for another
#      version, and one that does not name this binary's digest all refuse;
#   N. never run the cilock it downloads, in any case above (#25407);
# and, in every case, pass or fail, remove its staging directory.
# The installer under test is install.sh with its pinned trust root replaced
# by a stand-in Sigstore this harness generates; P checks the real pinned root
# is self-consistent, and A that it is Sigstore's public-good root and holds no
# platform Fulcio or TSA certificate (#24997).
#
# The docs also print copy-paste recipes for installing by hand, and they
# must refuse the same archives. A reader pastes a recipe into an interactive
# shell, where a failed line does not stop the next one. So these checks run
# each recipe the way a paste runs it:
#   7. the POSIX recipes (installation.md "Manual download",
#      verify-the-cilock-binary.md Path 1), under bash without errexit, once
#      per digest tool as in case 11, and once with none. installation.md runs
#      the cilock it extracted; Path 1 only extracts it, because that page
#      runs it after the Sigstore check. A refused archive is never extracted;
#   8. the Windows PowerShell recipe in installation.md: its shape on every
#      run, and the recipe itself when INSTALL_TEST_PWSH names a pwsh.
#  15. install.ps1, through its own harness install_test.ps1, under
#      INSTALL_TEST_PWSH, else the pwsh on PATH (a Linux ring requires one, #25935).
#
# No cilock binary, no network, no secrets: curl, tar, openssl, sha256sum or
# shasum (a digest tool the host lacks gets a stand-in), dash and shellcheck
# (plus pwsh and python3 for case 8p, which is opt-in).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
INSTALL_SH="$HERE/install.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

VERSION="v9.9.9-test"
VERSION_CLEAN="9.9.9-test"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"; case "$ARCH" in x86_64|amd64) ARCH=amd64;; arm64|aarch64) ARCH=arm64;; esac
ARCHIVE="cilock-${VERSION_CLEAN}-${OS}-${ARCH}.tar.gz"

COMMIT="0123456789abcdef0123456789abcdef01234567"
OTHER_COMMIT="fedcba9876543210fedcba9876543210fedcba98"
sha_of() { (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | awk '{print $1}'; }

failed=0
pass() { echo "PASS[$1]: $2"; }
fail() { # $1 = case label, $2 = reason; prints the installer's stderr from the last run
  echo "FAIL[$1]: $2"
  if [ -s "$work/err" ]; then sed 's/^/    | /' "$work/err"; fi
  failed=$((failed + 1))
}

# A fake "cilock" binary packed into the release tarball.
# The first line `cilock version` prints, as the real binary prints it
# (cilock 4.7.1-rc.1: "cilock 4.7.1-rc.1", no leading v). Run by an installer
# (which sets INSTALL_TEST_EXEC_LOG), it records that it ran: the installer
# must never run what it downloads (#25407), which case N checks.
# shellcheck disable=SC2016 # $INSTALL_TEST_EXEC_LOG expands when the fake runs, not here
fake_cilock() { printf '#!/bin/sh\n[ -z "${INSTALL_TEST_EXEC_LOG:-}" ] || echo "$0" >> "$INSTALL_TEST_EXEC_LOG"\necho "cilock %s"\n' "$1"; }
fake_cilock "$VERSION_CLEAN" > "$work/cilock"
chmod +x "$work/cilock"

# macOS `mktemp -d` ignores TMPDIR, so a shim pins the installer's staging
# parent to a directory this harness can inspect afterwards.
real_mktemp="$(command -v mktemp)"
mkdir -p "$work/shim"
# shellcheck disable=SC2016 # $INSTALL_TEST_STAGE expands when the shim runs, not here
printf '#!/bin/sh\nexec "%s" -d "$INSTALL_TEST_STAGE/tmp.XXXXXX"\n' "$real_mktemp" > "$work/shim/mktemp"
chmod +x "$work/shim/mktemp"

# Restricted PATHs: the tools the installer and the recipes need, plus at most
# ONE digest tool, so a run cannot pass by finding a different one. A runner
# image without perl has no shasum (merge-queue run 39355703354 failed on
# exactly that), and Alpine or a slim image can lack any of the three.
mkdir -p "$work/base"
for tool in awk cat chmod curl cut dd grep gzip head install ln ls mkdir rm sed tar touch tr uname; do
  if ! p="$(command -v "$tool")"; then echo "the restricted PATH needs $tool, which is not on PATH"; exit 2; fi
  ln -s "$p" "$work/base/$tool"
done
# hex prints the bare SHA-256 of stdin with whatever the host has; it backs a
# digest tool the host lacks, so every variant runs on every host.
if p="$(command -v sha256sum)"; then hexcmd="'$p'"
elif p="$(command -v shasum)"; then hexcmd="'$p' -a 256"
else echo "this host has neither sha256sum nor shasum"; exit 2; fi
printf '#!/bin/sh\n%s | %s -d" " -f1\n' "$hexcmd" "'$(command -v cut)'" > "$work/hex"
chmod +x "$work/hex"
# digest_path TOOL: print a PATH holding the base tools and only TOOL
# (sha256sum, shasum or openssl), or no digest tool at all for "none". A tool
# the host lacks is emulated in that tool's own output format.
digest_path() {
  local dir="$work/digest-$1" real
  if [ ! -d "$dir" ]; then
    mkdir -p "$dir"
    if [ "$1" = none ]; then :
    elif real="$(command -v "$1")"; then
      printf '#!/bin/sh\nexec "%s" "$@"\n' "$real" > "$dir/$1"
    else
      echo "NOTE: this host has no $1; its PATH carries a stand-in that prints $1's output format" >&2
      # shellcheck disable=SC2016 # each $ expands when the stand-in runs, not here
      case "$1" in
        sha256sum) printf '#!/bin/sh\nprintf "%%s  -\\n" "$(%s)"\n' "$work/hex" ;;
        shasum) printf '#!/bin/sh\n[ "$1 $2" = "-a 256" ] || exit 2\nprintf "%%s  -\\n" "$(%s)"\n' "$work/hex" ;;
        openssl) printf '#!/bin/sh\n[ "$1 $2" = "dgst -sha256" ] || exit 2\nprintf "SHA2-256(stdin)= %%s\\n" "$(%s)"\n' "$work/hex" ;;
      esac > "$dir/$1"
    fi
    [ "$1" = none ] || chmod +x "$dir/$1"
  fi
  printf '%s\n' "$dir:$work/base"
}
digest_tools="sha256sum shasum openssl"

# Case 12 needs a PATH with no sudo on it, whatever the host has: link every
# executable on PATH except sudo into one directory. And a sudo that records
# each command it was asked to run (and runs none), for the escalation cases.
mkdir -p "$work/nosudo" "$work/fakesudo"
IFS=: read -r -a path_dirs <<<"$PATH"
for pd in "${path_dirs[@]}"; do
  [ -d "$pd" ] || continue
  for f in "$pd"/*; do
    n="${f##*/}"
    if [ "$n" != sudo ] && [ -f "$f" ] && [ -x "$f" ] && [ ! -e "$work/nosudo/$n" ]; then
      ln -s "$f" "$work/nosudo/$n"
    fi
  done
done
cat > "$work/fakesudo/sudo" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$work/sudo.log"
EOF
chmod +x "$work/fakesudo/sudo"
# A sudo that needs a password it cannot read: it records each call and fails
# as the real one does with no terminal.
mkdir -p "$work/pwsudo"
cat > "$work/pwsudo/sudo" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$work/sudo.log"
echo "sudo: a terminal is required to read the password" >&2
exit 1
EOF
chmod +x "$work/pwsudo/sudo"
# A sudo with NOPASSWD only for the install's own commands, as a scoped
# sudoers rule grants: `sudo -n true` is refused, `sudo -n -l` of mkdir -p,
# install -m 0755 and ln -sf cilock answers yes, and those commands run.
mkdir -p "$work/scopedsudo"
cat > "$work/scopedsudo/sudo" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$work/sudo.log"
case "\$*" in
  "-n -l mkdir -p "*|"-n -l install -m 0755 "*|"-n -l ln -sf cilock "*) exit 0 ;;
  "mkdir -p "*|"install -m 0755 "*|"ln -sf cilock "*) exit 0 ;;
esac
echo "Sorry, user is not allowed to execute '\$*' as root." >&2
exit 1
EOF
chmod +x "$work/scopedsudo/sudo"
# The same scoped NOPASSWD rule under `Defaults listpw=always`: every listing
# wants a password, so `sudo -n true` and `sudo -n -l` both fail, but
# `sudo -n -v` passes (all of this user's entries are NOPASSWD) and the
# install's commands run.
mkdir -p "$work/listpwsudo"
cat > "$work/listpwsudo/sudo" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$work/sudo.log"
case "\$*" in
  "-n -v") exit 0 ;;
  "mkdir -p "*|"install -m 0755 "*|"ln -sf cilock "*) exit 0 ;;
esac
echo "sudo: a password is required" >&2
exit 1
EOF
chmod +x "$work/listpwsudo/sudo"
# A sudo whose policy no -n query can see through (a password rule for ALL
# plus NOPASSWD for the install, under listpw=always): every -n query says a
# password is required, yet the install's commands run. Only
# CILOCK_SUDO_NOPROMPT=1 gets an install through it with no terminal.
mkdir -p "$work/opaquesudo"
cat > "$work/opaquesudo/sudo" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$work/sudo.log"
case "\$*" in
  "-n "*) echo "sudo: a password is required" >&2; exit 1 ;;
esac
exit 0
EOF
chmod +x "$work/opaquesudo/sudo"
# Whether this run has a terminal sudo could prompt on. CI and a mint have none.
has_tty=0
if (: </dev/tty) 2>/dev/null; then has_tty=1; fi

# --- a stand-in Sigstore ---------------------------------------------------------
# A P-384 root and intermediate (the shape of Fulcio's), a P-256 Rekor key, and
# a look-alike "evil" CA with the same names. INSTALLER is install.sh with its
# pinned trust root swapped for these; nothing below touches the real Sigstore.
# The fixtures are made with the openssl on PATH. INSTALL_TEST_OPENSSL picks
# the one the installer runs, e.g. /usr/bin/openssl, macOS's LibreSSL 3.3.6,
# which cannot make these fixtures itself.
real_openssl="$(command -v openssl)" || { echo "this harness needs openssl: the installer checks the signature with it"; exit 2; }
mkdir -p "$work/ossl" "$work/pki"; ln -s "${INSTALL_TEST_OPENSSL:-$real_openssl}" "$work/ossl/openssl"
pki="$work/pki"
IDENTITY="https://github.com/testifysec/judge/.github/workflows/release-fanout.yml@refs/tags/"
GH_ISSUER="https://token.actions.githubusercontent.com"
printf '[req]\ndistinguished_name=dn\nx509_extensions=ca\nprompt=no\n[dn]\nO=sigstore.dev\nCN=sigstore\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n' > "$pki/ca.cnf"
mkca() { # $1 = good|evil
  openssl req -x509 -config "$pki/ca.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -sha384 -days 30 \
    -keyout "$pki/$1-root.key" -out "$pki/$1-root.pem"
  openssl req -new -config "$pki/ca.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj "/O=sigstore.dev/CN=sigstore-intermediate" \
    -keyout "$pki/$1-int.key" -out "$pki/$1-int.csr"
  openssl x509 -req -in "$pki/$1-int.csr" -CA "$pki/$1-root.pem" -CAkey "$pki/$1-root.key" -set_serial 2 -days 30 -sha384 \
    -extfile "$pki/ca.cnf" -extensions ca -out "$pki/$1-int.pem"
} 2>/dev/null
mkca good; mkca evil
openssl ecparam -name prime256v1 -genkey -noout -out "$pki/rekor.key"
openssl ec -in "$pki/rekor.key" -pubout -out "$pki/rekor.pem" 2>/dev/null
LOG_ID="$(openssl ec -in "$pki/rekor.key" -pubout -outform der 2>/dev/null | openssl dgst -sha256 | sed 's/.* //')"
{
  printf "FULCIO_ROOT='%s'\n" "$(cat "$pki/good-root.pem")"
  printf "FULCIO_INTERMEDIATE='%s'\n" "$(cat "$pki/good-int.pem")"
  printf "REKOR_KEY='%s'\n" "$(cat "$pki/rekor.pem")"
  printf "REKOR_LOG_ID=%s\n" "$LOG_ID"
} > "$pki/root.sh"
INSTALLER="$work/install.sh"
awk -v repl="$pki/root.sh" '
  /^# BEGIN pinned trust root/ { print; while ((getline l < repl) > 0) print l; skip = 1; n++; next }
  /^# END pinned trust root/ { skip = 0 }
  !skip { print }
  END { exit n == 1 ? 0 : 1 }' "$INSTALL_SH" > "$INSTALLER" \
  || { echo "install.sh has no single '# BEGIN pinned trust root' block to swap"; exit 2; }

# sign_bundle BINARY OUT: write a Sigstore v0.3 bundle for BINARY the way
# cosign sign-blob does (hashedrekord, Rekor v1 signed entry timestamp).
# SB_SAN, SB_ISSUER, SB_CA (good|evil), SB_TIME (the logged time) and
# SB_CLAIM_TIME (a time the bundle claims instead) override the defaults.
sign_bundle() {
  local bin="$1" out="$2" san="${SB_SAN:-$IDENTITY$VERSION}" iss="${SB_ISSUER:-$GH_ISSUER}" ca="${SB_CA:-good}"
  local t hexiss sig cert body set
  hexiss="$(printf '%s' "$iss" | od -An -tx1 | tr -d ' \n' | sed 's/../&:/g; s/:$//')"
  printf '[v]\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\nsubjectAltName=critical,URI:%s\n1.3.6.1.4.1.57264.1.1=DER:%s\n' \
    "$san" "$hexiss" > "$pki/leaf.cnf"
  openssl req -new -config "$pki/ca.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=leaf" -keyout "$pki/leaf.key" -out "$pki/leaf.csr" 2>/dev/null
  openssl x509 -req -in "$pki/leaf.csr" -CA "$pki/$ca-int.pem" -CAkey "$pki/$ca-int.key" -set_serial 7 -days 1 -sha384 \
    -extfile "$pki/leaf.cnf" -extensions v -out "$pki/leaf.pem" 2>/dev/null
  t="${SB_TIME:-$(date +%s)}"   # logged after the certificate was issued, as Rekor does
  sig="$(openssl dgst -sha256 -sign "$pki/leaf.key" "$bin" | openssl base64 -A)"
  cert="$(openssl base64 -A < "$pki/leaf.pem")"
  body="$(printf '{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{"data":{"hash":{"algorithm":"sha256","value":"%s"}},"signature":{"content":"%s","publicKey":{"content":"%s"}}}}' \
    "$(sha_of "$bin")" "$sig" "$cert" | openssl base64 -A)"
  set="$(printf '{"body":"%s","integratedTime":%s,"logID":"%s","logIndex":%s}' "$body" "$t" "$LOG_ID" 42 \
    | openssl dgst -sha256 -sign "$pki/rekor.key" | openssl base64 -A)"
  printf '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial":{"certificate":{"rawBytes":"%s"}, "tlogEntries":[{"logIndex":"42", "logId":{"keyId":"wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0="}, "kindVersion":{"kind":"hashedrekord", "version":"0.0.1"}, "integratedTime":"%s", "inclusionPromise":{"signedEntryTimestamp":"%s"}, "inclusionProof":{"logIndex":"7"}, "canonicalizedBody":"%s"}]}, "messageSignature":{"messageDigest":{"algorithm":"SHA2_256", "digest":"AA=="}, "signature":"%s"}}\n' \
    "$cert" "${SB_CLAIM_TIME:-$t}" "$set" "$body" "$sig" > "$out"
}
GOOD_BUNDLE="$pki/good.bundle"
sign_bundle "$work/cilock" "$GOOD_BUNDLE"
# The bad bundles case 13 serves, each with the refusal it must produce.
# Every release is dispatched on main (release-policy-resign.md), so its
# certificate names refs/heads/main, not the tag: the installer takes it, and
# binds the version through the verified binary's own `cilock version`.
MAIN_SIGNER="${IDENTITY%tags/}heads/main"
MAIN_BUNDLE="$pki/main-ref.bundle"
SB_SAN="$MAIN_SIGNER" sign_bundle "$work/cilock" "$MAIN_BUNDLE"
# A genuinely signed binary of ANOTHER release, served as this one: the
# rollback the tag in the SAN used to stop. Signed both ways.
mkdir -p "$work/older"; fake_cilock 9.9.8-test > "$work/older/cilock"; chmod +x "$work/older/cilock"
SB_SAN="$MAIN_SIGNER" sign_bundle "$work/older/cilock" "$pki/older-main.bundle"
SB_SAN="$IDENTITY$VERSION" sign_bundle "$work/older/cilock" "$pki/older-tag.bundle"
SB_SAN="${IDENTITY}v9.9.8-test" sign_bundle "$work/cilock" "$pki/b-other-tag.bundle"
SB_SAN="${MAIN_SIGNER%main}feature" sign_bundle "$work/cilock" "$pki/b-other-branch.bundle"
SB_SAN="${IDENTITY/testifysec\/judge/evil/judge}$VERSION" sign_bundle "$work/cilock" "$pki/b-other-repo.bundle"
SB_ISSUER="https://issuer.example" sign_bundle "$work/cilock" "$pki/b-issuer.bundle"
SB_CA=evil sign_bundle "$work/cilock" "$pki/b-evil-ca.bundle"
SB_CLAIM_TIME=1700000000 sign_bundle "$work/cilock" "$pki/b-forged-time.bundle"
SB_TIME=1000000000 sign_bundle "$work/cilock" "$pki/b-before-cert.bundle"
# The release statement (#25407): signed on main like every release, one line
# per cilock binary. make_statement OUT VERSION BINARY names BINARY's digest
# for every platform, as the release workflow's step writes it.
STATEMENT="cilock-${VERSION_CLEAN}.statement"
make_statement() {
  local sha p; sha="$(sha_of "$3")"
  {
    echo "cilock-release-statement v1"
    for p in darwin-amd64 darwin-arm64 linux-amd64 linux-arm64; do echo "cilock $2 ${p%-*} ${p#*-} cilock $sha"; done
    echo "cilock $2 windows amd64 cilock.exe $sha"
  } > "$1"
}
make_statement "$pki/good.statement" "$VERSION_CLEAN" "$work/cilock"
SB_SAN="$MAIN_SIGNER" sign_bundle "$pki/good.statement" "$pki/good.statement.bundle"
make_statement "$pki/st-other-version.statement" 9.9.8-test "$work/cilock"
SB_SAN="$MAIN_SIGNER" sign_bundle "$pki/st-other-version.statement" "$pki/st-other-version.statement.bundle"
SB_SAN="${MAIN_SIGNER%main}feature" sign_bundle "$pki/good.statement" "$pki/st-other-signer.statement.bundle"
{ echo "cilock-release-statement v2"; sed 1d "$pki/good.statement"; } > "$pki/st-bad-header.statement"
SB_SAN="$MAIN_SIGNER" sign_bundle "$pki/st-bad-header.statement" "$pki/st-bad-header.statement.bundle"
bad_bundles="other-branch:signer is not|other-tag:signer is not|other-repo:signer is not|issuer:issuer is not|evil-ca:not issued by the pinned|forged-time:signed entry timestamp does not verify|before-cert:not valid when Rekor logged it"

# A darwin host for case 14: uname says Darwin/arm64, and codesign answers as
# FAKE_CODESIGN says: adhoc (Go's linker signature only), devid (TestifySec's
# Developer ID; --verify passes only for --strict with the pinned team) or
# wrongteam (another team's Developer ID).
mkdir -p "$work/darwin"
# shellcheck disable=SC2016 # $1 expands when the fake uname runs, not here
printf '#!/bin/sh\ncase "$1" in -s) echo Darwin;; -m) echo arm64;; *) exit 1;; esac\n' > "$work/darwin/uname"
cat > "$work/darwin/codesign" <<'SH'
#!/bin/sh
case "$1" in
  -dv)
    case "$FAKE_CODESIGN" in
      devid) echo "Authority=Developer ID Application: TestifySec (BV6FQB74F8)" >&2 ;;
      wrongteam) echo "Authority=Developer ID Application: Someone Else (ZZZZZZZZZZ)" >&2 ;;
      *) echo "Signature=adhoc" >&2 ;;
    esac
    exit 0 ;;
  --verify)
    [ "$FAKE_CODESIGN" = devid ] || exit 3
    case "$*" in *--strict*'certificate leaf[subject.OU] = "BV6FQB74F8"'*) exit 0 ;; esac
    exit 4 ;;
esac
exit 2
SH
chmod +x "$work/darwin/uname" "$work/darwin/codesign"

build_dist() {
  # $1 = dist dir, $2 = with-manifest-sha | envelopes-block-first | no-manifest-sha
  #                     | checksums-missing-line | manifest-bad-sha | with-commit
  #                     | other-version-commit | bad-commit
  local dist="$1" mode="$2"
  rm -rf "$dist"; mkdir -p "$dist/dl/$VERSION"
  tar -C "$work" -czf "$dist/dl/$VERSION/$ARCHIVE" cilock
  local sha; sha="$(sha_of "$dist/dl/$VERSION/$ARCHIVE")"
  cp "$GOOD_BUNDLE" "$dist/dl/$VERSION/${ARCHIVE%.tar.gz}.cosign.bundle"
  cp "$pki/good.statement" "$dist/dl/$VERSION/$STATEMENT"
  cp "$pki/good.statement.bundle" "$dist/dl/$VERSION/$STATEMENT.cosign.bundle"
  case "$mode" in
    with-manifest-sha)
      # Deliberately NO checksums-sha256.txt; the manifest must be sufficient.
      cat > "$dist/dl/manifest.json" <<JSON
{"schema":1,"latest":"$VERSION","versions":[{"version":"$VERSION","files":[{"name":"$ARCHIVE","sha256":"$sha","os":"$OS","arch":"$ARCH"}]}]}
JSON
      ;;
    envelopes-block-first)
      # Real-manifest shape: an attestation block references the archive via "binary"
      # with a BOGUS sha, ordered BEFORE files[], so a bare-substring lookup reads the
      # bogus digest and rejects the good download. manifest_sha must key on "name".
      local bogus="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
      cat > "$dist/dl/manifest.json" <<JSON
{"schema":1,"latest":"$VERSION","versions":[{"version":"$VERSION","attestations":[{"binary":"$ARCHIVE","os":"$OS","arch":"$ARCH","envelopes":[{"step":"source-git","file":"$VERSION/x.source-git.att.json","sha256":"$bogus"}]}],"files":[{"name":"$ARCHIVE","sha256":"$sha","os":"$OS","arch":"$ARCH"}]}]}
JSON
      ;;
    manifest-bad-sha)
      # Hex, but not a SHA-256: a truncated digest must refuse, never verify.
      cat > "$dist/dl/manifest.json" <<JSON
{"schema":1,"latest":"$VERSION","versions":[{"version":"$VERSION","files":[{"name":"$ARCHIVE","sha256":"${sha%????????}","os":"$OS","arch":"$ARCH"}]}]}
JSON
      ;;
    no-manifest-sha|checksums-missing-line)
      cat > "$dist/dl/manifest.json" <<JSON
{"schema":1,"latest":"$VERSION","versions":[{"version":"$VERSION","files":[{"name":"$ARCHIVE","os":"$OS","arch":"$ARCH"}]}]}
JSON
      if [ "$mode" = no-manifest-sha ]; then
        printf '%s  %s\n' "$sha" "$ARCHIVE" > "$dist/dl/$VERSION/checksums-sha256.txt"
      else
        printf '%s  %s\n' "$sha" "some-other-archive.tar.gz" > "$dist/dl/$VERSION/checksums-sha256.txt"
      fi
      ;;
    with-commit|other-version-commit|bad-commit)
      # A newer version precedes this one, as in the real newest-first manifest,
      # carrying its own commit: the installer must read THIS version's.
      local mine="\"commit\":\"$COMMIT\","
      [ "$mode" = other-version-commit ] && mine=""
      [ "$mode" = bad-commit ] && mine="\"commit\":\"${COMMIT%????????}\","
      cat > "$dist/dl/manifest.json" <<JSON
{"schema":1,"latest":"$VERSION","versions":[{"version":"v9.9.10-test","commit":"$OTHER_COMMIT","files":[{"name":"x.tar.gz","sha256":"$sha"}]},{"version":"$VERSION",${mine}"files":[{"name":"$ARCHIVE","sha256":"$sha","os":"$OS","arch":"$ARCH"}]}]}
JSON
      ;;
    *) echo "build_dist: unknown mode $mode"; exit 2;;
  esac
}

run_install() { # $1 = dist dir, $2 = bin dir, $3 = PATH (default ours); stderr -> $work/err; returns the installer's status
  rm -rf "$work/stage"; mkdir -p "$work/stage"
  cat -- "$INSTALLER" | PATH="$work/shim:${3:-$work/ossl:$PATH}" INSTALL_TEST_STAGE="$work/stage" \
    INSTALL_TEST_EXEC_LOG="$work/exec.log" CILOCK_DIST_BASE="file://$1" CILOCK_BIN_DIR="$2" "$sh_path" >/dev/null 2>"$work/err"
}

staging_left() { [ -n "$(ls -A "$work/stage")" ]; }

# A refusal only counts if the installer reached the SHA256 step and died there
# with an error. A shell that cannot even parse the script also "refuses".
refused_at_verify() { grep -qF 'verifying SHA256 against' "$work/err" && grep -qF 'error: ' "$work/err"; }
# refused_with MSG: the installer reached the signature check and died saying MSG.
refused_with() { grep -qF 'checking the Sigstore signature' "$work/err" && grep -qF "error: " "$work/err" && grep -qF -- "$1" "$work/err"; }

# --- 0. POSIX sh only ----------------------------------------------------------
rm -f "$work/err"
if ! command -v shellcheck >/dev/null 2>&1; then
  fail 0 "shellcheck is not on PATH; it is this harness's no-bashisms check, not optional"
elif ! shellcheck -s sh "$INSTALL_SH"; then
  fail 0 "install.sh uses a construct outside POSIX sh (shellcheck -s sh, above)"
else
  pass 0 "shellcheck -s sh finds no construct outside POSIX sh"
fi

read -r -a shells <<<"${INSTALL_TEST_SHELLS:-bash sh dash}"
n=0
for sh in "${shells[@]}"; do
  n=$((n + 1)); d="$work/s$n"; mkdir -p "$d"
  rm -f "$work/err"
  if ! command -v "$sh" >/dev/null 2>&1; then
    fail "$sh" "shell '$sh' is not on PATH (set INSTALL_TEST_SHELLS to choose the shells explicitly)"
    continue
  fi
  sh_path="$(command -v "$sh")"   # a restricted PATH below need not hold the shell

  # --- 1. manifest-sha path, no checksums-sha256.txt --------------------------
  dist="$d/dist1"; bin="$d/bin1"; mkdir -p "$bin"
  build_dist "$dist" with-manifest-sha
  if ! run_install "$dist" "$bin"; then
    fail "1/$sh" "install errored on the manifest-sha path"
  elif [ ! -x "$bin/cilock" ]; then
    fail "1/$sh" "cilock not installed via manifest sha256"
  elif [ ! -L "$bin/git-remote-pushgate" ] || [ "$(readlink "$bin/git-remote-pushgate")" != cilock ]; then
    fail "1/$sh" "git-remote-pushgate must be a symbolic link to cilock beside it (git runs it for pushgate:: push URLs)"
  elif ! grep -qF 'verifying SHA256 against the release manifest' "$work/err" || grep -qF 'signed manifest' "$work/err"; then
    fail "1/$sh" "the log must say 'against the release manifest', never 'signed manifest' (nothing signs it)"
  elif staging_left; then
    fail "1/$sh" "left its staging directory behind after a successful install"
  else
    pass "1/$sh" "installed via manifest sha256 with NO checksums-sha256.txt"
  fi

  # --- 2. tamper → must be rejected -------------------------------------------
  echo "corrupt" >> "$dist/dl/$VERSION/$ARCHIVE"   # invalidate the archive bytes
  rm -f "$bin/cilock"
  if run_install "$dist" "$bin"; then
    fail "2/$sh" "install succeeded on a tampered archive"
  elif [ -e "$bin/cilock" ]; then
    fail "2/$sh" "cilock installed despite a sha256 mismatch"
  elif ! refused_at_verify; then
    fail "2/$sh" "refused before reaching the SHA256 check, so this proved nothing"
  elif staging_left; then
    fail "2/$sh" "left its staging directory behind after a refusal"
  else
    pass "2/$sh" "rejected tampered archive (manifest sha256 mismatch)"
  fi

  # --- 3. fallback to checksums-sha256.txt when the manifest lacks a sha ------
  dist="$d/dist3"; bin="$d/bin3"; mkdir -p "$bin"
  build_dist "$dist" no-manifest-sha
  if ! run_install "$dist" "$bin"; then
    fail "3/$sh" "install errored on the checksums-sha256.txt fallback"
  elif [ ! -x "$bin/cilock" ]; then
    fail "3/$sh" "cilock not installed via the checksums fallback"
  elif staging_left; then
    fail "3/$sh" "left its staging directory behind after a successful install"
  else
    pass "3/$sh" "installed via checksums-sha256.txt fallback (manifest had no sha256)"
  fi

  # --- 4. archive sha must come from files[] "name", not an envelope "binary" -
  dist="$d/dist4"; bin="$d/bin4"; mkdir -p "$bin"
  build_dist "$dist" envelopes-block-first
  if ! run_install "$dist" "$bin"; then
    fail "4/$sh" "install read the wrong sha256 from the envelope-mapping block"
  elif [ ! -x "$bin/cilock" ]; then
    fail "4/$sh" "cilock not installed when an envelope block precedes files[]"
  else
    pass "4/$sh" "read the archive sha256 from files[] name, ignoring the envelope block"
  fi

  # --- 5. checksums-sha256.txt present but silent on this archive → refuse ----
  dist="$d/dist5"; bin="$d/bin5"; mkdir -p "$bin"
  build_dist "$dist" checksums-missing-line
  if run_install "$dist" "$bin" || [ -e "$bin/cilock" ]; then
    fail "5/$sh" "installed an archive checksums-sha256.txt has no line for"
  elif ! refused_at_verify; then
    fail "5/$sh" "refused before reaching the SHA256 check, so this proved nothing"
  elif staging_left; then
    fail "5/$sh" "left its staging directory behind after a refusal"
  else
    pass "5/$sh" "refused: checksums-sha256.txt has no line for the archive"
  fi

  # --- 6. a manifest sha256 that is not 64 hex digits → refuse ----------------
  dist="$d/dist6"; bin="$d/bin6"; mkdir -p "$bin"
  build_dist "$dist" manifest-bad-sha
  if run_install "$dist" "$bin" || [ -e "$bin/cilock" ]; then
    fail "6/$sh" "installed against a manifest sha256 that is not 64 hex digits"
  elif ! refused_at_verify; then
    fail "6/$sh" "refused before reaching the SHA256 check, so this proved nothing"
  else
    pass "6/$sh" "refused a truncated manifest sha256"
  fi

  # --- 9. the provenance command seeds THIS version's full commit ---------------
  for mode in with-commit other-version-commit bad-commit; do
    dist="$d/dist9-$mode"; bin="$d/bin9-$mode"; mkdir -p "$bin"
    build_dist "$dist" "$mode"
    if ! run_install "$dist" "$bin"; then
      fail "9/$mode/$sh" "install errored"
    elif grep -qF "$OTHER_COMMIT" "$work/err"; then
      fail "9/$mode/$sh" "printed another version's commit"
    elif [ "$mode" = with-commit ]; then
      if ! grep -qxF "    -s sha1:$COMMIT \\" "$work/err"; then
        fail "9/$mode/$sh" "the verify command does not seed -s sha1:$COMMIT"
      else
        pass "9/$mode/$sh" "the verify command seeds this version's commit"
      fi
    elif grep -qE 'sha1:[0-9a-f]' "$work/err"; then
      fail "9/$mode/$sh" "printed a commit this version's entry does not validly record"
    elif ! grep -qxF "    -s sha1:<full 40-hex commit of $VERSION> \\" "$work/err"; then
      fail "9/$mode/$sh" "no fill-in placeholder for the commit"
    else
      pass "9/$mode/$sh" "no valid commit recorded: printed a placeholder, not a guess"
    fi
  done

  # --- 10. Windows shells get the Windows path, not a bare refusal (#11531) -----
  # Git Bash, MSYS2 and Cygwin all run this script; uname -s names each one.
  dist="$d/dist10"; bin="$d/bin10"; mkdir -p "$bin" "$work/uname-win"
  build_dist "$dist" with-manifest-sha
  for kernel in MINGW64_NT-10.0 MSYS_NT-10.0 CYGWIN_NT-10.0; do
    # shellcheck disable=SC2016 # $1 expands when the fake uname runs, not here
    printf '#!/bin/sh\ncase "$1" in -s) echo %s;; -m) echo x86_64;; *) exit 1;; esac\n' "$kernel" > "$work/uname-win/uname"
    chmod +x "$work/uname-win/uname"
    rm -rf "$work/stage"; mkdir -p "$work/stage"
    if cat -- "$INSTALLER" | PATH="$work/uname-win:$work/shim:$PATH" INSTALL_TEST_STAGE="$work/stage" \
      CILOCK_DIST_BASE="file://$dist" CILOCK_BIN_DIR="$bin" "$sh" >/dev/null 2>"$work/err"; then
      fail "10/$kernel/$sh" "installed on Windows, which ships a .zip this script does not unpack"
    elif [ -e "$bin/cilock" ]; then
      fail "10/$kernel/$sh" "left a cilock in the bin dir on Windows"
    elif ! grep -qF 'cilock-<version>-windows-amd64.zip' "$work/err" \
      || ! grep -qF 'cilock.exe' "$work/err" \
      || ! grep -qF 'https://cilock.dev/getting-started/installation#manual-download' "$work/err"; then
      fail "10/$kernel/$sh" "refused without naming the windows zip, cilock.exe and the installation docs"
    else
      pass "10/$kernel/$sh" "refused, and pointed at the Windows zip and its PowerShell recipe"
    fi
  done

  # --- 11. any one digest tool verifies; no openssl refuses ----------------------
  # openssl is on every PATH below (the signature needs it) but sha256_file
  # prefers sha256sum, then shasum, so each variant still hashes with its tool.
  for tool in $digest_tools; do
    dist="$d/dist11-$tool"; bin="$d/bin11-$tool"; mkdir -p "$bin"
    build_dist "$dist" with-manifest-sha
    if ! run_install "$dist" "$bin" "$(digest_path "$tool"):$work/ossl"; then
      fail "11/$tool/$sh" "install errored with only $tool to hash with"
    elif [ ! -x "$bin/cilock" ]; then
      fail "11/$tool/$sh" "cilock not installed with only $tool to hash with"
    else
      pass "11/$tool/$sh" "installed with only $tool to hash with"
    fi
    echo "corrupt" >> "$dist/dl/$VERSION/$ARCHIVE"
    rm -f "$bin/cilock"
    if run_install "$dist" "$bin" "$(digest_path "$tool"):$work/ossl" || [ -e "$bin/cilock" ]; then
      fail "11/$tool/tamper/$sh" "installed a tampered archive with only $tool to hash with"
    elif ! refused_at_verify || ! grep -qF 'expected sha256' "$work/err"; then
      fail "11/$tool/tamper/$sh" "refused, but not on a digest mismatch, so this proved nothing"
    else
      pass "11/$tool/tamper/$sh" "refused a tampered archive with only $tool to hash with"
    fi
  done
  dist="$d/dist11-none"; bin="$d/bin11-none"; mkdir -p "$bin"
  build_dist "$dist" with-manifest-sha
  if run_install "$dist" "$bin" "$(digest_path none)" || [ -e "$bin/cilock" ]; then
    fail "11/none/$sh" "installed with no openssl, so nothing checked the signature"
  elif ! grep -qF 'error: openssl is required' "$work/err"; then
    fail "11/none/$sh" "refused without naming openssl as what to install"
  else
    pass "11/none/$sh" "refused with no openssl, and named it"
  fi

  # --- 12. CILOCK_BIN_DIR: create it; escalate only via a sudo that exists ----
  dist="$d/dist12"
  build_dist "$dist" with-manifest-sha
  rm -f "$work/err"
  if PATH="$work/nosudo" "$sh" -c 'command -v sudo' >/dev/null 2>&1; then
    fail "12/$sh" "the sudo-free PATH still resolves a sudo, so the no-sudo cases prove nothing"
  fi
  for state in exists missing exists-locked missing-locked missing-under-file; do
    for sudo_mode in absent present needs-password scoped listpw-always noprompt askpass; do
      label="12/$state/sudo-$sudo_mode/$sh"
      base="$d/bin12-$state-$sudo_mode"
      case "$state" in
        exists) mkdir -p "$base/bin"; target="$base/bin" ;;
        missing) mkdir -p "$base"; target="$base/opt/cilock" ;; # parent missing too: needs -p
        exists-locked) mkdir -p "$base/bin"; chmod 0555 "$base/bin"; target="$base/bin" ;;
        missing-locked) mkdir -p "$base/opt"; chmod 0555 "$base/opt"; target="$base/opt/cilock" ;;
        missing-under-file) mkdir -p "$base"; : > "$base/opt"; target="$base/opt/cilock" ;;
      esac
      case "$state" in exists|missing) writable=1 ;; *) writable=0 ;; esac
      if [ "$writable" = 0 ] && [ "$state" != missing-under-file ] && [ "$(id -u)" -eq 0 ]; then
        # Root writes through 0555; missing-under-file still runs the refusal as root.
        echo "NOT RUN[$label]: running as root, so a 0555 directory is writable"
        continue
      fi
      case "$sudo_mode" in absent|present) ;; *)
        if [ "$writable" = 1 ]; then
          continue # writable needs no sudo, covered by the other modes
        fi ;;
      esac
      if [ "$has_tty" = 1 ]; then case "$sudo_mode" in askpass|listpw-always|noprompt)
        echo "NOT RUN[$label]: this run has a terminal, so the no-terminal sudo check never runs"
        continue ;;
      esac; fi
      : > "$work/sudo.log"
      p="$work/shim:$work/nosudo"
      askpass=
      noprompt=
      case "$sudo_mode" in
        present) p="$work/shim:$work/fakesudo:$work/nosudo" ;;
        needs-password) p="$work/shim:$work/pwsudo:$work/nosudo" ;;
        scoped) p="$work/shim:$work/scopedsudo:$work/nosudo" ;;
        listpw-always) p="$work/shim:$work/listpwsudo:$work/nosudo" ;;
        noprompt) p="$work/shim:$work/opaquesudo:$work/nosudo"; noprompt=1 ;;
        askpass) p="$work/shim:$work/pwsudo:$work/nosudo"; askpass=/nonexistent/askpass ;;
      esac
      rm -rf "$work/stage"; mkdir -p "$work/stage"
      if cat -- "$INSTALLER" | PATH="$p" INSTALL_TEST_STAGE="$work/stage" INSTALL_TEST_EXEC_LOG="$work/exec.log" SUDO_ASKPASS="$askpass" CILOCK_SUDO_NOPROMPT="$noprompt" \
        CILOCK_DIST_BASE="file://$dist" CILOCK_BIN_DIR="$target" "$sh" >/dev/null 2>"$work/err"; then
        rc=0
      else
        rc=$?
      fi
      if [ "$writable" = 1 ]; then
        if [ "$rc" -ne 0 ] || [ ! -x "$target/cilock" ]; then
          fail "$label" "this user can create/write $target, so cilock must install there (rc=$rc)"
        elif [ -s "$work/sudo.log" ]; then
          fail "$label" "escalated although $target is writable: $(tr '\n' ';' < "$work/sudo.log")"
        elif [ ! -L "$target/git-remote-pushgate" ] || [ "$(readlink "$target/git-remote-pushgate")" != cilock ]; then
          fail "$label" "installed cilock but no git-remote-pushgate -> cilock link beside it"
        else
          pass "$label" "installed into $target without sudo, git-remote-pushgate linked"
        fi
      elif [ "$sudo_mode" = needs-password ] && [ "$has_tty" = 0 ]; then
        # No terminal, no askpass, and sudo will not answer without a
        # password: nothing can escalate, so refuse before fetching (#14621).
        if [ "$rc" -eq 0 ] || [ -e "$target/cilock" ]; then
          fail "$label" "reported success through a sudo that refused (rc=$rc)"
        elif grep -qF 'downloading' "$work/err"; then
          fail "$label" "downloaded although sudo needs a password and there is no terminal to ask for it"
        elif grep -v '^-n ' "$work/sudo.log" | grep -q .; then
          fail "$label" "ran sudo for real instead of only asking it with -n: $(tr '\n' ';' < "$work/sudo.log")"
        elif ! grep -F 'error: ' "$work/err" | grep -F "$target" | grep -F 'terminal' | grep -F 'CILOCK_SUDO_NOPROMPT=1' | grep -qF 'CILOCK_BIN_DIR'; then
          fail "$label" "refused without an error naming $target, the missing terminal, CILOCK_BIN_DIR and CILOCK_SUDO_NOPROMPT=1"
        elif staging_left; then
          fail "$label" "left its staging directory behind after a refusal"
        else
          pass "$label" "refused before the download, naming $target and CILOCK_BIN_DIR"
        fi
      elif [ "$sudo_mode" = needs-password ] || [ "$sudo_mode" = askpass ]; then
        # A terminal, or an askpass helper, can carry the password, so the
        # install goes on and sudo itself decides. This double refuses.
        announced="$(grep -n 'the install will use sudo' "$work/err" | head -n 1)"; announced="${announced%%:*}"
        fetched="$(grep -n 'downloading' "$work/err" | head -n 1)"; fetched="${fetched%%:*}"
        if [ "$rc" -eq 0 ] || [ -e "$target/cilock" ]; then
          fail "$label" "reported success through a sudo that refused (rc=$rc)"
        elif [ -z "$announced" ] || [ -z "$fetched" ] || [ "$announced" -ge "$fetched" ]; then
          fail "$label" "did not say it would use sudo before the download, or refused before sudo could ask for a password"
        elif ! grep -F 'error: ' "$work/err" | grep -F "$target" | grep -qF 'CILOCK_BIN_DIR'; then
          fail "$label" "failed without an error naming $target and CILOCK_BIN_DIR"
        elif staging_left; then
          fail "$label" "left its staging directory behind after a refusal"
        else
          pass "$label" "announced sudo before the download, then failed naming $target and CILOCK_BIN_DIR"
        fi
      elif [ "$sudo_mode" = noprompt ] && grep -q '^-n ' "$work/sudo.log"; then
        fail "$label" "asked sudo with -n although CILOCK_SUDO_NOPROMPT=1 says to skip the check: $(tr '\n' ';' < "$work/sudo.log")"
      elif [ "$sudo_mode" != absent ] && [ "$sudo_mode" != askpass ]; then # present, scoped, listpw-always, noprompt
        if [ "$rc" -ne 0 ]; then
          fail "$label" "sudo exists but the install failed (rc=$rc)"
        elif ! grep -F " $target/cilock" "$work/sudo.log" | grep '^install -m 0755 ' >/dev/null; then
          fail "$label" "did not escalate the install into $target through sudo"
        elif [ "${state#missing}" != "$state" ] && ! grep -qxF "mkdir -p $target" "$work/sudo.log"; then
          fail "$label" "did not create the missing $target through sudo"
        elif ! grep -qxF "ln -sf cilock $target/git-remote-pushgate" "$work/sudo.log"; then
          fail "$label" "did not link git-remote-pushgate into $target through sudo"
        else
          pass "$label" "escalated through the sudo that exists"
        fi
      else
        if [ "$rc" -eq 0 ] || [ -e "$target/cilock" ]; then
          fail "$label" "reported success with no way to write $target (rc=$rc)"
        elif grep -qF 'not found' "$work/err"; then
          fail "$label" "ran a sudo that is not installed instead of refusing"
        elif ! grep -F 'error: ' "$work/err" | grep -F "$target" >/dev/null; then
          fail "$label" "refused without an error naming $target"
        elif staging_left; then
          fail "$label" "left its staging directory behind after a refusal"
        else
          pass "$label" "refused, naming $target"
        fi
      fi
      chmod -R u+w "$base" 2>/dev/null || true
    done
  done

  # --- 13. the Sigstore signature, checked against the pinned trust root -------
  dist="$d/dist13"; bin="$d/bin13"; mkdir -p "$bin"
  build_dist "$dist" with-manifest-sha
  bundle="$dist/dl/$VERSION/${ARCHIVE%.tar.gz}.cosign.bundle"
  if ! run_install "$dist" "$bin" || [ ! -x "$bin/cilock" ]; then
    fail "13/good/$sh" "a correctly signed release did not install"
  elif ! grep -qF 'signature: Rekor entry 42 has a valid signed entry timestamp' "$work/err" \
    || ! grep -qF 'signature: certificate issued by the pinned Sigstore Fulcio intermediate' "$work/err" \
    || ! grep -qF "signature: signer is $IDENTITY$VERSION" "$work/err" \
    || ! grep -qF "signature: cilock's SHA-256 $(sha_of "$work/cilock") is the signed one" "$work/err" \
    || ! grep -qF "version: $STATEMENT names cilock $VERSION_CLEAN for $OS/$ARCH with SHA-256 $(sha_of "$work/cilock")" "$work/err"; then
    fail "13/good/$sh" "installed, but did not print each signature check it made"
  else
    pass "13/good/$sh" "installed a correctly signed release and printed each check"
  fi
  sig_refuses() { # $1 = label, $2 = the refusal it must print
    rm -f "$bin/cilock"
    if run_install "$dist" "$bin" || [ -e "$bin/cilock" ]; then
      fail "13/$1/$sh" "installed"
    elif ! refused_with "$2"; then
      fail "13/$1/$sh" "refused, but not at the signature with '$2'"
    elif staging_left; then
      fail "13/$1/$sh" "left its staging directory behind after a refusal"
    else
      pass "13/$1/$sh" "refused: $2"
    fi
  }
  IFS='|' read -r -a cases <<<"$bad_bundles"
  for c in "${cases[@]}"; do
    cp "$pki/b-${c%%:*}.bundle" "$bundle"
    sig_refuses "${c%%:*}" "${c#*:}"
  done
  # A binary swapped together with its manifest digest: the archive and the
  # manifest agree, the signed entry does not.
  cp "$GOOD_BUNDLE" "$bundle"
  mkdir -p "$work/swap"; printf '#!/bin/sh\necho evil\n' > "$work/swap/cilock"; chmod +x "$work/swap/cilock"
  tar -C "$work/swap" -czf "$dist/dl/$VERSION/$ARCHIVE" cilock
  sed -i.bak "s/\"sha256\":\"[0-9a-f]*\"/\"sha256\":\"$(sha_of "$dist/dl/$VERSION/$ARCHIVE")\"/" "$dist/dl/manifest.json"
  sig_refuses swapped "is not the signed one"
  # Signed by the release workflow on main: installs, and says which signer.
  build_dist "$dist" with-manifest-sha
  cp "$MAIN_BUNDLE" "$bundle"
  rm -f "$bin/cilock"
  if ! run_install "$dist" "$bin" || [ ! -x "$bin/cilock" ]; then
    fail "13/main-ref/$sh" "a release signed by the release workflow on main did not install"
  elif ! grep -qF "signature: signer is $MAIN_SIGNER" "$work/err" \
    || ! grep -qF "version: $STATEMENT names cilock $VERSION_CLEAN for $OS/$ARCH" "$work/err"; then
    fail "13/main-ref/$sh" "installed, but did not print the signer and the version check"
  else
    pass "13/main-ref/$sh" "installed a release signed on main, version bound by the signed release statement"
  fi
  # Another release's genuinely signed binary, served as this version, under
  # either signer: refused because this version's statement names another digest.
  for older in older-main older-tag; do
    build_dist "$dist" with-manifest-sha
    tar -C "$work/older" -czf "$dist/dl/$VERSION/$ARCHIVE" cilock
    sed -i.bak "s/\"sha256\":\"[0-9a-f]*\"/\"sha256\":\"$(sha_of "$dist/dl/$VERSION/$ARCHIVE")\"/" "$dist/dl/manifest.json"
    cp "$pki/$older.bundle" "$bundle"
    rm -f "$bin/cilock"
    if run_install "$dist" "$bin" || [ -e "$bin/cilock" ]; then
      fail "13/$older/$sh" "installed another release's binary as $VERSION"
    elif ! grep -qF "$STATEMENT does not name cilock $VERSION_CLEAN for $OS/$ARCH with SHA-256 $(sha_of "$work/older/cilock")" "$work/err"; then
      fail "13/$older/$sh" "refused, but not by the release statement"
    elif staging_left; then
      fail "13/$older/$sh" "left its staging directory behind after a refusal"
    else
      pass "13/$older/$sh" "refused another release's signed binary served as $VERSION"
    fi
  done
  build_dist "$dist" with-manifest-sha
  rm -f "$bundle"
  sig_refuses no-bundle "no Sigstore bundle"
  # "latest" moved back to an older release that was never signed.
  build_dist "$dist" with-manifest-sha
  old="cilock-9.9.8-test-${OS}-${ARCH}.tar.gz"; mkdir -p "$dist/dl/v9.9.8-test"
  tar -C "$work" -czf "$dist/dl/v9.9.8-test/$old" cilock
  printf '{"schema":1,"latest":"v9.9.8-test","versions":[{"version":"%s","files":[{"name":"%s","sha256":"%s"}]},{"version":"v9.9.8-test","files":[{"name":"%s","sha256":"%s"}]}]}\n' \
    "$VERSION" "$ARCHIVE" "$(sha_of "$dist/dl/$VERSION/$ARCHIVE")" "$old" "$(sha_of "$dist/dl/v9.9.8-test/$old")" > "$dist/dl/manifest.json"
  sig_refuses downgrade-unsigned "no Sigstore bundle"
  # --- 16. the release statement binds the version (#25407) -------------------
  st="$dist/dl/$VERSION/$STATEMENT"
  st_refuses() { # $1 = label, $2 = the refusal it must print; the dist is set up by the caller
    rm -f "$bin/cilock"
    if run_install "$dist" "$bin" || [ -e "$bin/cilock" ]; then
      fail "16/$1/$sh" "installed"
    elif ! refused_with "$2"; then
      fail "16/$1/$sh" "refused, but not with '$2'"
    elif staging_left; then
      fail "16/$1/$sh" "left its staging directory behind after a refusal"
    else
      pass "16/$1/$sh" "refused: $2"
    fi
  }
  build_dist "$dist" with-manifest-sha; rm -f "$st" "$st.cosign.bundle"
  st_refuses missing "no release statement at"
  build_dist "$dist" with-manifest-sha; rm -f "$st.cosign.bundle"
  st_refuses unsigned "no Sigstore bundle for the release statement at"
  build_dist "$dist" with-manifest-sha; echo "cilock $VERSION_CLEAN $OS $ARCH cilock $(sha_of "$work/cilock")" >> "$st"
  st_refuses tampered "is not the signed one"
  build_dist "$dist" with-manifest-sha; cp "$pki/st-other-signer.statement.bundle" "$st.cosign.bundle"
  st_refuses other-signer "signer is not"
  build_dist "$dist" with-manifest-sha; cp "$pki/st-other-version.statement" "$st"; cp "$pki/st-other-version.statement.bundle" "$st.cosign.bundle"
  st_refuses other-version "does not name cilock $VERSION_CLEAN for $OS/$ARCH"
  build_dist "$dist" with-manifest-sha; cp "$pki/st-bad-header.statement" "$st"; cp "$pki/st-bad-header.statement.bundle" "$st.cosign.bundle"
  st_refuses bad-header "is not a cilock-release-statement v1"

  # The distribution is unreachable.
  if run_install "$d/nowhere" "$bin" || [ -e "$bin/cilock" ] || ! grep -qF 'error: could not fetch' "$work/err"; then
    fail "13/offline/$sh" "did not refuse cleanly with the distribution unreachable"
  else
    pass "13/offline/$sh" "refused: could not fetch the manifest"
  fi

  # --- 14. darwin: Developer ID when present, at least one signature always ---
  saved="$OS $ARCH $ARCHIVE"; OS=darwin; ARCH=arm64; ARCHIVE="cilock-${VERSION_CLEAN}-darwin-arm64.tar.gz"
  dist="$d/dist14"; bin="$d/bin14"; mkdir -p "$bin"
  darwin() { # $1 = label, $2 = FAKE_CODESIGN, $3 = bundle|no-bundle, $4 = claim|no-claim, $5 = installs|refusal text
    build_dist "$dist" with-manifest-sha
    [ "$3" = bundle ] || rm -f "$dist/dl/$VERSION/${ARCHIVE%.tar.gz}.cosign.bundle"
    [ "$4" = no-claim ] || sed -i.bak "s/\"files\":\[/&{\"name\":\"${ARCHIVE%.tar.gz}.sign.att.json\",\"sha256\":\"$(printf '%064d' 0)\"},/" "$dist/dl/manifest.json"
    rm -f "$bin/cilock"
    if FAKE_CODESIGN="$2" run_install "$dist" "$bin" "$work/darwin:$work/ossl:$PATH"; then rc=0; else rc=1; fi
    if [ "$5" = installs ]; then
      if [ "$rc" -ne 0 ] || [ ! -x "$bin/cilock" ]; then fail "14/$1/$sh" "did not install"
      else pass "14/$1/$sh" "installed"; fi
    elif [ "$rc" -eq 0 ] || [ -e "$bin/cilock" ]; then fail "14/$1/$sh" "installed"
    elif ! grep -qF "error: " "$work/err" || ! grep -qF -- "$5" "$work/err"; then fail "14/$1/$sh" "refused, but not with '$5'"
    else pass "14/$1/$sh" "refused: $5"; fi
  }
  darwin bundle-only adhoc bundle no-claim installs
  if ! grep -qF 'macOS: not Developer ID signed' "$work/err"; then fail "14/bundle-only/$sh" "did not say the binary is not Developer ID signed"; fi
  darwin devid-and-bundle devid bundle claim installs
  if ! grep -qF 'codesign: Developer ID signature verifies, team BV6FQB74F8' "$work/err"; then fail "14/devid-and-bundle/$sh" "did not print the codesign check"; fi
  darwin devid-only devid no-bundle claim installs
  darwin wrong-team wrongteam bundle no-claim "codesign --verify --strict refused"
  darwin claimed-not-signed adhoc bundle claim "says it is Developer ID signed"
  darwin unsigned adhoc no-bundle no-claim "carries no signature"
  read -r OS ARCH ARCHIVE <<<"$saved"
done

# --- P. the pinned trust root in install.sh is self-consistent ------------------
# The log ID is the SHA-256 of the Rekor key, and the intermediate chains to the
# root and is still valid. (Where they came from is in
# docs/design/planned/installer-signature-verification.md.)
rm -f "$work/err"
if (
  eval "$(sed -n '/^# BEGIN pinned trust root/,/^# END pinned trust root/p' "$INSTALL_SH")"
  printf '%s\n' "$REKOR_KEY" > "$work/p-rekor.pem"
  printf '%s\n' "$FULCIO_ROOT" > "$work/p-root.pem"
  printf '%s\n' "$FULCIO_INTERMEDIATE" > "$work/p-int.pem"
  id="$(openssl pkey -pubin -in "$work/p-rekor.pem" -outform der | openssl dgst -sha256 | sed 's/.* //')"
  [ "$id" = "$REKOR_LOG_ID" ] || { echo "REKOR_LOG_ID $REKOR_LOG_ID is not the SHA-256 of REKOR_KEY ($id)"; exit 1; }
  out="$(OPENSSL_X509_TEA_DISABLE=1 openssl verify -CAfile "$work/p-root.pem" "$work/p-int.pem" 2>&1)" \
    && [ "$out" = "$work/p-int.pem: OK" ] || { echo "the pinned intermediate does not verify under the pinned root: $out"; exit 1; }
) > "$work/err" 2>&1; then
  pass P "the pinned Rekor key matches its log ID, and the intermediate chains to the root"
else
  fail P "the pinned trust root is inconsistent"
fi

# --- A. the anchor is public Sigstore, never the platform Fulcio (#24997) --------
# Decided from release-signing-service.md (signed): every binary carries a
# public Sigstore envelope for installers and `cosign verify-blob`, and a
# separate platform envelope for `cilock verify`. install.sh checks only the
# first, so its trust root block holds exactly these four names, the root is
# Sigstore's, and no platform Fulcio or TSA certificate from this directory is
# pinned anywhere in the script. Adding the platform root is a decision to
# reverse, not a drive-by edit; see installer-signature-verification.md, Decided.
# The root is held by its DER SHA-256, not its subject (a look-alike CA can copy
# a subject): the fulcio.sigstore.dev root in Sigstore's TUF trusted_root.json
# (github.com/sigstore/root-signing, targets/trusted_root.json, read 2026-12-05).
SIGSTORE_FULCIO_ROOT_SHA256=3ba7b6cc4e95469d4d334b49cb257ad8537076fa84b0ca87ff4ecfe6a54680c1
# pinned_anchor_is_public_sigstore SCRIPT prints why SCRIPT fails, or nothing.
pinned_anchor_is_public_sigstore() (
  block="$(sed -n '/^# BEGIN pinned trust root/,/^# END pinned trust root/p' "$1")"
  names="$(printf '%s\n' "$block" | sed -n 's/^\([A-Z_][A-Z0-9_]*\)=.*/\1/p' | sort | tr '\n' ' ')"
  [ "$names" = "FULCIO_INTERMEDIATE FULCIO_ROOT REKOR_KEY REKOR_LOG_ID " ] \
    || { echo "the pinned trust root names $names, not exactly the Sigstore root, intermediate, Rekor key and log ID"; exit 1; }
  # Read the root as data, never by running the block: a block that exits early
  # must not make this check pass unread.
  printf '%s\n' "$block" | sed -n "/^FULCIO_ROOT='-----BEGIN CERTIFICATE-----\$/,/^-----END CERTIFICATE-----'\$/p" \
    | sed "s/^FULCIO_ROOT='//; s/'\$//" > "$work/a-root.pem"
  fp="$(openssl x509 -outform der -in "$work/a-root.pem" 2>/dev/null | openssl dgst -sha256 | sed 's/.* //')"
  [ "$fp" = "$SIGSTORE_FULCIO_ROOT_SHA256" ] \
    || { echo "the pinned Fulcio root (sha256 ${fp:-unreadable}) is not Sigstore's public-good root ($SIGSTORE_FULCIO_ROOT_SHA256)"; exit 1; }
  flat="$(tr -d ' \n\r' < "$1")"
  for pem in "$HERE"/platform-fulcio-root.pem "$HERE"/platform-fulcio-intermediate.pem "$HERE"/platform-tsa-root.pem; do
    [ -s "$pem" ] || { echo "$pem is missing: nothing to compare against"; exit 1; }
    body="$(sed '/^-----/d' "$pem" | tr -d ' \n\r')"
    case "$flat" in *"$body"*) echo "install.sh pins $(basename "$pem")"; exit 1;; esac
  done
)
rm -f "$work/err"
if pinned_anchor_is_public_sigstore "$INSTALL_SH" > "$work/err" 2>&1; then
  pass A "install.sh pins only Sigstore's public-good root, no platform Fulcio or TSA certificate"
else
  fail A "install.sh's trust anchor is not the decided public Sigstore root"
fi

# --- 7/8 shared: the documented recipes -----------------------------------------
DOCS="$HERE/../../site/docs/getting-started"
mark="$work/marks"

# fence DOC LANG NEEDLE: print the one LANG fence in DOC with a line containing
# NEEDLE. Fails unless exactly one fence matches.
fence() {
  awk -v open="\`\`\`$2" -v needle="$3" '
    $0 == open { inblk = 1; body = ""; hit = 0; next }
    inblk && $0 == "```" { if (hit) { printf "%s", body; found++ } inblk = 0; next }
    inblk { body = body $0 "\n"; if (index($0, needle)) hit = 1 }
    END { exit found == 1 ? 0 : 1 }' "$1"
}

# fake_bin PATH LABEL: a stand-in cilock that records that it ran, then prints
# "cilock LABEL". Any marker other than the expected one is a failure.
fake_bin() {
  printf '#!/bin/sh\ntouch "%s/%s-ran"\necho "cilock %s"\n' "$mark" "$2" "$2" > "$1"
  chmod +x "$1"
}

ran() { [ -n "$(ls -A "$mark")" ]; }
ran_only() { [ -e "$mark/$1-ran" ] && [ "$(ls -A "$mark")" = "$1-ran" ]; }

# stage_release DIST VERSION_DIR ARCHIVE MODE PACK_CMD BIN: write ARCHIVE,
# holding one fake cilock named BIN, and its .sha256 sidecar under
# DIST/dl/VERSION_DIR. MODE good: the sidecar matches. tamper: an archive
# holding a "tampered" cilock replaces the one the sidecar names. no-line: the
# sidecar has no line for the archive, and the archive is the tampered one.
# PACK_CMD packs $work/r/pack into the archive path it is given.
other_sha="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
stage_release() {
  local dist="$1/dl/$2" archive="$3" mode="$4" pack="$5" bin="$6" sha
  mkdir -p "$dist" "$work/r/pack"
  rm -f "$work/r/pack/$bin"
  fake_bin "$work/r/pack/$bin" good
  "$pack" "$dist/$archive"
  sha="$(sha_of "$dist/$archive")"
  if [ "$mode" = no-line ]; then
    printf '%s  %s\n' "$sha" "some-other-archive.tar.gz" > "$dist/$archive.sha256"
  else
    # The sidecar also lists attestation files; the recipe must pick its line.
    printf '%s  %s\n%s  %s\n' "$other_sha" "${archive%.*}.build.att.json" \
      "$sha" "$archive" > "$dist/$archive.sha256"
  fi
  if [ "$mode" != good ]; then
    rm -f "$work/r/pack/$bin" "$dist/$archive"
    fake_bin "$work/r/pack/$bin" tampered
    "$pack" "$dist/$archive"
  fi
}
pack_tgz() { tar -C "$work/r/pack" -czf "$1" cilock; }
pack_zip() { (cd "$work/r/pack" && python3 -m zipfile -c "$1" cilock.exe); }

# --- 7. POSIX recipes: a failed check stops before anything runs -----------------
# $4 is what the recipe does with a matching archive: "run" runs the cilock it
# extracted, "extract" only extracts it and runs nothing.
posix_recipe() { # $1 = label, $2 = doc, $3 = digest tool (see digest_path), $4 = run|extract
  local label="$1/$3" doc="$2" tool="$3" expect="$4" recipe="$work/recipe.sh" version archive mode modes rc
  # shellcheck disable=SC2016 # the recipe's own text, matched literally
  if ! fence "$doc" bash 'curl -fsSLO "${BASE}/${ARCHIVE}"' > "$recipe"; then
    fail "$label" "$(basename "$doc") has no single bash fence that downloads \${ARCHIVE}"
    return
  fi
  read -r version archive < <(bash -c "$(grep -E '^[A-Z]+=' "$recipe")"'
    printf "%s %s\n" "$VERSION" "$ARCHIVE"')
  modes="good tamper no-line"; [ "$tool" = none ] && modes=no-tool
  for mode in $modes; do
    rm -rf "$work/r" "$mark"; mkdir -p "$work/r/cwd" "$mark"
    stage_release "$work/r/dist" "$version" "$archive" "${mode/no-tool/good}" pack_tgz cilock
    fake_bin "$work/r/cwd/cilock" stale   # a cilock left in the directory
    sed "s#https://cilock.dev#file://$work/r/dist#" "$recipe" > "$work/r/recipe.sh"
    if ! grep -qF "file://$work/r/dist/dl/" "$work/r/recipe.sh"; then
      fail "$label/$mode" "recipe no longer downloads from https://cilock.dev, so this harness cannot serve it"
      continue
    fi
    if (cd "$work/r/cwd" && PATH="$(digest_path "$tool")" "$bash_path" "$work/r/recipe.sh" > "$work/r/out" 2> "$work/err"); then rc=0; else rc=$?; fi
    { cat "$work/r/out"; echo; } >> "$work/err"
    if [ "$mode" = good ] && [ "$expect" = run ]; then
      if [ "$rc" -ne 0 ] || ! ran_only good || ! grep -qx 'cilock good' "$work/r/out"; then
        fail "$label/$mode" "a matching archive must run ITS cilock and only that (rc=$rc, ran: $(ls "$mark"))"
      else
        pass "$label/$mode" "ran the cilock from the archive that matched, not the one already there"
      fi
    elif [ "$mode" = good ]; then
      if [ "$rc" -ne 0 ] || ran || ! grep -qF '/good-ran"' "$work/r/cwd/cilock"; then
        fail "$label/$mode" "a matching archive must extract ITS cilock over the one already there and run nothing (rc=$rc, ran: $(ls "$mark"))"
      else
        pass "$label/$mode" "extracted the cilock from the archive that matched and ran nothing"
      fi
    elif ! grep -qF '/stale-ran"' "$work/r/cwd/cilock"; then
      fail "$label/$mode" "the recipe extracted an archive the checksum did not cover (rc=$rc)"
    elif [ ! -e "$work/r/cwd/$archive" ] || [ ! -e "$work/r/cwd/$archive.sha256" ]; then
      fail "$label/$mode" "the recipe never downloaded the archive and sidecar, so this proved nothing"
    elif ran || [ "$rc" -eq 0 ]; then
      fail "$label/$mode" "the recipe ran a cilock the checksum did not cover (rc=$rc, ran: $(ls "$mark"))"
    elif [ "$mode" = tamper ] && ! grep -qF 'FAILED' "$work/err"; then
      fail "$label/$mode" "stopped, but not at the checksum (no FAILED line), so this proved nothing"
    elif [ "$mode" = no-tool ] && ! grep -qF 'sha256sum, shasum or openssl' "$work/err"; then
      fail "$label/$mode" "stopped without naming sha256sum, shasum or openssl as what to install"
    else
      pass "$label/$mode" "stopped before extracting or running anything (rc=$rc)"
    fi
  done
}
bash_path="$(command -v bash)"   # the restricted PATH holds no bash
for tool in $digest_tools none; do
  posix_recipe 7/installation "$DOCS/installation.md" "$tool" run
  posix_recipe 7/verify-path-1 "$DOCS/verify-the-cilock-binary.md" "$tool" extract
done

# --- 8. the Windows recipe ------------------------------------------------------
# Pasted into a console, each top-level PowerShell line runs even after the line
# before it threw, and Expand-Archive that finds cilock.exe already present only
# writes a non-terminating error. A flat recipe can therefore run a cilock.exe
# the checksum never covered. It must be one `& { }` block that stops on the
# first error and extracts into a directory the block itself creates.
ps_recipe="$work/recipe.ps1"
rm -f "$work/err"
if ! fence "$DOCS/installation.md" powershell 'Expand-Archive' > "$ps_recipe"; then
  fail 8s "installation.md has no single powershell fence that runs Expand-Archive"
else
  if [ "$(awk 'NF { print; exit }' "$ps_recipe")" != '& {' ] || [ "$(awk 'NF { l = $0 } END { print l }' "$ps_recipe")" != '}' ]; then
    fail 8s "the recipe is not one & { } block, so a throw stops only its own line"
  elif [ "$(awk 'NF && ++n == 2 { gsub(/^[ \t]+|[ \t]+$/, ""); print; exit }' "$ps_recipe")" != "\$ErrorActionPreference = 'Stop'" ]; then
    fail 8s "the block's first statement must be \$ErrorActionPreference = 'Stop'"
  elif ! awk '/Expand-Archive/ { n++; if (!/-ErrorAction Stop/) bad = 1 } END { exit !(n > 0 && !bad) }' "$ps_recipe"; then
    fail 8s "Expand-Archive needs -ErrorAction Stop: it is a script-module function and does not see the block's preference"
  elif grep -qE -- '-DestinationPath +\.( |$)' "$ps_recipe"; then
    fail 8s "the recipe extracts into the current directory, where an older cilock.exe can already sit"
  else
    pass 8s "one & { } block, stops on the first error, extracts into its own directory"
  fi
fi

# 8p runs the recipe itself, fed on stdin to `pwsh -Command -`, which executes it
# the way a console paste does. Invoke-WebRequest is shadowed by a function that
# serves the staged release from disk.
ps_recipe_run() { # $1 = mode label; runs in $work/r/cwd
  {
    # shellcheck disable=SC2016 # PowerShell text, expanded by pwsh
    printf '%s\n\n' 'function Invoke-WebRequest { param([Parameter(Position = 0)][string]$Uri, [string]$OutFile, [switch]$UseBasicParsing) Copy-Item -LiteralPath ($Uri -replace "^https://cilock\.dev", $env:RECIPE_DIST) -Destination $OutFile -ErrorAction Stop }'
    cat "$ps_recipe"
    printf '\n'
  } > "$work/r/input.ps1"
  (cd "$work/r/cwd" && RECIPE_DIST="$work/r/dist" TERM=dumb NO_COLOR=1 "$INSTALL_TEST_PWSH" -NoProfile -NonInteractive \
    -Command - < "$work/r/input.ps1" > "$work/r/out" 2> "$work/err") || true
  { cat "$work/r/out"; echo; } >> "$work/err"
}
if [ -z "${INSTALL_TEST_PWSH:-}" ]; then
  echo "NOT RUN[8p]: set INSTALL_TEST_PWSH to a pwsh to run the PowerShell recipe (8s checked its shape only)"
elif ! "$INSTALL_TEST_PWSH" -NoProfile -NonInteractive -Command 'exit 0' > /dev/null 2>&1; then
  rm -f "$work/err"; fail 8p "INSTALL_TEST_PWSH=$INSTALL_TEST_PWSH does not run"
elif ! command -v python3 > /dev/null 2>&1; then
  rm -f "$work/err"; fail 8p "python3 is not on PATH; 8p zips the staged release with it"
elif [ ! -s "$ps_recipe" ]; then
  rm -f "$work/err"; fail 8p "no PowerShell recipe to run (see 8s)"
else
  # shellcheck disable=SC2016 # PowerShell text, expanded by pwsh
  read -r ps_version ps_archive < <("$INSTALL_TEST_PWSH" -NoProfile -NonInteractive -Command \
    "$(grep -E '^[[:space:]]*\$(VERSION|ARCHIVE) = ' "$ps_recipe"); \"\$VERSION \$ARCHIVE\"")
  for mode in good tamper no-line rerun; do
    rm -rf "$work/r" "$mark"; mkdir -p "$work/r/cwd" "$mark"
    stage_release "$work/r/dist" "v$ps_version" "$ps_archive" "${mode/rerun/good}" pack_zip cilock.exe
    fake_bin "$work/r/cwd/cilock.exe" stale   # a cilock.exe left in the directory
    planted=0
    if [ "$mode" = rerun ]; then
      # A second run over the first run's directory must not run what it finds there.
      ps_recipe_run first
      rm -rf "$mark"; mkdir -p "$mark"
      while IFS= read -r exe; do fake_bin "$exe" stale; planted=$((planted + 1)); done \
        < <(find "$work/r/cwd" -mindepth 2 -name cilock.exe)
    fi
    ps_recipe_run "$mode"
    case "$mode" in
      tamper) want='SHA-256 mismatch' ;;
      no-line) want='no single line' ;;
      *) want='' ;;
    esac
    if [ "$mode" = rerun ]; then
      # Refusing to reuse the directory and re-extracting over it are both safe;
      # running what the earlier run left there is not.
      if [ "$planted" -eq 0 ]; then
        fail "8p/$mode" "the first run extracted no cilock.exe into a directory, so a rerun proves nothing"
      elif ran && ! ran_only good; then
        fail "8p/$mode" "the rerun ran a cilock.exe the earlier run left behind (ran: $(ls "$mark"))"
      else
        pass "8p/$mode" "the rerun did not run the cilock.exe the earlier run left behind"
      fi
    elif [ "$mode" = good ]; then
      if ! ran_only good || ! grep -q 'cilock good' "$work/r/out"; then
        fail "8p/$mode" "a matching archive must run ITS cilock.exe and only that (ran: $(ls "$mark"))"
      else
        pass "8p/$mode" "ran the cilock.exe from the archive that matched, not the one already there"
      fi
    elif [ ! -e "$work/r/cwd/$ps_archive" ]; then
      fail "8p/$mode" "the recipe never downloaded the archive, so this proved nothing"
    elif ran; then
      fail "8p/$mode" "the recipe ran a cilock.exe it did not just extract from a checked archive (ran: $(ls "$mark"))"
    elif ! grep -qF "$want" "$work/err"; then
      fail "8p/$mode" "stopped, but not with '$want', so this proved nothing"
    else
      pass "8p/$mode" "stopped with '$want' before running anything"
    fi
  done
fi

# 15. install.ps1, the Windows installer, has its own harness, install_test.ps1
# (stand-in Sigstore, loopback distribution; see its header). It runs when
# INSTALL_TEST_PWSH names a pwsh, else under the pwsh on PATH: a Linux ring plans
# this harness with pwsh as a required tool, so a ring run has one and a
# change to install.ps1 is tested before it lands (#25935). The Windows legs of
# cilockd-matrix.yml run it on Windows under PowerShell 5.1 and pwsh 7, where
# the PE architecture check also runs.
# A judge mint worker keeps pwsh in its fleet Nix profile, off the ring's PATH.
fleet_pwsh=/nix/var/nix/profiles/fleet/ci-worker/bin/pwsh
ps15="${INSTALL_TEST_PWSH:-$(command -v pwsh || true)}"
if [ -z "$ps15" ] && [ -x "$fleet_pwsh" ]; then ps15="$fleet_pwsh"; fi
if [ -z "$ps15" ]; then
  echo "NOT RUN[15]: no pwsh on PATH and INSTALL_TEST_PWSH unset, so install_test.ps1 did not run"
elif "$ps15" -NoProfile -NonInteractive -File "$HERE/install_test.ps1" -Shells "$ps15" > "$work/err" 2>&1; then
  pass 15 "install_test.ps1: $(grep -c '^PASS' "$work/err") cases passed"
else
  fail 15 "install_test.ps1 failed"
fi

# --- N. no installer run above ran the cilock it downloaded (#25407) ------------
if [ -e "$work/exec.log" ]; then
  echo "FAIL[N]: the installer ran the cilock it downloaded:"; sed 's/^/    | /' "$work/exec.log"
  failed=$((failed + 1))
else
  pass N "no installer run executed the cilock it downloaded"
fi

if [ "$failed" -ne 0 ]; then
  echo "FAILED: $failed check(s)"
  exit 1
fi
echo "ALL PASS"
