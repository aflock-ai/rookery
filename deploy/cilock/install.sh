#!/bin/sh
#
# Cilock install script.
#
# Before it installs anything, this script checks:
#   1. the archive's SHA-256 against cilock.dev/dl/manifest.json. That only
#      catches a broken download: nothing signs the manifest, and it comes from
#      the same server as the archive.
#   2. the Sigstore signature the release workflow made over the cilock binary
#      (cilock-<ver>-<os>-<arch>.cosign.bundle), with openssl, against the
#      trust root pinned below and never fetched: Rekor's signed entry
#      timestamp, the Fulcio certificate, the signer (release-fanout.yml in
#      testifysec/judge at this version's tag) and the signature itself.
#   3. on macOS, when the binary is Developer ID signed (or its release says it
#      is), `codesign --verify --strict` for TestifySec's team, BV6FQB74F8.
#   4. the release statement (cilock-<ver>.statement), which the same release
#      workflow signs the same way as (2): it must name this version, this
#      platform and this binary's SHA-256. That is how the version is bound;
#      this script never runs the cilock it downloaded.
# Linux needs (2). macOS needs (2) or (3) and checks each one present. Every
# platform needs (4). Any failure refuses. This script itself comes from
# cilock.dev, so (2) and (4) hold only if the script you run is this one: read it
# before you pipe it to sh. The reasoning, and what it does not cover, is in the
# judge repo at
# docs/design/planned/installer-signature-verification.md.
#
# The release pipeline also signs build and source attestations against the
# TestifySec Platform's Fulcio and publishes only artifacts that pass
# `cilock verify` against release-policy.json. To check that policy yourself,
# verify after install with a cilock you already
# trust (a prior install or a second channel) — a release-built cilock embeds
# the platform Fulcio CA root, TSA root, and policy-signer identity, so it
# needs no trust flags. The verifier must be a DIFFERENT binary from the one
# just installed: after this script runs, `cilock` on PATH resolves to the new
# install, and a compromised binary verifying itself simply reports success —
# that is at most a functional smoke check, never provenance. With
# TRUSTED_CILOCK pointing at a cilock obtained BEFORE this install:
#
#   TRUSTED_CILOCK=/path/to/a/cilock/you/already/trust   # not the one just installed
#   curl -fsSLO https://cilock.dev/policy/release-policy.json
#   curl -fsSLO https://cilock.dev/dl/<version>/cilock-<ver>-<os>-<arch>.build.att.json
#   curl -fsSLO https://cilock.dev/dl/<version>/cilock-<ver>-<os>-<arch>.source-git.att.json
#   "$TRUSTED_CILOCK" verify "$(command -v cilock)" --policy release-policy.json \
#     --attestations <build.att.json> --attestations <source-git.att.json> \
#     -s sha1:<full 40-hex release commit> --platform-url ""
#
# cilock 4.5.0 and later verify source checks from the commit, so the command
# seeds the release's full commit next to the binary. cilock.dev/dl/manifest.json
# records it as the version's "commit" (`cilock version` prints only 8
# characters), and this script prints the command with it filled in.
#
# Convenience (curl-pipe-sh). The script is POSIX sh, so the host's own `sh`
# runs it (dash on Debian/Ubuntu, busybox ash on Alpine, bash on macOS), and
# `| bash` works too:
#
#   curl -fsSL https://cilock.dev/install.sh | sh
#
# Environment variables:
#   CILOCK_VERSION   Version (e.g. v2.0.0) to install. Defaults to the latest
#                    stable from cilock.dev/dl/manifest.json. Pre-releases
#                    (e.g. -rc1) do not move "latest" — install them explicitly.
#   CILOCK_BIN_DIR   Install directory, created if missing. Defaults to
#                    /usr/local/bin if writable (or via sudo), else
#                    $HOME/.local/bin. sudo is used only when this user cannot
#                    write the directory and sudo is installed, and the script
#                    says so before it downloads anything. With no terminal and
#                    no SUDO_ASKPASS, it refuses before the download unless
#                    sudo answers without a password.
#   CILOCK_SUDO_NOPROMPT  Set to 1 when sudo runs the install here without a
#                    password but the check above cannot tell (see
#                    sudo_without_password): the install then escalates with no
#                    terminal without asking sudo first.
#   CILOCK_DIST_BASE Override the distribution origin (default https://cilock.dev).

# POSIX sh only: under `curl ... | sh` the shebang above is never read.
# install_test.sh enforces it with `shellcheck -s sh` and by piping this file
# into bash, sh and dash. No pipefail (dash 0.5.12, as Debian 12 and Ubuntu
# 24.04 ship it, rejects the option and runs nothing) and none is needed: no
# decision below rests on the exit status of a pipeline's EARLY stage. Every
# value a pipeline produces is validated where it is used (the platform by
# `case`, the version by -n, each sha256 by is_sha256), so an early stage that
# fails yields an empty or partial value, and that refuses.
set -eu

DIST_BASE="${CILOCK_DIST_BASE:-https://cilock.dev}"

# Sigstore's public-good instance, as its TUF root lists it
# (github.com/sigstore/root-signing, targets/trusted_root.json): the Fulcio
# root and intermediate, and the rekor.sigstore.dev key with its log ID (the
# SHA-256 of that key). Pinned, not fetched: a server that serves a forged
# binary must not also get to serve the key that "verifies" it. If Sigstore
# rotates one of these, this script refuses until it is updated.
# BEGIN pinned trust root
FULCIO_ROOT='-----BEGIN CERTIFICATE-----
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
-----END CERTIFICATE-----'
FULCIO_INTERMEDIATE='-----BEGIN CERTIFICATE-----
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
-----END CERTIFICATE-----'
REKOR_KEY='-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----'
REKOR_LOG_ID=c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d
# END pinned trust root

# Who must have signed: the release workflow, run for the tag being installed,
# or run on main, where every release is now dispatched with the tag as input
# (docs/design/planned/release-policy-resign.md). A main-ref certificate does
# not name the version, so the version is bound by the release statement the
# same workflow signs (check_statement), never by running the binary.
RELEASE_SIGNER='https://github.com/testifysec/judge/.github/workflows/release-fanout.yml@refs/tags/'
RELEASE_SIGNER_MAIN='https://github.com/testifysec/judge/.github/workflows/release-fanout.yml@refs/heads/main'
RELEASE_ISSUER='https://token.actions.githubusercontent.com'
# A Developer ID Application certificate, anchored at Apple, for TestifySec's team.
APPLE_TEAM_ID='BV6FQB74F8'
APPLE_REQUIREMENT="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"${APPLE_TEAM_ID}\""

CILOCK_VERSION="${CILOCK_VERSION:-}"
CILOCK_BIN_DIR="${CILOCK_BIN_DIR:-}"
CILOCK_SUDO_NOPROMPT="${CILOCK_SUDO_NOPROMPT:-}"

log() { printf '%s\n' "$*" >&2; }
die() { log "error: $*"; exit 1; }

require() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required (install: $2)"
}

# sha256_file prints the SHA-256 of file $1 as bare hex with whichever tool the
# host has: sha256sum (coreutils, busybox, macOS 14+), else shasum -a 256
# (perl, so absent from Alpine and slim images), else openssl, which main()
# has already required for the signature. The file goes in on stdin so the
# output is "<hex>  -" (openssl: "SHA2-256(stdin)= <hex>") whatever its path
# looks like. The caller compares the digest
# itself, never via `sha256sum -c`: macOS's BSD sha256sum -c exits 0 on empty
# input and on an "improperly formatted" line, so an absent or truncated
# expected digest would verify nothing and still pass.
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sum="$(sha256sum <"$1")" || return 1
    sum="${sum%% *}"
  elif command -v shasum >/dev/null 2>&1; then
    sum="$(shasum -a 256 <"$1")" || return 1
    sum="${sum%% *}"
  else
    sum="$(openssl dgst -sha256 <"$1")" || return 1
    sum="${sum##* }"
  fi
  printf '%s\n' "$sum"
}

# is_sha256 succeeds only for exactly one digest of 64 lowercase hex digits.
is_sha256() {
  case "$1" in
    *[!0123456789abcdef]*) return 1;;
  esac
  [ "${#1}" -eq 64 ]
}

# manifest_latest extracts the "latest" stable tag from the manifest JSON on stdin.
# An empty result is the caller's "not found" signal.
manifest_latest() {
  { grep -oE '"latest"[[:space:]]*:[[:space:]]*"[^"]+"' | head -n 1 | sed 's/.*"\([^"]*\)"$/\1/'; } || true
}

# manifest_sha prints the per-file sha256 for archive $1 from the manifest JSON on
# stdin — the primary integrity source (checksums-sha256.txt isn't published every
# version). Split on '}' for one object per line, then match the "name":"<archive>"
# KEY, not a bare "<archive>" substring: the manifest also references the archive via
# "binary" in its attestation block, so a substring match could read that envelope's
# sha256 instead. A no-match grep must yield empty (the "not found" signal that
# selects the checksums fallback), never a failed status.
manifest_sha() {
  { tr '}' '\n' \
    | grep -F "\"name\":\"$1\"," \
    | grep -oE '"sha256"[[:space:]]*:[[:space:]]*"[0-9a-f]+"' \
    | head -n 1 \
    | sed -E 's/.*"([0-9a-f]+)"$/\1/'; } || true
}

# is_commit succeeds only for exactly one full git commit id: 40 lowercase hex.
is_commit() {
  case "$1" in
    *[!0123456789abcdef]*) return 1;;
  esac
  [ "${#1}" -eq 40 ]
}

# manifest_commit prints the full source commit that version $1's manifest entry
# records as "commit". Splitting on '{' leaves each version object's own scalar
# fields on one line that starts with its "version" key (the publisher writes
# "commit" before "files"), so the match cannot read another version's commit.
# An absent or duplicated entry yields empty or several lines, which is_commit
# refuses.
manifest_commit() {
  { tr '{' '\n' \
    | MANIFEST_VERSION="$1" awk 'index($0, "\"version\":\"" ENVIRON["MANIFEST_VERSION"] "\",") == 1' \
    | grep -oE '"commit":"[0-9a-f]{40}"' \
    | sed 's/.*:"\([0-9a-f]*\)"$/\1/'; } || true
}

# checksums_sha prints the sha256 that the sha256sum-format file on stdin lists
# for exactly the file name $1 ("<hex>  <name>", or "<hex> *<name>"), one line
# per listing, so a missing or duplicated listing fails is_sha256.
checksums_sha() {
  CHECKSUMS_NAME="$1" awk '$2 == ENVIRON["CHECKSUMS_NAME"] || $2 == ("*" ENVIRON["CHECKSUMS_NAME"]) { print $1 }'
}

# bundle_field KEY prints every "KEY":"value" (or "KEY":number) value in the
# whitespace-free bundle JSON on stdin, one per line. Callers accept exactly
# one: a bundle with a second log entry is not one this script reads.
bundle_field() {
  { grep -oE "\"$1\":\"?[A-Za-z0-9+/=]+\"?" | sed -E "s/^\"$1\":\"?//; s/\"\$//"; } || true
}

# one_value succeeds only for a single non-empty line.
one_value() {
  case "$1" in
    ''|*'
'*) return 1;;
  esac
}

# cert_field HEADING prints the line after HEADING in the `openssl x509 -text`
# output on stdin, trimmed: the SAN, the issuer extension, the EKU.
cert_field() {
  awk -v k="$1" 'f { sub(/^[ \t]+/, ""); sub(/[ \t]+$/, ""); print; exit } index($0, k) { f = 1 }'
}

# leaf_signed_by LEAF ISSUER DIR succeeds only if ISSUER's key made LEAF's
# ECDSA-SHA384 signature. Checked by hand, not left to `openssl verify`: macOS's
# /usr/bin/openssl (LibreSSL) also trusts the Mac's keychain, so `verify`
# accepts a leaf from any CA the Mac trusts, whatever -CAfile says.
leaf_signed_by() {
  leaf="$1"; d="$3"
  openssl x509 -in "$leaf" -outform der -out "$d/leaf.der" || return 1
  openssl x509 -in "$2" -noout -pubkey >"$d/issuer.pub" || return 1
  # A certificate is SEQUENCE { tbsCertificate, signatureAlgorithm, BIT STRING }.
  # asn1parse prints "offset:d=1 hl=<header> l=<length>" for each of the three.
  layout="$(openssl asn1parse -inform der -in "$d/leaf.der" \
    | awk -F'[:= ]+' '$3 == "d" && $4 == 1 { printf "%s %s %s ", $2, $6, $8 }')"
  case "$layout" in *[!0-9\ ]*) return 1;; esac
  # shellcheck disable=SC2086 # nine numbers, split on purpose
  set -- $layout
  [ "$#" -eq 9 ] || return 1
  # The signatureAlgorithm's OID sits right after its SEQUENCE header.
  openssl asn1parse -inform der -in "$d/leaf.der" \
    | awk -F'[:= ]+' -v at="$(($4 + $5))" '$2 == at && /:ecdsa-with-SHA384/ { ok = 1 } END { exit !ok }' || return 1
  dd if="$d/leaf.der" of="$d/tbs.der" bs=1 skip="$1" count="$(($2 + $3))" 2>/dev/null
  # The BIT STRING's first content byte counts unused bits; the rest is the signature.
  dd if="$d/leaf.der" of="$d/leaf-cert.sig" bs=1 skip="$(($7 + $8 + 1))" count="$(($9 - 1))" 2>/dev/null
  openssl dgst -sha384 -verify "$d/issuer.pub" -signature "$d/leaf-cert.sig" "$d/tbs.der" >/dev/null 2>&1
}

# check_statement STATEMENT NAME VERSION OS ARCH BINARY: STATEMENT, whose
# signature has already been verified, must start with its format line and
# hold exactly one line naming VERSION, OS, ARCH, the file name cilock and
# BINARY's SHA-256, all compared at once. The signature proves the release
# workflow wrote it; this proves the binary is the release requested, so a
# genuinely signed binary of another release, served under this version, is
# refused (a rollback) without ever being run.
check_statement() {
  [ "$(sed -n 1p "$1")" = "cilock-release-statement v1" ] \
    || die "release statement check failed: ${2} is not a cilock-release-statement v1"
  have="$(sha256_file "$6")" || die "release statement check failed: could not hash cilock"
  is_sha256 "$have" || die "release statement check failed: could not hash cilock"
  want="cilock $3 $4 $5 cilock ${have}"
  [ "$(grep -cxF -- "$want" "$1")" = 1 ] \
    || die "release statement check failed: ${2} does not name cilock $3 for $4/$5 with SHA-256 ${have}"
  log "  version: ${2} names cilock $3 for $4/$5 with SHA-256 ${have}"
}

# verify_bundle FILE BUNDLE VERSION DIR NAME checks the Sigstore bundle the
# release workflow made for FILE (the cilock binary, or the release
# statement), offline, against the pinned trust root, and dies on the first
# check that fails. NAME is what the log calls FILE. Each value it relies on
# is either pinned above or covered by a signature it has already checked.
verify_bundle() {
  bin="$1"; d="$4"; what="$5"; want_signer="${RELEASE_SIGNER}$3"
  printf '%s\n' "$FULCIO_ROOT" >"$d/fulcio-root.pem"
  printf '%s\n' "$FULCIO_INTERMEDIATE" >"$d/fulcio-intermediate.pem"
  printf '%s\n' "$REKOR_KEY" >"$d/rekor.pem"
  flat="$(tr -d ' \t\r\n' <"$2")"
  body="$(printf '%s' "$flat" | bundle_field canonicalizedBody)"
  itime="$(printf '%s' "$flat" | bundle_field integratedTime)"
  set_sig="$(printf '%s' "$flat" | bundle_field signedEntryTimestamp)"
  rest="${flat#*\"tlogEntries\":\[\{\"logIndex\":\"}"
  index="${rest%%\"*}"
  if ! one_value "$body" || ! one_value "$set_sig"; then
    die "signature check failed: the bundle does not hold exactly one Rekor v1 entry with a signed entry timestamp"
  fi
  case "${index}:${itime}" in
    *[!0-9:]*|:*|*:) die "signature check failed: the bundle's log index or log time is not a number";;
  esac

  # 1. Rekor signed this entry body, at this time and index, in this log.
  printf '{"body":"%s","integratedTime":%s,"logID":"%s","logIndex":%s}' \
    "$body" "$itime" "$REKOR_LOG_ID" "$index" >"$d/set.json"
  printf '%s' "$set_sig" | openssl base64 -d -A >"$d/set.sig"
  openssl dgst -sha256 -verify "$d/rekor.pem" -signature "$d/set.sig" "$d/set.json" >/dev/null 2>&1 \
    || die "signature check failed: the signed entry timestamp does not verify with the pinned rekor.sigstore.dev key"
  log "  signature: Rekor entry ${index} has a valid signed entry timestamp from the pinned rekor.sigstore.dev key"

  # 2. Everything else comes from that body: digest, signature, certificate.
  entry="$(printf '%s' "$body" | openssl base64 -d -A)"
  case "$entry" in
    '{"apiVersion":"0.0.1","kind":"hashedrekord",'*) ;;
    *) die "signature check failed: the Rekor entry is not a hashedrekord v0.0.1 entry";;
  esac
  signed_sha="$(printf '%s' "$entry" | sed -n 's/.*"hash":{"algorithm":"sha256","value":"\([0-9a-f]*\)"}.*/\1/p')"
  printf '%s' "$entry" | sed -n 's/.*"signature":{"content":"\([A-Za-z0-9+/=]*\)".*/\1/p' \
    | openssl base64 -d -A >"$d/binary.sig"
  printf '%s' "$entry" | sed -n 's/.*"publicKey":{"content":"\([A-Za-z0-9+/=]*\)".*/\1/p' \
    | openssl base64 -d -A >"$d/leaf.pem"

  # 3. The certificate: issued by the pinned intermediate, which the pinned
  # root issued, and valid at the time Rekor logged the entry. The keychain
  # fallback is switched off and the default store emptied as well.
  leaf_signed_by "$d/leaf.pem" "$d/fulcio-intermediate.pem" "$d" \
    || die "signature check failed: the signing certificate is not issued by the pinned Sigstore Fulcio intermediate"
  chain="$(OPENSSL_X509_TEA_DISABLE=1 SSL_CERT_FILE=/dev/null SSL_CERT_DIR=/dev/null openssl verify -attime "$itime" \
    -CAfile "$d/fulcio-root.pem" -untrusted "$d/fulcio-intermediate.pem" "$d/leaf.pem" 2>&1)" || chain=refused
  [ "$chain" = "$d/leaf.pem: OK" ] \
    || die "signature check failed: the signing certificate was not valid when Rekor logged it (Unix time ${itime})"
  log "  signature: certificate issued by the pinned Sigstore Fulcio intermediate, valid at the logged time (Unix time ${itime})"

  # 4. The signer: the release workflow, at this version's tag, on GitHub Actions.
  text="$(openssl x509 -noout -text -in "$d/leaf.pem")"
  san="$(printf '%s\n' "$text" | cert_field 'X509v3 Subject Alternative Name:')"
  issuer="$(printf '%s\n' "$text" | cert_field '1.3.6.1.4.1.57264.1.1:')"
  eku="$(printf '%s\n' "$text" | cert_field 'X509v3 Extended Key Usage:')"
  case "$san" in
    "URI:${want_signer}") ;;
    "URI:${RELEASE_SIGNER_MAIN}") want_signer="$RELEASE_SIGNER_MAIN" ;;
    *) die "signature check failed: the signer is not ${want_signer} or ${RELEASE_SIGNER_MAIN} (the certificate names ${san})" ;;
  esac
  [ "$issuer" = "$RELEASE_ISSUER" ] \
    || die "signature check failed: the signer's OIDC issuer is not ${RELEASE_ISSUER} (the certificate names ${issuer})"
  [ "$eku" = "Code Signing" ] || die "signature check failed: the certificate is not for code signing"
  log "  signature: signer is ${want_signer} (issuer ${RELEASE_ISSUER})"

  # 5. The file: its digest is the signed one, and the signature verifies.
  got_sha="$(sha256_file "$bin")" || die "signature check failed: could not hash ${what}"
  [ "$got_sha" = "$signed_sha" ] \
    || die "signature check failed: ${what}'s SHA-256 ${got_sha} is not the signed one (${signed_sha})"
  openssl x509 -noout -pubkey -in "$d/leaf.pem" >"$d/leaf.pub"
  openssl dgst -sha256 -verify "$d/leaf.pub" -signature "$d/binary.sig" "$bin" >/dev/null 2>&1 \
    || die "signature check failed: the ECDSA signature over ${what} does not verify"
  log "  signature: ${what}'s SHA-256 ${got_sha} is the signed one, and its ECDSA signature verifies"
}

# apple_signed BINARY CLAIMED succeeds when BINARY carries TestifySec's
# Developer ID signature and `codesign --verify --strict` passes it. CLAIMED
# is 1 when the release lists a sign attestation for this binary, which
# means it must be signed. A binary that is neither signed nor claimed to be
# returns 1; one that claims a signature and fails the check dies.
apple_signed() {
  shown="$(codesign -dv "$1" 2>&1)" || shown=""
  case "$shown" in
    *"Authority=Developer ID Application:"*) ;;
    *)
      [ "$2" -eq 0 ] || die "macOS: the release says it is Developer ID signed (it publishes a sign attestation), but this binary is not"
      log "  macOS: not Developer ID signed; skipping codesign"
      return 1;;
  esac
  codesign --verify --strict -R="=${APPLE_REQUIREMENT}" "$1" >/dev/null 2>&1 \
    || die "macOS: codesign --verify --strict refused cilock: it must carry a Developer ID Application signature for team ${APPLE_TEAM_ID}"
  log "  codesign: Developer ID signature verifies, team ${APPLE_TEAM_ID} (codesign --verify --strict)"
}

detect_platform() {
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "$os" in
    linux|darwin) ;;
    # Git Bash, MSYS2 and Cygwin run this script too. Windows ships as a .zip
    # holding cilock.exe, which this script does not unpack, so name that path
    # instead of refusing with nothing to go on.
    mingw*|msys*|cygwin*) die "unsupported OS: $os (this script installs linux and darwin only)
Windows ships as cilock-<version>-windows-amd64.zip (x64) and
cilock-<version>-windows-arm64.zip (ARM64), each holding cilock.exe. Download the one
for your machine from https://cilock.dev/dl/v<version>/ and check it against its
.sha256 sidecar with the PowerShell recipe at https://cilock.dev/getting-started/installation#manual-download";;
    *) die "unsupported OS: $os (supported: linux, darwin)";;
  esac
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) arch=amd64;;
    arm64|aarch64) arch=arm64;;
    *) die "unsupported arch: $arch (supported: amd64, arm64)";;
  esac
  printf '%s %s\n' "$os" "$arch"
}

# resolve_version returns the version to install: an explicit CILOCK_VERSION, else
# the manifest's "latest" stable. $1 is the already-fetched manifest JSON.
resolve_version() {
  if [ -n "$CILOCK_VERSION" ]; then
    printf '%s\n' "$CILOCK_VERSION"
    return
  fi
  # Latest stable comes from the release manifest on cilock.dev (fetched over
  # TLS; nothing signs it), so there is no GitHub dependency. Pre-releases do
  # not move "latest"; set CILOCK_VERSION for those.
  tag="$(printf '%s' "$1" | manifest_latest)"
  [ -n "$tag" ] || die "could not resolve latest version from ${DIST_BASE}/dl/manifest.json (set CILOCK_VERSION to install a specific or pre-release version)"
  printf '%s\n' "$tag"
}

resolve_bin_dir() {
  if [ -n "$CILOCK_BIN_DIR" ]; then
    printf '%s\n' "$CILOCK_BIN_DIR"
    return
  fi
  if [ -w /usr/local/bin ] || sudo -n true 2>/dev/null; then
    printf '%s\n' "/usr/local/bin"
    return
  fi
  fallback="${HOME}/.local/bin"
  mkdir -p "$fallback"
  printf '%s\n' "$fallback"
}

# prepare_bin_dir DIR: create DIR if this user can, and set use_sudo to 1 only
# when this user cannot write it AND a sudo exists to escalate through. Root in
# a docker build has no sudo and needs none: it can create any missing
# CILOCK_BIN_DIR itself (#13614). Without sudo, refuse here, naming the
# directory, before anything is downloaded. Needs tmpdir: the sudo check below
# names the staged binary exactly as the install will.
prepare_bin_dir() {
  [ -d "$1" ] || mkdir -p "$1" 2>/dev/null || true
  if [ -d "$1" ] && [ -w "$1" ]; then
    use_sudo=0
  elif command -v sudo >/dev/null 2>&1; then
    log "${1} is not writable by this user; the install will use sudo"
    if ! (: </dev/tty) 2>/dev/null && [ -z "${SUDO_ASKPASS:-}" ] && [ "$CILOCK_SUDO_NOPROMPT" != 1 ]; then
      sudo_without_password "$1" \
        || die "cannot write the install directory ${1}: this user cannot create or write it, and sudo needs a password that cannot be asked for without a terminal. Run this from a terminal, or set CILOCK_BIN_DIR to a directory this user can write, such as \$HOME/.local/bin. If sudo runs install, mkdir and ln here without a password, set CILOCK_SUDO_NOPROMPT=1."
    fi
    use_sudo=1
  else
    die "cannot write the install directory ${1}: this user cannot create or write it, and sudo is not installed to escalate. Create ${1} with write access for this user, or set CILOCK_BIN_DIR to a directory this user can write."
  fi
}

# sudo_without_password DIR: true when sudo says, without prompting, that it
# would run the install below. Asked only with no terminal and no askpass
# helper, where a password prompt cannot work, so the install refuses before
# the download instead of after it (#14621). Any one answer is enough:
#   - `sudo -n true`: general passwordless sudo;
#   - `sudo -n -v`: every sudoers entry of this user is NOPASSWD (the default
#     verifypw=all), which a rule scoped to the install's commands is, and
#     which needs no listing, so `listpw=always` does not hide it;
#   - `sudo -n -l` over each exact command the install runs: a NOPASSWD rule
#     scoped to those commands and their arguments, beside password rules.
# Not every sudoers policy can be told apart this way. A user with a password
# rule for ALL plus a NOPASSWD rule for install, under listpw=always (or with
# verifypw changed), answers every -n query exactly as a user who needs a
# password for everything: "a password is required". The install refuses
# there, and CILOCK_SUDO_NOPROMPT=1 (named in the refusal) skips this check.
# The other way round, a listing can succeed for a command that still needs a
# password to run; the install then fails at sudo after the download, as it
# did before this check.
sudo_without_password() {
  sudo -n true >/dev/null 2>&1 && return 0
  sudo -n -v >/dev/null 2>&1 && return 0
  if [ ! -d "$1" ]; then sudo -n -l mkdir -p "$1" >/dev/null 2>&1 || return 1; fi
  sudo -n -l install -m 0755 "${tmpdir}/cilock" "${1}/cilock" >/dev/null 2>&1 \
    && sudo -n -l ln -sf cilock "${1}/git-remote-pushgate" >/dev/null 2>&1
}

main() {
  require curl "https://curl.se"
  require tar "your package manager"
  require openssl "your package manager; it checks the release signature"

  # A plain assignment carries the command substitution's status, so a `die`
  # inside detect_platform stops the script here under `set -e`.
  platform="$(detect_platform)"
  os="${platform% *}"
  arch="${platform#* }"

  # Fetch the manifest once — it carries both the "latest" pointer and the
  # per-file sha256 used to verify the download.
  manifest="$(curl -fsSL "${DIST_BASE}/dl/manifest.json")" \
    || die "could not fetch ${DIST_BASE}/dl/manifest.json"

  version="$(resolve_version "$manifest")"
  # The version names files and the signer's tag, so it is a tag, nothing else.
  case "$version" in
    v[0-9]*) ;;
    *) die "version '${version}' is not a release tag like v4.6.2";;
  esac
  case "$version" in
    *[!A-Za-z0-9.-]*) die "version '${version}' is not a release tag like v4.6.2";;
  esac
  version_clean="${version#v}"
  bin_dir="$(resolve_bin_dir)"

  tmpdir="$(mktemp -d)"
  # The EXIT trap fires at script scope, after main() returns. tmpdir is a
  # global (POSIX sh has no `local`), so the trap still sees it and removes the
  # staging directory on success as well as on failure. Declared `local`, it
  # was gone by then and every successful install left the directory behind.
  trap 'rm -rf "${tmpdir:-}"' EXIT

  prepare_bin_dir "$bin_dir"

  log "installing cilock ${version} for ${os}/${arch} to ${bin_dir}"

  archive="cilock-${version_clean}-${os}-${arch}.tar.gz"
  # Versioned distribution path on cilock.dev (served from R2; the release
  # publisher only uploads artifacts that passed `cilock verify`). TLS to the
  # origin authenticates the source; SHA256 below covers transfer integrity.
  base="${DIST_BASE}/dl/${version}"

  log "  downloading ${archive} from ${base}"
  curl -fsSL "${base}/${archive}" -o "${tmpdir}/${archive}"

  # Verify against the manifest's per-file sha256 (always published with the
  # manifest). Only fall back to the aggregate checksums-sha256.txt if the
  # manifest doesn't carry the digest — that file isn't present for every
  # version, and hard-requiring it broke installs of versions that are otherwise
  # complete and verifiable.
  want_sha="$(printf '%s' "$manifest" | manifest_sha "$archive")"
  if [ -n "$want_sha" ]; then
    log "  verifying SHA256 against the release manifest"
  else
    log "  verifying SHA256 against checksums-sha256.txt"
    curl -fsSL "${base}/checksums-sha256.txt" -o "${tmpdir}/checksums-sha256.txt" \
      || die "no sha256 for ${archive} in the manifest and ${base}/checksums-sha256.txt is missing"
    want_sha="$(checksums_sha "$archive" <"${tmpdir}/checksums-sha256.txt")"
    [ -n "$want_sha" ] || die "no sha256 for ${archive} in the manifest or in ${base}/checksums-sha256.txt"
  fi
  is_sha256 "$want_sha" \
    || die "checksum verification failed (the published sha256 for ${archive} is not exactly one 64-hex-digit digest)"
  got_sha="$(sha256_file "${tmpdir}/${archive}")" \
    || die "checksum verification failed (could not hash ${archive})"
  [ "$got_sha" = "$want_sha" ] \
    || die "checksum verification failed (${archive}: expected sha256 ${want_sha}, got ${got_sha})"

  # Only the one member: nothing in the archive is trusted yet.
  log "  extracting cilock"
  tar -xzf "${tmpdir}/${archive}" -C "${tmpdir}" cilock

  # The signature over the extracted binary. The manifest and the archive came
  # from one server; the bundle's trust root did not.
  bundle="cilock-${version_clean}-${os}-${arch}.cosign.bundle"
  signed=0
  log "  checking the Sigstore signature in ${bundle}"
  if curl -fsSL "${base}/${bundle}" -o "${tmpdir}/${bundle}"; then
    verify_bundle "${tmpdir}/cilock" "${tmpdir}/${bundle}" "$version" "$tmpdir" cilock
    signed=1
  elif [ "$os" = linux ]; then
    die "no Sigstore bundle at ${base}/${bundle}; refusing to install a binary with no signature"
  else
    log "  signature: no Sigstore bundle for ${os}/${arch}; a Developer ID signature has to stand in"
  fi
  if [ "$os" = darwin ]; then
    claimed=0
    if printf '%s' "$manifest" | grep -qF "\"name\":\"cilock-${version_clean}-${os}-${arch}.sign.att.json\""; then
      claimed=1
    fi
    if apple_signed "${tmpdir}/cilock" "$claimed"; then signed=1; fi
  fi
  [ "$signed" -eq 1 ] \
    || die "cilock ${version} for ${os}/${arch} carries no signature (no Sigstore bundle, no Developer ID); refusing"

  # The version: the release statement, signed by the same workflow, names
  # this binary's digest under this version. Nothing downloaded is ever run.
  statement="cilock-${version_clean}.statement"
  log "  checking the release statement ${statement}"
  curl -fsSL "${base}/${statement}" -o "${tmpdir}/${statement}" \
    || die "no release statement at ${base}/${statement}; it is what binds the version, so this installer refuses. A release published without one (before #25407) installs with its own https://cilock.dev/dl/${version}/install.sh (the canonical copy, never a mirror's)"
  curl -fsSL "${base}/${statement}.cosign.bundle" -o "${tmpdir}/${statement}.cosign.bundle" \
    || die "no Sigstore bundle for the release statement at ${base}/${statement}.cosign.bundle; refusing"
  verify_bundle "${tmpdir}/${statement}" "${tmpdir}/${statement}.cosign.bundle" "$version" "$tmpdir" "$statement"
  check_statement "${tmpdir}/${statement}" "$statement" "$version_clean" "$os" "$arch" "${tmpdir}/cilock"

  log "  installing to ${bin_dir}/cilock"
  if [ "$use_sudo" = 1 ]; then
    log "  ${bin_dir} is not writable by this user; escalating with sudo"
    { { [ -d "$bin_dir" ] || sudo mkdir -p "$bin_dir"; } && sudo install -m 0755 "${tmpdir}/cilock" "${bin_dir}/cilock"; } \
      || die "sudo could not install cilock into ${bin_dir}. Set CILOCK_BIN_DIR to a directory this user can write, such as \$HOME/.local/bin, and run this again."
  else
    install -m 0755 "${tmpdir}/cilock" "${bin_dir}/cilock"
  fi
  # git runs git-remote-pushgate for a pushgate:: push URL (cilock pushgate
  # connect). It is cilock under that name, and it must be a symbolic link:
  # the transport names the file it resolves to as git's credential helper.
  log "  linking ${bin_dir}/git-remote-pushgate -> cilock"
  # Escalate exactly as the install did: prepare_bin_dir set use_sudo only when
  # a sudo exists, so root in a docker build never runs one (#13614).
  if [ "$use_sudo" = 1 ]; then
    sudo ln -sf cilock "${bin_dir}/git-remote-pushgate"
  else
    ln -sf cilock "${bin_dir}/git-remote-pushgate"
  fi

  commit="$(printf '%s' "$manifest" | manifest_commit "$version")"
  if is_commit "$commit"; then
    seed="$commit"
  else
    seed="<full 40-hex commit of ${version}>"
  fi

  log
  log "cilock ${version} installed."
  log "  $ cilock version"
  log
  log "Verify provenance with an INDEPENDENTLY TRUSTED cilock — a DIFFERENT"
  log "binary from the one just installed. 'cilock' on PATH now resolves to"
  log "${bin_dir}/cilock, and a compromised binary verifying itself simply"
  log "reports success. Point TRUSTED_CILOCK at a prior install or a build"
  log "from a second channel (its embedded platform roots need no trust flags):"
  log "  TRUSTED_CILOCK=/path/to/a/cilock/you/already/trust  # not ${bin_dir}/cilock"
  log "  curl -fsSLO ${DIST_BASE}/policy/release-policy.json"
  log "  curl -fsSLO ${base}/cilock-${version_clean}-${os}-${arch}.build.att.json"
  log "  curl -fsSLO ${base}/cilock-${version_clean}-${os}-${arch}.source-git.att.json"
  log "cilock 4.5.0 and later verify source checks from the commit, so the command"
  if is_commit "$commit"; then
    log "seeds ${version}'s full commit, as the release manifest records it:"
  else
    log "seeds the release commit; ${version}'s manifest entry records none, so fill it in:"
  fi
  log "  \"\${TRUSTED_CILOCK}\" verify ${bin_dir}/cilock \\"
  log "    --policy release-policy.json \\"
  log "    --attestations cilock-${version_clean}-${os}-${arch}.build.att.json \\"
  log "    --attestations cilock-${version_clean}-${os}-${arch}.source-git.att.json \\"
  log "    -s sha1:${seed} \\"
  log "    --platform-url \"\""
}

main "$@"
