#!/usr/bin/env bash
# Differential test for cilock/wasm/verify: native `cilock verify --offline`,
# the native build of verifyCore, and the js/wasm build (under node) must agree
# on four cases. Needs go, node, openssl, git and python3. Builds everything
# from this tree, so it tests the code beside it, not a release.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
B="$WORK/bin"; mkdir -p "$B" "$WORK/s"

cd "$ROOT/cilock"
go build -trimpath -gcflags=all=-dwarf=false -o "$B/cilock" ./cmd/cilock
go build -trimpath -gcflags=all=-dwarf=false -o "$B/vcore" ./wasm/verify
GOOS=js GOARCH=wasm go build -trimpath -gcflags=all=-dwarf=false -ldflags='-s -w' -o "$B/verify.wasm" ./wasm/verify
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$B/"
echo "verify.wasm: $(wc -c < "$B/verify.wasm") bytes raw, $(gzip -9 -c "$B/verify.wasm" | wc -c) gzip"

cd "$WORK"
for k in 1 2; do
	openssl ecparam -name prime256v1 -genkey -noout -out "k$k.pem" 2>/dev/null
	openssl ec -in "k$k.pem" -pubout -out "p$k.pem" 2>/dev/null
done
KEYID="$("$B/cilock" keyid show p1.pem 2>/dev/null | awk 'NR==1{print $1}')"

# The try sandbox's hygiene policy: command-run exits 0, the secret scan is
# clean, a git attestation is present. Signed by k1, trusting only k1.
python3 -I - "$KEYID" p1.pem > policy.json <<'PY'
import base64, json, sys
k = sys.argv[1]; pub = base64.b64encode(open(sys.argv[2], 'rb').read()).decode()
mod = lambda m: base64.b64encode(m.encode()).decode()
exit0 = 'package commandrun\n\ndeny[msg] {\n  input.exitcode != 0\n  msg := "the check did not exit 0"\n}\n'
clean = 'package secretscan\n\ndeny[msg] {\n  count(input.findings) > 0\n  msg := "the secret scan recorded findings"\n}\n'
print(json.dumps({
    'expires': '2030-01-01T00:00:00Z',
    'publickeys': {k: {'keyid': k, 'key': pub}},
    'steps': {'hygiene': {
        'name': 'hygiene',
        'functionaries': [{'type': 'publickey', 'publickeyid': k}],
        'attestations': [
            {'type': 'https://aflock.ai/attestations/command-run/v0.2', 'regopolicies': [{'name': 'exit0', 'module': mod(exit0)}]},
            {'type': 'https://aflock.ai/attestations/secretscan/v0.1', 'regopolicies': [{'name': 'clean', 'module': mod(clean)}]},
            {'type': 'https://aflock.ai/attestations/git/v0.1', 'regopolicies': []},
        ],
    }},
}))
PY
"$B/cilock" sign --signer-file-key-path k1.pem --infile policy.json --outfile policy.signed.json >/dev/null 2>&1

g() { git -C "$WORK/s" -c user.name=demo -c user.email=demo@example.invalid -c commit.gpgsign=false "$@"; }
att() {
	( cd "$WORK/s" && "$B/cilock" run --offline --enable-archivista=false --signer-file-key-path "$WORK/$1" --step hygiene \
		-o "$WORK/$2" -a git -a secretscan --attestor-secretscan-scope=tree -- sh check.sh >"$WORK/$2.log" 2>&1 ) || true
}
g init -q -b main
printf '#!/bin/sh\necho "1 check passed"\n' > s/check.sh
g add -A; g commit -qm clean; C1="$(g rev-parse HEAD)"
att k1.pem pass.att
att k2.pem k2.att
printf 'aws_access_key_id = AKIAQ7R2X4L6M3N5W2T7\n' > s/config.ini
g add -A; g commit -qm dirty; C2="$(g rev-parse HEAD)"
att k1.pem scan.att

printf '%-8s %-7s %-5s %-5s %s\n' case cilock core wasm want
fails=0
for c in "pass pass.att $C1 0" "scan scan.att $C2 1" "signer k2.att $C1 1" "commit pass.att $C2 1"; do
	set -- $c
	"$B/cilock" verify --offline -p policy.signed.json -k p1.pem -a "$2" -s "sha1:$3" >"cli-$1.log" 2>&1 && a=0 || a=1
	"$B/vcore" policy.signed.json p1.pem "$3" "$2" >"core-$1.json" 2>&1 && b=0 || b=1
	node "$ROOT/cilock/wasm/verify/run.cjs" "$B" policy.signed.json p1.pem "$3" "$2" >"wasm-$1.json" 2>"wasm-$1.err" && w=0 || w=1
	printf '%-8s %-7s %-5s %-5s %s\n' "$1" "$a" "$b" "$w" "$4"
	[ "$a" = "$4" ] && [ "$b" = "$4" ] && [ "$w" = "$4" ] || fails=$((fails + 1))
done
if [ "$fails" = 0 ]; then echo "RESULT: PASS (all three agree on 4 cases)"; exit 0; fi
echo "RESULT: FAIL ($fails case(s) disagree)"; exit 1
