#!/usr/bin/env bash
# Reproduce the command-run attestor's trace companion: run a REAL traced command
# under cilock with the split threshold at 1 byte, so the process trace moves out
# of the signed collection into a command-run-trace companion, then verify it from
# local files under a policy pinned at command-run/v0.2 that reads the process tree.
#
# command-run is a LIVE attestor: it runs the wrapped command and records what the
# kernel showed of it, so the pids and the order of opened files differ per run and
# the catalog's hermetic harness cannot replay it. What IS stable and is the proof:
#   - the same rule over the process tree gives the same verdict on the inline v0.2
#     form and on the split v0.3 form (deny when the tree opened /etc/hostname,
#     pass when it did not);
#   - the split evidence is refused, not passed, when its companion is missing or
#     is another run's.
#
# Requires: Linux with ptrace (CILOCK_TRACE_MODE=ptrace is used so no eBPF is
# needed), openssl, python3. CILOCK_BIN must be a build FROM THIS TREE.
#
# Usage: CILOCK_BIN=/path/to/cilock ./reproduce.sh
set -uo pipefail
C=${CILOCK_BIN:?set CILOCK_BIN to a cilock built from this tree}
E=$(mktemp -d); cd "$E" || exit 1
fail=0
expect() { # label want got
  if [ "$2" = "$3" ]; then echo "ok    $1 (exit $3)"; else echo "FAIL  $1: want exit $2, got $3"; fail=1; fi
}

openssl ecparam -name prime256v1 -genkey -noout -out ci.sec 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in ci.sec -out ci.key 2>/dev/null
openssl pkey -in ci.key -pubout -out ci.pub
openssl ecparam -name prime256v1 -genkey -noout -out pk.sec 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in pk.sec -out policy.key 2>/dev/null
openssl pkey -in policy.key -pubout -out policy.pub

cat > mk.py <<'PY'
import base64, datetime, hashlib, json, pathlib, sys
rego, out, pin = sys.argv[1:4]
def canon(data):
    lines = [l.strip() for l in data.decode().splitlines()]
    body = "".join(l for l in lines if l and not l.startswith("-----"))
    b64 = base64.b64encode(base64.b64decode(body)).decode()
    wrapped = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN PUBLIC KEY-----\n{wrapped}\n-----END PUBLIC KEY-----\n".encode()
pub = canon(pathlib.Path("ci.pub").read_bytes()); kid = hashlib.sha256(pub).hexdigest()
b = lambda x: base64.b64encode(x).decode()
pol = {"expires": (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
       "publickeys": {kid: {"keyid": kid, "key": b(pub)}},
       "steps": {"build": {"name": "build", "functionaries": [{"type": "publickey", "publickeyid": kid}],
                           "attestations": [{"type": pin, "regopolicies": [{"name": "tree", "module": b(open(rego, "rb").read())}]}]}}}
pathlib.Path(out).write_text(json.dumps(pol, indent=2))
PY

rule() { printf 'package reproduce.tree\ndeny[msg] {\n\tp := input.processes[_]\n\tf := p.openedFiles[_]\n\tinput.paths[f.pathId] == "%s"\n\tmsg := sprintf("process %%v opened %s", [p.processid])\n}\n' "$2" "$2" > "$1.rego"; }
rule bad /etc/hostname
rule good /etc/shadow-never
for pol in bad good; do
  python3 mk.py $pol.rego $pol.json https://aflock.ai/attestations/command-run/v0.2
  "$C" sign --offline -k policy.key -f $pol.json -o $pol.signed.json >/dev/null 2>&1 || { echo "sign failed"; exit 1; }
done

run() { # name threshold
  mkdir -p "w-$1" && ( cd "w-$1" && CILOCK_TRACE_MODE=ptrace "$C" run --step build --trace --capture-mode trace:ptrace \
    -k ../ci.key --offline -a environment --attestor-command-run-trace-split-threshold "$2" -o "../$1.json" \
    -- sh -c 'cat /etc/hostname >/dev/null; echo built > out.bin' >"../$1.log" 2>&1 ) || { echo "run $1 failed"; cat "$1.log"; exit 1; }
}
run inline 0   # control: the trace stays in the collection (command-run/v0.2)
run split 1    # the trace moves to split.json-command-run-command-run-trace.json
verify() { # dir artifact policy attestation...
  local d=$1 art=$2 pol=$3; shift 3; local args=(); for a in "$@"; do args+=(-a "$a"); done
  ( cd "$d" && "$C" verify --offline -p "$OLDPWD/$pol" -k "$OLDPWD/policy.pub" "${args[@]}" -f "$OLDPWD/$art" >/dev/null 2>&1 ); echo $?
}
mkdir -p inline-d split-d lone-d wrong-d
cp inline.json inline-d/; cp split.json split.json-command-run-command-run-trace.json split-d/
cp split.json lone-d/; cp split.json wrong-d/; cp inline.json wrong-d/split.json-command-run-command-run-trace.json

expect "inline, tree opened /etc/hostname: denied"   1 "$(verify inline-d w-inline/out.bin bad.signed.json inline.json)"
expect "inline, rule that never fires: passes"       0 "$(verify inline-d w-inline/out.bin good.signed.json inline.json)"
expect "split,  tree opened /etc/hostname: denied"   1 "$(verify split-d  w-split/out.bin  bad.signed.json split.json)"
expect "split,  rule that never fires: passes"       0 "$(verify split-d  w-split/out.bin  good.signed.json split.json)"
expect "split, companion missing: refused"           1 "$(verify lone-d  w-split/out.bin  good.signed.json split.json)"
expect "split, another run's companion: refused"     1 "$(verify wrong-d w-split/out.bin  good.signed.json split.json)"
echo "evidence in $E"
exit $fail
