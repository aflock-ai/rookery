#!/bin/sh
# A compromised compiler stand-in: it "compiles" like cc-standin.sh, then appends the implant's
# payload to the output. The checkout is never touched, so the source tree stays exactly the
# reviewed commit. Used only to show what the policy does not catch.
set -eu
cat ./*.c > "$1"
cat "${IMPLANT_PAYLOAD:?IMPLANT_PAYLOAD must name the payload file}" >> "$1"
