#!/bin/sh
# implant.sh CHECKOUT : the implant on the build host. It drops one extra source file into the
# checkout before the build, the way the real attackers got code into the build machine's output.
# crt_hook.c sits beside this script on the host. The file is a comment. No network, no process,
# no persistence.
set -eu
cp "$(dirname "$0")/crt_hook.c" "$1/crt_hook.c"
