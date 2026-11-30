#!/bin/sh
# The build host's compiler stand-in: "compile" every .c file in the checkout by concatenating them.
set -eu
cat ./*.c > "$1"
