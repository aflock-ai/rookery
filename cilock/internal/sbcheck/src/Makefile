# cilock-sbcheck: the node's Seatbelt reader (macos-es-observer.md sections
# 13.2 to 13.4). It is never signed with an identity: clang's linker signs it
# ad hoc, then `codesign -s -` re-signs it ad hoc with the hardened runtime
# (no identity, no keychain: the "-" identity is ad hoc). cilock embeds the
# built bytes (../cilock-sbcheck) and admits the process only by its cdhash,
# pinned in ../sbcheck.go, with CS_VALID and CS_RUNTIME set on the live pid.
#
#   make test    build and run test.c against the build (no root, no keychain)
#   make blob    rebuild ../cilock-sbcheck; only on the toolchain.pin toolchain
#
# -Wl,-S drops the debug map. Without it ld64 records the path of the
# temporary object clang compiled into, which is random, so two builds of the
# same source differ and the committed blob could never be reproduced.
# Measured: with it, builds in different directories are byte-identical on
# one toolchain, and the ad hoc runtime signature is deterministic too. Across
# Xcode versions they still differ, hence toolchain.pin.
#
# codesign is part of macOS, not of the pinned Command Line Tools, so its
# defaults are spelled out. codesign-135.40.5 (macOS 27.2) hashes 16 KiB
# pages and reserves no spare signature space; codesign-75 (macOS 15) and
# earlier hashed 4 KiB pages and reserved 18000 bytes past the SuperBlob.
# Both are inside the signed bytes (the CodeDirectory's page hashes, and the
# __LINKEDIT and LC_CODE_SIGNATURE sizes in page 0), so either default moves
# the cdhash. Measured: with --pagesize 4096 --signature-size 18000 both
# versions sign the same ld output to the committed blob, byte for byte.

OUT    ?= build
BIN    := $(OUT)/cilock-sbcheck
CFLAGS := -O2 -Wall -Wextra -Werror -mmacosx-version-min=14.0 -Wl,-S

.PHONY: all test blob clean

all: $(BIN)

$(BIN): sbcheck.c
	mkdir -p $(OUT)
	clang $(CFLAGS) -o $@ sbcheck.c
	codesign -s - -o runtime --force --pagesize 4096 --signature-size 18000 $@

test: $(BIN) test.c
	clang -O2 -Wall -Wextra -Werror -o $(OUT)/test test.c
	$(OUT)/test $(BIN)

blob: $(BIN)
	cp $(BIN) ../cilock-sbcheck

clean:
	rm -rf $(OUT)
