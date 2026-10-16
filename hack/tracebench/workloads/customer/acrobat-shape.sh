# platform: linux
# The shape of a large desktop C++ product build, modeled on what Acrobat for Mac's shipped binaries show
# (adobe-support research, 2026-10-13): several repositories checked out side by side, about 30 shared
# frameworks and 24 plugins, small helper programs, a large prebuilt third-party blob (CEF is 325 MB),
# an embedded Python, ICU data, generated headers, a universal (two-architecture) compile, then
# lipo, strip and per-binary signing. Linux and g++ stand in for macOS and clang: the second
# architecture is -march=x86-64-v3, lipo is cat, codesign is sha256sum. It reproduces the process count
# and the file-open pattern, not Objective-C++ or the macOS toolchain.
setup() {
    python3 - <<'PY'
import os, random

random.seed(7)
def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)

# Shared project headers: every translation unit includes a slice of them, as real C++ does.
for h in range(60):
    write(f"repos/common/include/common_{h}.h",
          f"#pragma once\n#include <string>\nnamespace common{h} {{\n"
          + "".join(f"inline int k{h}_{i}(int x) {{ return x * {i + 1} + {h}; }}\n" for i in range(25))
          + f"struct Obj{h} {{ std::string name; int v; int get() const {{ return v + {h}; }} }};\n}}\n")

# component name -> (repo dir, translation units, kind, dependencies)
comps = {"Common": ("repos/common", 40, "lib", []), "PDFL": ("repos/pdfl", 60, "lib", ["Common"])}
fws = [f"F{i}" for i in range(30)]
for f in fws:
    comps[f] = (f"repos/acrobat/frameworks/{f}", 6, "lib", ["Common"])
comps["Acrobat"] = ("repos/acrobat/Acrobat", 160, "lib", ["Common", "PDFL"] + fws)
for p in range(24):
    comps[f"P{p}"] = (f"repos/acrobat/plugins/P{p}", 4, "plugin", ["Common", "Acrobat"])
for x in range(11):
    comps[f"Helper{x}"] = (f"repos/acrobat/helpers/Helper{x}", 1, "exe", ["Common"])

for name, (d, n, kind, deps) in comps.items():
    write(f"{d}/include/{name}.h", f"#pragma once\nint {name}_api(int x);\n")
    for t in range(n):
        hs = sorted(random.sample(range(60), 20))
        inc = "".join(f'#include "common_{h}.h"\n' for h in hs)
        inc += "".join(f'#include "{x}.h"\n' for x in [name] + deps)
        body = "".join(f"int {name}_t{t}_f{j}(int x) {{ return common{hs[j % 20]}::k{hs[j % 20]}_{j % 25}(x) + RES_{(t + j) % 400}; }}\n"
                       for j in range(30))
        if t == 0:
            calls = " + ".join(f"{x}_api(x)" for x in deps) or "0"
            body += f"int {name}_api(int x) {{ return x + {calls}; }}\n"
            if kind == "exe":
                body += f"int main() {{ return {name}_api(1) == 0; }}\n"
        write(f"{d}/src/{name}_{t}.cpp",
              "#include <vector>\n#include <map>\n#include <memory>\n#include <algorithm>\n"
              f'#include "resids.h"\n{inc}{body}')

with open("components.mk", "w") as f:
    for name, (d, n, kind, deps) in comps.items():
        out = {"lib": f"lib{name}.so", "plugin": f"{name}.acroplugin", "exe": name}[kind]
        f.write(f"COMPS += {name}\nSRC_{name} := {d}/src\nINC_{name} := {' '.join(f'-I{comps[x][0]}/include' for x in [name] + deps)}\n"
                f"OUT_{name} := {out}\nKIND_{name} := {kind}\nDEPS_{name} := {' '.join(deps)}\n")

# Code generation step: a resource-id header the build regenerates, as large products do.
write("repos/acrobat/codegen/gen.py",
      "print('#pragma once')\nfor i in range(400):\n    print(f'#define RES_{i} {i * 3}')\n")

# Embedded Python: a module tree the build byte-compiles into the bundle.
for m in range(400):
    write(f"repos/imports/python/acropy/pkg{m // 40}/mod{m}.py",
          "".join(f"def f{j}(x):\n    return x * {j} + {m}\n\n" for j in range(40)))
PY
    # Prebuilt third-party blobs: a CEF-sized framework (325 MiB) and ICU data, copied into the bundle as is.
    mkdir -p repos/imports/cef repos/imports/icu
    head -c 340787200 /dev/urandom >repos/imports/cef/ChromiumEmbedded
    head -c 31457280 /dev/urandom >repos/imports/icu/icudt71l.dat
    cat >Makefile <<'MK'
include components.mk
.SECONDARY:
ARCHES := x86_64 x86_64_v3
MARCH_x86_64 := -march=x86-64
MARCH_x86_64_v3 := -march=x86-64-v3
CXXFLAGS := -O1 -fPIC -std=c++17 -Irepos/common/include -Ibuild/gen
LDKIND_lib := -shared
LDKIND_plugin := -shared
LDKIND_exe :=
APP := Acrobat.app/Contents

build/gen/resids.h: repos/acrobat/codegen/gen.py
	@mkdir -p $(@D)
	python3 $< >$@

define compile
build/$(1)/obj/$(2)/%.o: $(SRC_$(2))/%.cpp build/gen/resids.h
	@mkdir -p $$(@D)
	g++ $(CXXFLAGS) $(INC_$(2)) $(MARCH_$(1)) -c $$< -o $$@
build/$(1)/bin/$(OUT_$(2)): $(patsubst $(SRC_$(2))/%.cpp,build/$(1)/obj/$(2)/%.o,$(wildcard $(SRC_$(2))/*.cpp)) $(foreach d,$(DEPS_$(2)),build/$(1)/bin/$(OUT_$(d)))
	@mkdir -p $$(@D)
	g++ $(MARCH_$(1)) $(LDKIND_$(KIND_$(2))) -o $$@ $$(filter %.o,$$^) $(foreach d,$(DEPS_$(2)),build/$(1)/bin/$(OUT_$(d)))
	strip --strip-unneeded $$@
endef
$(foreach a,$(ARCHES),$(foreach c,$(COMPS),$(eval $(call compile,$(a),$(c)))))

# lipo stand-in: one fat file per binary from the two architecture slices.
build/fat/%: $(foreach a,$(ARCHES),build/$(a)/bin/%)
	@mkdir -p $(@D)
	cat $^ >$@
# codesign stand-in: one signing process per binary.
build/sig/%.sig: build/fat/%
	@mkdir -p $(@D)
	sha256sum $< >$@

BINS := $(foreach c,$(COMPS),$(OUT_$(c)))
app: $(BINS:%=build/sig/%.sig)
	mkdir -p $(APP)/Frameworks $(APP)/PlugIns $(APP)/Helpers $(APP)/Resources/python $(APP)/_CodeSignature
	cp build/fat/*.so $(APP)/Frameworks/
	cp build/fat/*.acroplugin $(APP)/PlugIns/
	cp $(foreach c,$(COMPS),$(if $(filter exe,$(KIND_$(c))),build/fat/$(OUT_$(c)))) $(APP)/Helpers/
	cp repos/imports/cef/ChromiumEmbedded $(APP)/Frameworks/
	cp repos/imports/icu/icudt71l.dat $(APP)/Resources/
	cp -r repos/imports/python/acropy $(APP)/Resources/python/
	python3 -m compileall -q -j0 $(APP)/Resources/python
	cat build/sig/*.sig >$(APP)/_CodeSignature/CodeResources
MK
}
run() { make -s -j"$(getconf _NPROCESSORS_ONLN)" app; }
