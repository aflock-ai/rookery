# 40 C++ compiles of one acrobat-shape-like translation unit, one after another (no parallelism). Paired
# with acrobat-shape it separates per-process tracing cost (shows here too) from contention that only
# appears when 16 compilers run at once (shows only in acrobat-shape).
setup() {
    python3 - <<'PY'
import os
os.makedirs("inc", exist_ok=True)
for h in range(20):
    with open(f"inc/h{h}.h", "w") as f:
        f.write(f"#pragma once\n#include <string>\nnamespace n{h} {{\n"
                + "".join(f"inline int k{i}(int x) {{ return x * {i + 1} + {h}; }}\n" for i in range(25)) + "}\n")
with open("tu.cpp", "w") as f:
    f.write("#include <vector>\n#include <map>\n#include <memory>\n#include <algorithm>\n"
            + "".join(f'#include "h{h}.h"\n' for h in range(20))
            + "".join(f"int f{j}(int x) {{ return n{j % 20}::k{j % 25}(x); }}\n" for j in range(30)))
PY
}
run() { mkdir -p obj; for i in $(seq 1 40); do g++ -O1 -fPIC -std=c++17 -Iinc -c tu.cpp -o "obj/tu$i.o"; done; }
