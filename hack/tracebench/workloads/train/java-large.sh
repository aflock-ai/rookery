# Same build as java-small, 600 classes with 40 methods each.
setup() {
    mkdir -p origin/src/app
    for i in $(seq 0 599); do
        { printf 'package app;\npublic final class G%d {\n' "$i"
          for j in $(seq 0 39); do printf '  public static int f%d(int x) { return x * %d + %d; }\n' "$j" "$((j + 1))" "$i"; done
          printf '}\n'; } >"origin/src/app/G$i.java"
    done
    git -C origin init -q -b main . && git -C origin add . && git -C origin -c user.name=b -c user.email=b@b commit -qm init
    # One delta-search thread: git's threaded pack-objects names the clone's pack differently in about
    # 1 untraced clone in 30, and a pack name no baseline run agreed on reads as a lost product.
    git -C origin config pack.threads 1
}
run() {
    git clone --quiet "file://$PWD/origin" checkout
    mkdir -p out/classes
    javac -d out/classes $(find checkout -name '*.java' | sort)
    jar --create --date=2000-01-01T00:00:02Z --file out/app.jar -C out/classes .
}
