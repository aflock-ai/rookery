# Clone a 2-class Java repo, compile, package a jar (the Jenkins demo build).
setup() {
    mkdir -p origin/src/app
    for c in Main Version; do
        printf 'package app;\npublic class %s { public static void main(String[] a) { System.out.println("%s"); } }\n' "$c" "$c" >"origin/src/app/$c.java"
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
