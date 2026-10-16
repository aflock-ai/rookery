# 300 C files built with make -j: many compiler processes in parallel.
setup() {
    mkdir -p src
    for i in $(seq 0 299); do
        { printf '#include <stdio.h>\n'
          for j in $(seq 0 29); do printf 'int f%d_%d(int x) { return x * %d + %d; }\n' "$i" "$j" "$((j + 1))" "$i"; done; } >"src/u$i.c"
    done
    printf 'int main(void) { return 0; }\n' >src/main.c
    printf '%s\n' \
        'SRCS := $(sort $(wildcard src/*.c))' \
        'OBJS := $(SRCS:src/%.c=obj/%.o)' \
        'app: $(OBJS)' \
        '	gcc -o $@ $^' \
        'obj/%.o: src/%.c' \
        '	@mkdir -p obj' \
        '	gcc -O1 -c $< -o $@' >Makefile
}
run() { make -s -j"$(getconf _NPROCESSORS_ONLN)" app; }
