CC           = gcc
# § 3.2.2 Performance Optimization Version build flags
CFLAGS       = -std=c99 -O3 -march=x86-64 -mavx2 -mtune=native \
               -flto -fomit-frame-pointer -Wall -Wextra -Wpedantic
# bench_kex.c uses rdtsc inline asm + POSIX clock — omit -Wpedantic for it
CFLAGS_BENCH = -std=c99 -O3 -march=x86-64 -mavx2 -mtune=native \
               -flto -fomit-frame-pointer -Wall -Wextra \
               -D_POSIX_C_SOURCE=199309L
COMMON       = KEX_AlgorithmInstance.c drng.c auxfunc.c

.PHONY: all test kat bench clean

all: naibikex_test kat_kex bench_kex

naibikex_test: naibikex_test.c $(COMMON)
	$(CC) $(CFLAGS) -o $@ $^

kat_kex: KAT_KEX.c $(COMMON)
	$(CC) $(CFLAGS) -o $@ $^

bench_kex: bench_kex.c $(COMMON)
	$(CC) $(CFLAGS_BENCH) -o $@ $^

test: naibikex_test
	./naibikex_test

kat: kat_kex
	./kat_kex

bench: bench_kex
	./bench_kex

clean:
	rm -f naibikex_test kat_kex bench_kex
	rm -rf output
