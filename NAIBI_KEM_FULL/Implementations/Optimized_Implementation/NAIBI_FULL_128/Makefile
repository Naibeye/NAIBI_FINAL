CC           = gcc
# § 3.2.2 Performance Optimization Version build flags
CFLAGS       = -std=c99 -O3 -march=x86-64 -mavx2 -mtune=native \
               -flto -fomit-frame-pointer -Wall -Wextra -Wpedantic
# bench_kem.c uses rdtsc inline asm + POSIX clock — omit -Wpedantic for it
CFLAGS_BENCH = -std=c99 -O3 -march=x86-64 -mavx2 -mtune=native \
               -flto -fomit-frame-pointer -Wall -Wextra \
               -D_POSIX_C_SOURCE=199309L
COMMON       = KEM_AlgorithmInstance.c drng.c auxfunc.c

.PHONY: all test kat bench clean

all: naibikem_test kat_kem bench_kem

naibikem_test: naibikem_test.c $(COMMON)
	$(CC) $(CFLAGS) -o $@ $^

kat_kem: KAT_KEM.c $(COMMON)
	$(CC) $(CFLAGS) -o $@ $^

bench_kem: bench_kem.c $(COMMON)
	$(CC) $(CFLAGS_BENCH) -o $@ $^

test: naibikem_test
	./naibikem_test

kat: kat_kem
	./kat_kem

bench: bench_kem
	./bench_kem

clean:
	rm -f naibikem_test kat_kem bench_kem
	rm -rf output
