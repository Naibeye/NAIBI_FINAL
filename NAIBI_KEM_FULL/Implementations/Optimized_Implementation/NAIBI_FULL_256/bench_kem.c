/*
 * bench_kem.c — NAIBI-KEM Self-Assessment Performance Test
 *
 * ICCS/NGCC Guidelines for Self-Assessment of Cryptographic Algorithms
 * Performance on x86 Architecture (June 2026), §3 Self-Assessment Metrics.
 *
 * Reports the full metric set required by §3.1 / §3.4.1 / §3.5:
 *   Functional            : KeyGen->Encaps->Decaps round-trip pass/fail (§3.1)
 *   Performance           : avg clock cycles AND avg execution time (ns) plus
 *                           throughput (ops/s) for KeyGen, Encaps, Decaps (§3.5)
 *   Resource Consumption  : static and peak memory usage, in Bytes (§3.1)
 *   Transmission/Storage  : |pk|, |sk|, |ct|, |ss| in Bytes (§3.4.1)
 *   Environment record    : CPU model + clock frequency, total memory, OS
 *                           distribution + kernel, compiler version, build tool,
 *                           build flags + optimization profile, start/end time
 *                           (§3.5 Assessment Environment Information)
 *
 * Outputs:
 *   - Human-readable table to stdout
 *   - JSON summary to ../../Self_Assessment/<KAT_INSTANCE_SUBDIR>/bench_<ALGORITHM_INSTANCE>.json
 *
 * Build profiles (auto-detected from __AVX2__ so one source serves both):
 *   Reference     : gcc -std=c99 -O2 -Wpedantic -Wall -Wextra            (§3.2.1)
 *   Performance   : gcc -O3 -march=x86-64 -mavx2 -mtune=native -flto ...  (§3.2.2)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <inttypes.h>
#include <errno.h>

#if defined(_WIN32)
#  include <direct.h>
#  include <io.h>
#else
#  include <unistd.h>
#  include <sys/stat.h>
#  include <sys/types.h>
#endif

#include "KEM_AlgorithmInstance.h"
#include "drng.h"

/* § 3.3: no less than 100 measurements */
#define BENCH_WARMUP      10
#define BENCH_ITERATIONS 100

/* JSON written to ../../Self_Assessment/ (relative to the variant directory) */
#define SA_BASE_DIR "../../Self_Assessment"

/* Build profile + flags, auto-selected from the actual compile (§3.2). */
#if defined(__AVX2__)
#  define BENCH_PROFILE     "Performance Optimization Version"
#  define BENCH_ISA         "x86-64+AVX2"
#  define BENCH_BUILD_FLAGS "-std=c99 -O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -Wpedantic -Wall -Wextra"
#  define BENCH_JSON_SUFFIX "_opt"   /* distinct file from the reference run */
#else
#  define BENCH_PROFILE     "Reference Implementation Version"
#  define BENCH_ISA         "x86-64"
#  define BENCH_BUILD_FLAGS "-std=c99 -O2 -Wpedantic -Wall -Wextra"
#  define BENCH_JSON_SUFFIX ""
#endif

#ifndef BENCH_BUILD_TOOL
#  define BENCH_BUILD_TOOL "GNU Make"
#endif

/* DRNG global — KEM_AlgorithmInstance.c declares this extern */
DRNG_ctx drng_algorithm;

/* ------------------------------------------------------------------ */
/* x86 cycle counter (CPUID-serialised rdtsc/rdtscp)                    */

#if defined(__x86_64__) || defined(__i386__)
#  define HAS_RDTSC 1

static uint64_t rdtsc_start(void)
{
    unsigned int lo, hi;
    __asm__ volatile (
        "cpuid\n\t"
        "rdtsc\n\t"
        : "=a"(lo), "=d"(hi)
        : : "%rbx", "%rcx"
    );
    return ((uint64_t)hi << 32) | lo;
}

static uint64_t rdtsc_stop(void)
{
    unsigned int lo, hi;
    __asm__ volatile (
        "rdtscp\n\t"
        "mov %%eax, %0\n\t"
        "mov %%edx, %1\n\t"
        "cpuid\n\t"
        : "=r"(lo), "=r"(hi)
        : : "%rax", "%rbx", "%rcx", "%rdx"
    );
    return ((uint64_t)hi << 32) | lo;
}

#else
#  define HAS_RDTSC 0
static uint64_t rdtsc_start(void) { return 0; }
static uint64_t rdtsc_stop(void)  { return 0; }
#endif

/* ------------------------------------------------------------------ */
static uint64_t wall_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Linux /proc/self/status VmRSS in Bytes (-1 if unavailable). */
static long read_rss_bytes(void)
{
#if defined(__linux__)
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long rss = -1;
    if (!f) return -1;
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "VmRSS: %ld kB", &rss) == 1) break;
    fclose(f);
    return (rss < 0) ? -1 : rss * 1024L;
#else
    return -1;
#endif
}

static void read_cpu_model(char *buf, size_t len)
{
    buf[0] = '\0';
#if defined(__linux__)
    FILE *f = fopen("/proc/cpuinfo", "r");
    char line[256];
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "model name", 10) == 0) {
            char *p = strchr(line, ':');
            if (p) {
                p++;
                while (*p == ' ' || *p == '\t') p++;
                size_t n = strlen(p);
                if (n > 0 && p[n - 1] == '\n') p[n - 1] = '\0';
                strncpy(buf, p, len - 1);
                buf[len - 1] = '\0';
            }
            break;
        }
    }
    fclose(f);
#else
    (void)buf; (void)len;
#endif
}

/* First "cpu MHz" value from /proc/cpuinfo (-1.0 if unavailable). */
static double read_cpu_mhz(void)
{
#if defined(__linux__)
    FILE *f = fopen("/proc/cpuinfo", "r");
    char line[256];
    double mhz = -1.0;
    if (!f) return -1.0;
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "cpu MHz : %lf", &mhz) == 1) break;
    fclose(f);
    return mhz;
#else
    return -1.0;
#endif
}

/* Total physical memory in Bytes from /proc/meminfo (-1 if unavailable). */
static long read_mem_total_bytes(void)
{
#if defined(__linux__)
    FILE *f = fopen("/proc/meminfo", "r");
    char line[256];
    long kb = -1;
    if (!f) return -1;
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "MemTotal: %ld kB", &kb) == 1) break;
    fclose(f);
    return (kb < 0) ? -1 : kb * 1024L;
#else
    return -1;
#endif
}

/* OS PRETTY_NAME from /etc/os-release (empty if unavailable). */
static void read_os_pretty(char *buf, size_t len)
{
    buf[0] = '\0';
#if defined(__linux__)
    FILE *f = fopen("/etc/os-release", "r");
    char line[256];
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "PRETTY_NAME=", 12) == 0) {
            char *p = line + 12;
            if (*p == '"') p++;
            size_t n = strlen(p);
            while (n && (p[n-1] == '\n' || p[n-1] == '"')) p[--n] = '\0';
            strncpy(buf, p, len - 1);
            buf[len - 1] = '\0';
            break;
        }
    }
    fclose(f);
#else
    (void)buf; (void)len;
#endif
}

/* Kernel release from /proc/sys/kernel/osrelease (empty if unavailable). */
static void read_kernel(char *buf, size_t len)
{
    buf[0] = '\0';
#if defined(__linux__)
    FILE *f = fopen("/proc/sys/kernel/osrelease", "r");
    if (!f) return;
    if (fgets(buf, (int)len, f)) {
        size_t n = strlen(buf);
        if (n && buf[n-1] == '\n') buf[n-1] = '\0';
    }
    fclose(f);
#else
    (void)buf; (void)len;
#endif
}

static int make_dir(const char *path)
{
#if defined(_WIN32)
    if (_mkdir(path) == 0) return 0;
    if (errno == EEXIST && _access(path, 0) == 0) return 0;
#else
    if (mkdir(path, 0755) == 0) return 0;
    if (errno == EEXIST && access(path, F_OK) == 0) return 0;
#endif
    return 1;
}

static uint64_t avg_u64(const uint64_t *arr, int n)
{
    uint64_t sum = 0;
    int i;
    for (i = 0; i < n; i++) sum += arr[i];
    return sum / (uint64_t)n;
}

/* Emit a JSON string field, or null when the value is empty. */
static void json_str_or_null(FILE *f, const char *key, const char *val, const char *trail)
{
    if (val && val[0])
        fprintf(f, "    \"%s\": \"%s\"%s\n", key, val, trail);
    else
        fprintf(f, "    \"%s\": null%s\n", key, trail);
}

/* ------------------------------------------------------------------ */
static void write_json(
    unsigned long long pk_len, unsigned long long sk_len,
    unsigned long long ct_len, unsigned long long ss_len,
    uint64_t keygen_avg, double keygen_ns, double keygen_ops,
    uint64_t enc_avg,    double enc_ns,    double enc_ops,
    uint64_t dec_avg,    double dec_ns,    double dec_ops,
    long static_mem_bytes, long peak_mem_bytes,
    const char *cpu_model, double cpu_mhz, long mem_total_bytes,
    const char *os_name, const char *kernel,
    const char *start_str, const char *end_str, int func_pass)
{
    char sa_subdir[512];
    char json_path[640];
    FILE *f;

    snprintf(sa_subdir, sizeof(sa_subdir), "%s/%s", SA_BASE_DIR, KAT_INSTANCE_SUBDIR);
    snprintf(json_path,  sizeof(json_path),
             "%s/bench_%s%s.json", sa_subdir, ALGORITHM_INSTANCE, BENCH_JSON_SUFFIX);

    if (make_dir(SA_BASE_DIR) || make_dir(sa_subdir)) {
        fprintf(stderr, "WARNING: Cannot create Self_Assessment directory — JSON skipped.\n");
        return;
    }
    f = fopen(json_path, "w");
    if (!f) {
        fprintf(stderr, "WARNING: Cannot open %s for writing.\n", json_path);
        return;
    }

    fprintf(f, "{\n");
    fprintf(f, "  \"algorithm_instance\": \"%s\",\n",  ALGORITHM_INSTANCE);
    fprintf(f, "  \"subdir\": \"%s\",\n",               KAT_INSTANCE_SUBDIR);
    fprintf(f, "  \"primitive\": \"KEM\",\n");
    fprintf(f, "  \"test_start\": \"%s\",\n",           start_str);
    fprintf(f, "  \"test_end\": \"%s\",\n",             end_str);
    fprintf(f, "  \"iterations\": %d,\n",               BENCH_ITERATIONS);
    fprintf(f, "  \"warmup\": %d,\n",                   BENCH_WARMUP);

    fprintf(f, "  \"environment\": {\n");
    json_str_or_null(f, "cpu_model", cpu_model, ",");
    if (cpu_mhz > 0)
        fprintf(f, "    \"cpu_mhz\": %.2f,\n", cpu_mhz);
    else
        fprintf(f, "    \"cpu_mhz\": null,\n");
    if (mem_total_bytes >= 0)
        fprintf(f, "    \"mem_total_bytes\": %ld,\n", mem_total_bytes);
    else
        fprintf(f, "    \"mem_total_bytes\": null,\n");
    json_str_or_null(f, "os", os_name, ",");
    json_str_or_null(f, "kernel", kernel, ",");
    fprintf(f, "    \"compiler\": \"gcc %s\",\n",        __VERSION__);
    fprintf(f, "    \"build_tool\": \"%s\",\n",          BENCH_BUILD_TOOL);
    fprintf(f, "    \"build_flags\": \"%s\",\n",         BENCH_BUILD_FLAGS);
    fprintf(f, "    \"optimization_profile\": \"%s\",\n", BENCH_PROFILE);
    fprintf(f, "    \"instruction_set\": \"%s\",\n",     BENCH_ISA);
    fprintf(f, "    \"cycle_counter\": \"%s\"\n",        HAS_RDTSC ? "rdtsc/rdtscp" : "none");
    fprintf(f, "  },\n");

    fprintf(f, "  \"data_sizes_bytes\": {\n");
    fprintf(f, "    \"pk\": %llu,\n",  pk_len);
    fprintf(f, "    \"sk\": %llu,\n",  sk_len);
    fprintf(f, "    \"ct\": %llu,\n",  ct_len);
    fprintf(f, "    \"ss\": %llu\n",   ss_len);
    fprintf(f, "  },\n");

    fprintf(f, "  \"performance\": {\n");
    fprintf(f, "    \"keygen\": { \"avg_cycles\": %" PRIu64 ", \"avg_ns\": %.1f, \"throughput_ops_per_s\": %.2f },\n",
            keygen_avg, keygen_ns, keygen_ops);
    fprintf(f, "    \"encaps\": { \"avg_cycles\": %" PRIu64 ", \"avg_ns\": %.1f, \"throughput_ops_per_s\": %.2f },\n",
            enc_avg, enc_ns, enc_ops);
    fprintf(f, "    \"decaps\": { \"avg_cycles\": %" PRIu64 ", \"avg_ns\": %.1f, \"throughput_ops_per_s\": %.2f }\n",
            dec_avg, dec_ns, dec_ops);
    fprintf(f, "  },\n");

    fprintf(f, "  \"resource_consumption\": {\n");
    if (static_mem_bytes >= 0)
        fprintf(f, "    \"static_mem_bytes\": %ld,\n", static_mem_bytes);
    else
        fprintf(f, "    \"static_mem_bytes\": null,\n");
    if (peak_mem_bytes >= 0)
        fprintf(f, "    \"peak_mem_bytes\": %ld\n", peak_mem_bytes);
    else
        fprintf(f, "    \"peak_mem_bytes\": null\n");
    fprintf(f, "  },\n");

    fprintf(f, "  \"functional\": {\n");
    fprintf(f, "    \"round_trip_pass\": %s\n",  func_pass ? "true" : "false");
    fprintf(f, "  }\n");
    fprintf(f, "}\n");

    fclose(f);
    printf("  JSON   : %s\n", json_path);
}

/* ================================================================== */
int main(void)
{
    unsigned long long pk_len, sk_len, ss_len, ct_len;
    unsigned char *pk, *sk, *ss, *ss1, *ct;
    unsigned char seed[64];
    uint64_t keygen_cyc[BENCH_ITERATIONS];
    uint64_t enc_cyc[BENCH_ITERATIONS];
    uint64_t dec_cyc[BENCH_ITERATIONS];
    uint64_t keygen_avg, enc_avg, dec_avg;
    double keygen_ns, enc_ns, dec_ns;
    double keygen_ops, enc_ops, dec_ops;
    uint64_t t0, t1, c0, c1;
    char cpu_model[256], os_name[256], kernel[128];
    char start_str[32], end_str[32];
    double cpu_mhz;
    long mem_total_bytes, static_mem_bytes, peak_mem_bytes;
    time_t now;
    int i, rtn, func_pass;

    /* Environment record (§3.5) */
    read_cpu_model(cpu_model, sizeof(cpu_model));
    read_os_pretty(os_name, sizeof(os_name));
    read_kernel(kernel, sizeof(kernel));
    cpu_mhz = read_cpu_mhz();
    mem_total_bytes = read_mem_total_bytes();
    static_mem_bytes = read_rss_bytes();   /* baseline before any allocation */

    now = time(NULL);
    strftime(start_str, sizeof(start_str), "%Y-%m-%dT%H:%M:%S", localtime(&now));

    pk_len = kem_get_pk_len_bytes();
    sk_len = kem_get_sk_len_bytes();
    ss_len = kem_get_ss_len_bytes();
    ct_len = kem_get_ct_len_bytes();

    pk  = (unsigned char *)calloc(pk_len, 1);
    sk  = (unsigned char *)calloc(sk_len, 1);
    ss  = (unsigned char *)calloc(ss_len, 1);
    ss1 = (unsigned char *)calloc(ss_len, 1);
    ct  = (unsigned char *)calloc(ct_len, 1);
    if (!pk || !sk || !ss || !ss1 || !ct) {
        fprintf(stderr, "ERROR: memory allocation failed\n");
        return 1;
    }

    /* Fixed seed for reproducibility (§3.4) */
    memset(seed, 0xAB, sizeof(seed));

    printf("=================================================================\n");
    printf("NAIBI-KEM Self-Assessment Performance Test\n");
    printf("Algorithm : %s\n", ALGORITHM_INSTANCE);
    printf("Per ICCS/NGCC Guidelines for Self-Assessment (June 2026) §3.3\n");
    printf("=================================================================\n");
    printf("  Start     : %s\n", start_str);
    if (cpu_model[0]) printf("  CPU       : %s", cpu_model);
    if (cpu_mhz > 0)  printf("  @ %.0f MHz", cpu_mhz);
    if (cpu_model[0]) printf("\n");
    if (os_name[0])   printf("  OS        : %s (kernel %s)\n", os_name, kernel);
    printf("  Compiler  : gcc %s\n", __VERSION__);
    printf("  Profile   : %s\n", BENCH_PROFILE);
    printf("  Build     : %s\n", BENCH_BUILD_FLAGS);
    printf("  Cycles    : %s\n", HAS_RDTSC ? "rdtsc/rdtscp (CPUID-serialised)" : "N/A");
    printf("  Iterations: %d warmup + %d measured\n\n",
           BENCH_WARMUP, BENCH_ITERATIONS);

    /* ---- KeyGen ---- */
    for (i = 0; i < BENCH_WARMUP; i++) {
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        kem_keygen(pk, &pk_len, sk, &sk_len);
    }
    t0 = wall_ns();
    for (i = 0; i < BENCH_ITERATIONS; i++) {
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        c0 = rdtsc_start();
        rtn = kem_keygen(pk, &pk_len, sk, &sk_len);
        c1 = rdtsc_stop();
        if (rtn) { fprintf(stderr, "ERROR: kem_keygen failed (i=%d)\n", i); return 1; }
        keygen_cyc[i] = c1 - c0;
    }
    t1 = wall_ns();
    keygen_avg = avg_u64(keygen_cyc, BENCH_ITERATIONS);
    keygen_ns  = (double)(t1 - t0) / BENCH_ITERATIONS;
    keygen_ops = 1e9 / keygen_ns;

    /* ---- Encaps ---- */
    for (i = 0; i < BENCH_WARMUP; i++)
        kem_enc(pk, pk_len, ss, &ss_len, ct, &ct_len);
    t0 = wall_ns();
    for (i = 0; i < BENCH_ITERATIONS; i++) {
        c0 = rdtsc_start();
        rtn = kem_enc(pk, pk_len, ss, &ss_len, ct, &ct_len);
        c1 = rdtsc_stop();
        if (rtn) { fprintf(stderr, "ERROR: kem_enc failed (i=%d)\n", i); return 1; }
        enc_cyc[i] = c1 - c0;
    }
    t1 = wall_ns();
    enc_avg = avg_u64(enc_cyc, BENCH_ITERATIONS);
    enc_ns  = (double)(t1 - t0) / BENCH_ITERATIONS;
    enc_ops = 1e9 / enc_ns;

    /* ---- Decaps ---- */
    for (i = 0; i < BENCH_WARMUP; i++)
        kem_dec(sk, sk_len, ct, ct_len, ss1, &ss_len);
    t0 = wall_ns();
    for (i = 0; i < BENCH_ITERATIONS; i++) {
        c0 = rdtsc_start();
        rtn = kem_dec(sk, sk_len, ct, ct_len, ss1, &ss_len);
        c1 = rdtsc_stop();
        if (rtn) { fprintf(stderr, "ERROR: kem_dec failed (i=%d)\n", i); return 1; }
        dec_cyc[i] = c1 - c0;
    }
    t1 = wall_ns();
    dec_avg = avg_u64(dec_cyc, BENCH_ITERATIONS);
    dec_ns  = (double)(t1 - t0) / BENCH_ITERATIONS;
    dec_ops = 1e9 / dec_ns;

    func_pass = (memcmp(ss, ss1, ss_len) == 0);
    if (!func_pass)
        fprintf(stderr, "WARNING: Shared secrets do not match!\n");

    peak_mem_bytes = read_rss_bytes();
    now = time(NULL);
    strftime(end_str, sizeof(end_str), "%Y-%m-%dT%H:%M:%S", localtime(&now));

    /* ---- Results ---- */
    printf("--- Transmission and Storage Overhead (Bytes) ---\n");
    printf("  pk  : %llu\n  sk  : %llu\n  ct  : %llu\n  ss  : %llu\n\n",
           pk_len, sk_len, ct_len, ss_len);

    printf("--- Performance (%d iterations) ---\n", BENCH_ITERATIONS);
    if (HAS_RDTSC) {
        printf("  %-8s  %12" PRIu64 " cyc   %12.1f ns   %10.2f ops/s\n", "KeyGen", keygen_avg, keygen_ns, keygen_ops);
        printf("  %-8s  %12" PRIu64 " cyc   %12.1f ns   %10.2f ops/s\n", "Encaps", enc_avg, enc_ns, enc_ops);
        printf("  %-8s  %12" PRIu64 " cyc   %12.1f ns   %10.2f ops/s\n", "Decaps", dec_avg, dec_ns, dec_ops);
    } else {
        printf("  %-8s  %12.1f ns   %10.2f ops/s\n", "KeyGen", keygen_ns, keygen_ops);
        printf("  %-8s  %12.1f ns   %10.2f ops/s\n", "Encaps", enc_ns, enc_ops);
        printf("  %-8s  %12.1f ns   %10.2f ops/s\n", "Decaps", dec_ns, dec_ops);
    }
    printf("\n");

    printf("--- Resource Consumption (Bytes) ---\n");
    if (static_mem_bytes >= 0) printf("  Static (before alloc): %ld\n", static_mem_bytes);
    else                       printf("  Static               : N/A\n");
    if (peak_mem_bytes >= 0)   printf("  Peak   (after bench) : %ld\n", peak_mem_bytes);
    else                       printf("  Peak                 : N/A\n");
    printf("\n");

    printf("--- Functional Correctness ---\n");
    printf("  KeyGen -> Encaps -> Decaps round-trip: %s\n\n",
           func_pass ? "PASS" : "FAIL");

    write_json(pk_len, sk_len, ct_len, ss_len,
               keygen_avg, keygen_ns, keygen_ops,
               enc_avg,    enc_ns,    enc_ops,
               dec_avg,    dec_ns,    dec_ops,
               static_mem_bytes, peak_mem_bytes,
               cpu_model, cpu_mhz, mem_total_bytes,
               os_name, kernel, start_str, end_str, func_pass);

    free(pk); free(sk); free(ss); free(ss1); free(ct);
    return func_pass ? 0 : 1;
}
