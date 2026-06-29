/*
 * bench_kex.c — NAIBI-KEX Self-Assessment Performance Test
 *
 * ICCS/NGCC Guidelines for Self-Assessment of Cryptographic Algorithms
 * Performance on x86 Architecture (June 2026), §3 Self-Assessment Metrics.
 *
 * Reports the full metric set required by §3.1 / §3.4.1 / §3.5:
 *   Functional            : full exchange ss_A == ss_B pass/fail (§3.1)
 *   Performance           : avg clock cycles AND avg execution time (ns) plus
 *                           throughput (ops/s) for each protocol phase (§3.5)
 *                             Pass1 (initiator: sample ephemeral, emit ū_A + h_A)
 *                             DeriveB (responder: PRec(ū_A, h_A) -> ss_B, no reply)
 *                             DeriveA (initiator: KDF(k_A, ū_A, pkB) -> ss_A)
 *   Resource Consumption  : static and peak memory usage, in Bytes (§3.1)
 *   Transmission/Storage  : |m1|, |m2|, |sta|, |stb|, |ss|, long-term |pk|,|sk|
 *                           in Bytes, plus interaction rounds (§3.4.1)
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

#include "KEX_AlgorithmInstance.h"
#include "drng.h"

/* § 3.3: no less than 100 measurements */
#define BENCH_WARMUP      10
#define BENCH_ITERATIONS 100

/* JSON written to ../../Self_Assessment/ (relative to the variant directory) */
#define SA_BASE_DIR "../../../Self_Assessment"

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

/* DRNG global — KEX_AlgorithmInstance.c declares this extern */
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
    unsigned long long m1_len, unsigned long long m2_len,
    unsigned long long sta_len, unsigned long long stb_len,
    unsigned long long ss_len,
    uint64_t p1_avg, double p1_ns, double p1_ops,
    uint64_t p2_avg, double p2_ns, double p2_ops,
    uint64_t da_avg, double da_ns, double da_ops,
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
    fprintf(f, "  \"primitive\": \"KEX\",\n");
    fprintf(f, "  \"passes\": %llu,\n",                 kex_get_passes_num());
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
    fprintf(f, "    \"long_term_pk\": %llu,\n", pk_len);
    fprintf(f, "    \"long_term_sk\": %llu,\n", sk_len);
    fprintf(f, "    \"m1\": %llu,\n",  m1_len);
    fprintf(f, "    \"m2\": %llu,\n",  m2_len);
    fprintf(f, "    \"sta\": %llu,\n", sta_len);
    fprintf(f, "    \"stb\": %llu,\n", stb_len);
    fprintf(f, "    \"ss\": %llu\n",   ss_len);
    fprintf(f, "  },\n");

    fprintf(f, "  \"performance\": {\n");
    fprintf(f, "    \"pass1_initiator\": { \"avg_cycles\": %" PRIu64 ", \"avg_ns\": %.1f, \"throughput_ops_per_s\": %.2f },\n",
            p1_avg, p1_ns, p1_ops);
    fprintf(f, "    \"pass2_responder\": { \"avg_cycles\": %" PRIu64 ", \"avg_ns\": %.1f, \"throughput_ops_per_s\": %.2f },\n",
            p2_avg, p2_ns, p2_ops);
    fprintf(f, "    \"derive_initiator\": { \"avg_cycles\": %" PRIu64 ", \"avg_ns\": %.1f, \"throughput_ops_per_s\": %.2f }\n",
            da_avg, da_ns, da_ops);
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
    fprintf(f, "    \"exchange_pass\": %s\n",  func_pass ? "true" : "false");
    fprintf(f, "  }\n");
    fprintf(f, "}\n");

    fclose(f);
    printf("  JSON   : %s\n", json_path);
}

/* ================================================================== */
int main(void)
{
    unsigned long long pka_len, ska_len, sta_len, stb_len, ss_len, msg_len;
    unsigned long long m1_len = 0, m2_len = 0, ssa_len = 0, ssb_len = 0;
    unsigned char *pka, *ska, *pkb, *skb, *sta, *stb, *m1, *m2, *ssa, *ssb;
    unsigned char seed[64];
    uint64_t p1_cyc[BENCH_ITERATIONS];
    uint64_t p2_cyc[BENCH_ITERATIONS];
    uint64_t da_cyc[BENCH_ITERATIONS];
    uint64_t p1_avg, p2_avg, da_avg;
    double p1_ns, p2_ns, da_ns, p1_ops, p2_ops, da_ops;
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

    pka_len = kex_get_pk_len_bytes();
    ska_len = kex_get_sk_len_bytes();
    sta_len = kex_get_sta_len_bytes();
    stb_len = kex_get_stb_len_bytes();
    ss_len  = kex_get_ss_len_bytes();
    msg_len = kex_get_total_msg_len_bytes();

    pka = (unsigned char *)calloc(pka_len ? pka_len : 1, 1);
    ska = (unsigned char *)calloc(ska_len ? ska_len : 1, 1);
    pkb = (unsigned char *)calloc(pka_len ? pka_len : 1, 1);
    skb = (unsigned char *)calloc(ska_len ? ska_len : 1, 1);
    sta = (unsigned char *)calloc(sta_len ? sta_len : 1, 1);
    stb = (unsigned char *)calloc(stb_len ? stb_len : 1, 1);
    m1  = (unsigned char *)calloc(msg_len, 1);
    m2  = (unsigned char *)calloc(msg_len, 1);
    ssa = (unsigned char *)calloc(ss_len, 1);
    ssb = (unsigned char *)calloc(ss_len, 1);
    if (!pka || !ska || !pkb || !skb || !sta || !stb || !m1 || !m2 || !ssa || !ssb) {
        fprintf(stderr, "ERROR: memory allocation failed\n");
        return 1;
    }

    /* Fixed seed for reproducibility (§3.4) */
    memset(seed, 0xAB, sizeof(seed));

    printf("=================================================================\n");
    printf("NAIBI-KEX Self-Assessment Performance Test\n");
    printf("Algorithm : %s  (%llu-pass ephemeral key exchange)\n",
           ALGORITHM_INSTANCE, kex_get_passes_num());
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

    kex_init_a(pka, &pka_len, ska, &ska_len, sta, &sta_len);
    kex_init_b(pkb, &pka_len, skb, &ska_len, stb, &stb_len);

    /* ---- Pass 1 (initiator) ---- */
    for (i = 0; i < BENCH_WARMUP; i++) {
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        kex_generate_pass1_msg_a(ska, ska_len, pkb, pka_len, sta, &sta_len, m1, &m1_len);
    }
    t0 = wall_ns();
    for (i = 0; i < BENCH_ITERATIONS; i++) {
        init_random_number(&drng_algorithm, seed, sizeof(seed));
        c0 = rdtsc_start();
        rtn = kex_generate_pass1_msg_a(ska, ska_len, pkb, pka_len, sta, &sta_len, m1, &m1_len);
        c1 = rdtsc_stop();
        if (rtn < 0) { fprintf(stderr, "ERROR: pass1 failed (i=%d)\n", i); return 1; }
        p1_cyc[i] = c1 - c0;
    }
    t1 = wall_ns();
    p1_avg = avg_u64(p1_cyc, BENCH_ITERATIONS);
    p1_ns  = (double)(t1 - t0) / BENCH_ITERATIONS;
    p1_ops = 1e9 / p1_ns;

    /* ---- Pass 2 (responder) ---- */
    for (i = 0; i < BENCH_WARMUP; i++)
        kex_generate_pass2_msg_b(skb, ska_len, pka, pka_len, m1, m1_len, stb, &stb_len, m2, &m2_len);
    t0 = wall_ns();
    for (i = 0; i < BENCH_ITERATIONS; i++) {
        c0 = rdtsc_start();
        rtn = kex_generate_pass2_msg_b(skb, ska_len, pka, pka_len, m1, m1_len, stb, &stb_len, m2, &m2_len);
        c1 = rdtsc_stop();
        if (rtn < 0) { fprintf(stderr, "ERROR: pass2 failed (i=%d)\n", i); return 1; }
        p2_cyc[i] = c1 - c0;
    }
    t1 = wall_ns();
    p2_avg = avg_u64(p2_cyc, BENCH_ITERATIONS);
    p2_ns  = (double)(t1 - t0) / BENCH_ITERATIONS;
    p2_ops = 1e9 / p2_ns;

    /* ---- Derive (initiator) ---- */
    for (i = 0; i < BENCH_WARMUP; i++)
        kex_derive_ss_a(ska, ska_len, pkb, pka_len, m2, m2_len, sta, sta_len, ssa, &ssa_len);
    t0 = wall_ns();
    for (i = 0; i < BENCH_ITERATIONS; i++) {
        c0 = rdtsc_start();
        rtn = kex_derive_ss_a(ska, ska_len, pkb, pka_len, m2, m2_len, sta, sta_len, ssa, &ssa_len);
        c1 = rdtsc_stop();
        if (rtn < 0) { fprintf(stderr, "ERROR: derive_a failed (i=%d)\n", i); return 1; }
        da_cyc[i] = c1 - c0;
    }
    t1 = wall_ns();
    da_avg = avg_u64(da_cyc, BENCH_ITERATIONS);
    da_ns  = (double)(t1 - t0) / BENCH_ITERATIONS;
    da_ops = 1e9 / da_ns;

    /* Functional correctness: full exchange shared secrets agree */
    kex_derive_ss_b(skb, ska_len, pka, pka_len, m1, m1_len, stb, stb_len, ssb, &ssb_len);
    func_pass = (ssa_len == ssb_len && memcmp(ssa, ssb, (size_t)ssa_len) == 0);
    if (!func_pass)
        fprintf(stderr, "WARNING: Shared secrets do not match!\n");

    peak_mem_bytes = read_rss_bytes();
    now = time(NULL);
    strftime(end_str, sizeof(end_str), "%Y-%m-%dT%H:%M:%S", localtime(&now));

    /* ---- Results ---- */
    printf("--- Transmission and Storage Overhead (Bytes) ---\n");
    printf("  rounds       : %llu\n", kex_get_passes_num());
    printf("  long-term pk : %llu\n", pka_len);
    printf("  long-term sk : %llu\n", ska_len);
    printf("  m1 (epk)     : %llu\n", m1_len);
    printf("  m2 (ct)      : %llu\n", m2_len);
    printf("  sta          : %llu\n", sta_len);
    printf("  stb          : %llu\n", stb_len);
    printf("  ss           : %llu\n\n", ss_len);

    printf("--- Performance (%d iterations) ---\n", BENCH_ITERATIONS);
    if (HAS_RDTSC) {
        printf("  %-14s %12" PRIu64 " cyc   %12.1f ns   %10.2f ops/s\n", "Pass1(init)", p1_avg, p1_ns, p1_ops);
        printf("  %-14s %12" PRIu64 " cyc   %12.1f ns   %10.2f ops/s\n", "Pass2(resp)", p2_avg, p2_ns, p2_ops);
        printf("  %-14s %12" PRIu64 " cyc   %12.1f ns   %10.2f ops/s\n", "Derive(init)", da_avg, da_ns, da_ops);
    } else {
        printf("  %-14s %12.1f ns   %10.2f ops/s\n", "Pass1(init)", p1_ns, p1_ops);
        printf("  %-14s %12.1f ns   %10.2f ops/s\n", "Pass2(resp)", p2_ns, p2_ops);
        printf("  %-14s %12.1f ns   %10.2f ops/s\n", "Derive(init)", da_ns, da_ops);
    }
    printf("\n");

    printf("--- Resource Consumption (Bytes) ---\n");
    if (static_mem_bytes >= 0) printf("  Static (before alloc): %ld\n", static_mem_bytes);
    else                       printf("  Static               : N/A\n");
    if (peak_mem_bytes >= 0)   printf("  Peak   (after bench) : %ld\n", peak_mem_bytes);
    else                       printf("  Peak                 : N/A\n");
    printf("\n");

    printf("--- Functional Correctness ---\n");
    printf("  Full exchange ss_A == ss_B: %s\n\n", func_pass ? "PASS" : "FAIL");

    write_json(pka_len, ska_len, m1_len, m2_len, sta_len, stb_len, ss_len,
               p1_avg, p1_ns, p1_ops, p2_avg, p2_ns, p2_ops, da_avg, da_ns, da_ops,
               static_mem_bytes, peak_mem_bytes,
               cpu_model, cpu_mhz, mem_total_bytes,
               os_name, kernel, start_str, end_str, func_pass);

    free(pka); free(ska); free(pkb); free(skb); free(sta); free(stb);
    free(m1); free(m2); free(ssa); free(ssb);
    return func_pass ? 0 : 1;
}
