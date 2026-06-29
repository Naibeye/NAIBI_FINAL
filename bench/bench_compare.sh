#!/usr/bin/env bash
#
# bench_compare.sh — NAIBI-KEM ref vs AVX2 benchmark + liboqs peer comparison.
#
# Usage:
#   ./bench_compare.sh | python3 render_compare.py
#   ./bench_compare.sh | python3 render_compare.py > RESULTS_COMPARE.md
#
# Environment variables:
#   LIBOQS_BENCH    path to liboqs bench_all_kem binary
#                   (default: ../liboqs/bench_all_kem relative to this script)
#   LIBOQS_ALGS     space-separated subset of schemes to benchmark
#                   (default: ML-KEM-512 ML-KEM-768 ML-KEM-1024
#                             HQC-128 HQC-192 HQC-256
#                             BIKE-L1 BIKE-L3 BIKE-L5)
#   SKIP_LIBOQS     set to 1 to skip the liboqs section entirely
#
# Directory layout assumed:
#   $ROOT/NAIBI_KEM_FULL/Implementations/{Reference,Optimized}_Implementation/
#         NAIBI_FULL_{128,256,512}/bench_kem
#   $ROOT/NAIBI_KEM_COMPACT/Implementations/{Reference,Optimized}_Implementation/
#         NAIBI_COMPACT_{128,256,512}/bench_kem
#   $ROOT/liboqs/bench_all_kem
#
# Row format emitted to stdout (consumed by render_compare.py):
#   <variant> <type> <impl> <op> <avg_cycles> <throughput_ops_per_s>
# Examples:
#   NAIBI-I    full    ref    keygen  1264846  2111.28
#   NAIBI-I    full    avx2   keygen   859908  3096.57
#   ML-KEM-512 liboqs  liboqs keygen    23696  113441.19

set -eu

BENCH_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$BENCH_DIR/.." && pwd)

SKIP_LIBOQS=${SKIP_LIBOQS:-0}
LIBOQS_BENCH=${LIBOQS_BENCH:-"$ROOT/liboqs/bench_all_kem"}
LIBOQS_ALGS=${LIBOQS_ALGS:-"ML-KEM-512 ML-KEM-768 ML-KEM-1024 HQC-128 HQC-192 HQC-256 BIKE-L1 BIKE-L3 BIKE-L5"}

# ── Map impl label → subdirectory name ───────────────────────────────────────
impl_subdir() {
    case "$1" in
        ref)  echo "Reference_Implementation" ;;
        avx2) echo "Optimized_Implementation" ;;
    esac
}

# ── Parse bench_kem stdout ────────────────────────────────────────────────────
# Actual format (leading spaces, no "avg cycles:" label):
#   "  KeyGen    1264846 cyc    473645.5 ns    2111.28 ops/s"
#   fields after strip: $1=op $2=cycles $3=cyc $4=ns_val $5=ns $6=throughput
parse_bench() {
    awk '
        /KeyGen/ && /cyc/ && /ops/ { print "keygen", $2, $6; next }
        /Encaps/ && /cyc/ && /ops/ { print "encaps", $2, $6; next }
        /Decaps/ && /cyc/ && /ops/ { print "decaps", $2, $6; next }
    '
}

# ── Parse bench_all_kem stdout ────────────────────────────────────────────────
# Format (one row per scheme, fixed columns):
#   "ML-KEM-512   Cat1   23696  113441.19   26396  101837.49   31208   86135.04"
#   $1=name $2=cat $3=kg_cyc $4=kg_ops $5=enc_cyc $6=enc_ops $7=dec_cyc $8=dec_ops
parse_bench_all_kem() {
    local alg="$1"
    awk -v alg="$alg" '
        $1 == alg {
            print "keygen", $3, $4
            print "encaps", $5, $6
            print "decaps", $7, $8
        }
    '
}

run_naibi() {
    local variant="$1" type="$2" impl="$3" bin="$4"
    if [ ! -x "$bin" ]; then
        make -C "$(dirname "$bin")" bench_kem >/dev/null 2>&1 || true
    fi
    if [ ! -x "$bin" ]; then
        printf '## SKIP (build failed): %s\n' "$bin" >&2
        return 0
    fi
    "$bin" 2>/dev/null \
        | parse_bench \
        | awk -v v="$variant" -v y="$type" -v i="$impl" \
              '{ printf "%s %s %s %s %s %s\n", v, y, i, $1, $2, $3 }'
}

# ── NAIBI-KEM Full: I (128), V (256), VII (512) ──────────────────────────────
for entry in "128:I" "256:V" "512:VII"; do
    n="${entry%%:*}"
    lvl="${entry#*:}"
    for impl in ref avx2; do
        sub=$(impl_subdir "$impl")
        bin="$ROOT/NAIBI_KEM_FULL/Implementations/$sub/NAIBI_FULL_$n/bench_kem"
        run_naibi "NAIBI-$lvl" "full" "$impl" "$bin"
    done
done

# ── NAIBI-KEM Compact: I (128), V (256), VII (512) ───────────────────────────
for entry in "128:I" "256:V" "512:VII"; do
    n="${entry%%:*}"
    lvl="${entry#*:}"
    for impl in ref avx2; do
        sub=$(impl_subdir "$impl")
        bin="$ROOT/NAIBI_KEM_COMPACT/Implementations/$sub/NAIBI_COMPACT_$n/bench_kem"
        run_naibi "NAIBI-$lvl" "compact" "$impl" "$bin"
    done
done

# ── liboqs bench_all_kem peer comparison ─────────────────────────────────────
if [ "$SKIP_LIBOQS" = "1" ]; then
    printf '## liboqs skipped (SKIP_LIBOQS=1)\n' >&2
elif [ ! -x "$LIBOQS_BENCH" ]; then
    printf '## liboqs bench_all_kem not found at %s\n' "$LIBOQS_BENCH" >&2
    printf '## Set LIBOQS_BENCH=/path/to/bench_all_kem to enable peer comparison.\n' >&2
else
    printf '## liboqs: %s\n' "$LIBOQS_BENCH" >&2
    # Run bench_all_kem once and capture full output
    liboqs_out=$("$LIBOQS_BENCH" 2>/dev/null)
    for alg in $LIBOQS_ALGS; do
        echo "$liboqs_out" \
            | parse_bench_all_kem "$alg" \
            | awk -v v="$alg" \
                  '{ printf "%s liboqs liboqs %s %s %s\n", v, $1, $2, $3 }'
    done
fi
