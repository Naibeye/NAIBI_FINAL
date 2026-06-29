#!/usr/bin/env python3
"""
render_compare.py — render NAIBI-KEM ref vs AVX2 benchmark comparison,
                    with liboqs peer comparison table.

Input on stdin (from bench_compare.sh):
  <variant> <type> <impl> <op> <avg_cycles> <throughput>
  e.g.  NAIBI-I    full    ref    keygen  1264846  2111.28
        NAIBI-I    full    avx2   keygen   859908  3096.57
        ML-KEM-512 liboqs  liboqs keygen   412000  -

Output: Markdown tables
  1. Full variants   — ref vs AVX2 with speedup per op
  2. Compact variants— ref vs AVX2 with speedup per op
  3. liboqs peer comparison (NAIBI AVX2 vs liboqs, if data present)
"""

import sys
from collections import defaultdict

OPS = [("keygen", "KeyGen"), ("encaps", "Encaps"), ("decaps", "Decaps")]

LEVEL_ORDER = ["NAIBI-I", "NAIBI-V", "NAIBI-VII"]
LEVEL_NIST  = {
    "NAIBI-I":   "NGCC-128",
    "NAIBI-V":   "NGCC-256",
    "NAIBI-VII": "NGCC-512",
}

# liboqs KEM → (NAIBI full peer, security label)
LIBOQS_PEERS = {
    "ML-KEM-512":  ("NAIBI-I",   "NIST-I / NGCC-128"),
    "ML-KEM-768":  ("NAIBI-V",   "NIST-III / NGCC-256"),
    "ML-KEM-1024": ("NAIBI-VII", "NIST-V / NGCC-512"),
    "HQC-128":     ("NAIBI-I",   "NIST-I / NGCC-128"),
    "HQC-192":     ("NAIBI-V",   "NIST-III / NGCC-256"),
    "HQC-256":     ("NAIBI-VII", "NIST-V / NGCC-512"),
    "BIKE-L1":     ("NAIBI-I",   "NIST-I / NGCC-128"),
    "BIKE-L3":     ("NAIBI-V",   "NIST-III / NGCC-256"),
    "BIKE-L5":     ("NAIBI-VII", "NIST-V / NGCC-512"),
}


def cyc(n):
    if n is None:
        return "        —"
    return f"{int(n):>9,}"


def thr(v):
    if v is None or v == "-":
        return "      —"
    return f"{float(v):>8.0f}"


def speedup(ref, avx):
    if ref is None or avx is None:
        return "   —  "
    ratio = int(ref) / int(avx)
    return f"{ratio:>5.2f}×"


def ratio_str(naibi, peer):
    """Return NAIBI/peer ratio string (>1 means NAIBI is slower)."""
    if naibi is None or peer is None:
        return "   —  "
    r = int(naibi) / int(peer)
    mark = " ✓" if r <= 1.0 else ""
    return f"{r:>5.2f}×{mark}"


def render_ref_avx2_table(title, rows, variant_list, vtype):
    lines = [f"### {title}\n"]
    op_cols = " | ".join(
        f"{label} ref (cyc) | {label} avx2 (cyc) | ×speedup"
        for _, label in OPS
    )
    lines.append(f"| Variant | NIST | {op_cols} |")
    sep_ops = " | ".join("---: | ---: | ---:" for _ in OPS)
    lines.append(f"|---|---|{sep_ops} |")

    for v in variant_list:
        r = rows.get((v, vtype), {})
        cells = []
        for op, _ in OPS:
            ref_cyc = r.get(("ref",  op, "cycles"))
            avx_cyc = r.get(("avx2", op, "cycles"))
            cells.append(
                f"{cyc(ref_cyc)} | {cyc(avx_cyc)} | {speedup(ref_cyc, avx_cyc)}"
            )
        nist = LEVEL_NIST.get(v, "")
        lines.append(f"| {v} | {nist} | {' | '.join(cells)} |")

    lines.append("")
    return lines


def render_throughput_table(rows, variant_list, vtype):
    lines = ["#### Throughput (ops/s)\n"]
    op_cols = " | ".join(f"{label} ref | {label} avx2" for _, label in OPS)
    lines.append(f"| Variant | {op_cols} |")
    sep_ops = " | ".join("---: | ---:" for _ in OPS)
    lines.append(f"|---|{sep_ops} |")

    for v in variant_list:
        r = rows.get((v, vtype), {})
        cells = []
        for op, _ in OPS:
            ref_t = r.get(("ref",  op, "throughput"))
            avx_t = r.get(("avx2", op, "throughput"))
            cells.append(f"{thr(ref_t)} | {thr(avx_t)}")
        lines.append(f"| {v} | {' | '.join(cells)} |")

    lines.append("")
    return lines


def render_liboqs_table(rows, liboqs_data):
    """NAIBI-full AVX2 vs each liboqs KEM, grouped by security level."""
    if not liboqs_data:
        return []

    lines = ["### NAIBI-KEM AVX2 vs liboqs peers\n"]
    lines.append(
        "> Ratio = NAIBI cycles / peer cycles.  "
        "Ratio < 1 (✓) means NAIBI is faster.\n"
    )

    # Extract unique algorithm names (keys are (alg, op) tuples)
    alg_names = sorted({alg for alg, _ in liboqs_data})

    # Group peers by matched NAIBI security level
    by_level: dict[str, list[str]] = defaultdict(list)
    for alg in alg_names:
        peer_naibi = LIBOQS_PEERS.get(alg, (None, None))[0]
        if peer_naibi:
            by_level[peer_naibi].append(alg)
        else:
            by_level["other"].append(alg)

    for naibi_v in LEVEL_ORDER + ["other"]:
        algs = by_level.get(naibi_v, [])
        if not algs:
            continue
        nist = LEVEL_NIST.get(naibi_v, "")
        lines.append(f"#### {naibi_v} ({nist})\n")
        op_cols = " | ".join(
            f"NAIBI {label} (cyc) | peer {label} (cyc) | ratio"
            for _, label in OPS
        )
        lines.append(f"| Peer KEM | {op_cols} |")
        sep = " | ".join("---: | ---: | ---:" for _ in OPS)
        lines.append(f"|---|{sep} |")

        r = rows.get((naibi_v, "full"), {})
        for alg in sorted(algs):
            cells = []
            for op, _ in OPS:
                naibi_cyc = r.get(("avx2", op, "cycles"))
                peer_cyc  = liboqs_data.get((alg, op))
                cells.append(
                    f"{cyc(naibi_cyc)} | {cyc(peer_cyc)} | {ratio_str(naibi_cyc, peer_cyc)}"
                )
            lines.append(f"| {alg} | {' | '.join(cells)} |")

        lines.append("")

    lines.append(
        "> NAIBI cycles: AVX2 optimised build (rdtsc/CPUID-serialised, 100 iters, 10 warmup).  "
        "Peer cycles: `liboqs/bench_all_kem` — same TSC harness, liboqs Release build "
        "(ML-KEM uses liboqs' AVX2-native NTT; HQC/BIKE use liboqs' C reference paths).\n"
    )
    return lines


def main():
    # rows[(variant, type)][(impl, op, field)] = value
    rows: dict = defaultdict(dict)
    # liboqs_data[(alg, op)] = cycles
    liboqs_data: dict = {}

    for line in sys.stdin:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 6:
            continue
        variant, vtype, impl, op, cycles, throughput = parts
        if vtype == "liboqs":
            if cycles != "-":
                liboqs_data[(variant, op)] = cycles
        else:
            key = (variant, vtype)
            rows[key][(impl, op, "cycles")]    = cycles
            rows[key][(impl, op, "throughput")] = throughput

    out = []
    out.append("# NAIBI-KEM Performance: ref (scalar) vs AVX2 Optimized\n")
    out.append(
        "CPU: Intel i7-1265U · "
        "ref: `-std=c99 -O2 -Wpedantic`, "
        "avx2: `-O3 -march=x86-64 -mavx2 -mtune=native -flto` · "
        "100 iterations, 10 warmup · cycles via `rdtsc/rdtscp` (CPUID-serialised).\n"
    )

    out.append("## Full KEM (k×k matrix, NAIBI_FULL)\n")
    out += render_ref_avx2_table(
        "Cycle counts — ref vs AVX2", rows, LEVEL_ORDER, "full"
    )
    out += render_throughput_table(rows, LEVEL_ORDER, "full")

    out.append("## Compact KEM (one-row, NAIBI_COMPACT)\n")
    out += render_ref_avx2_table(
        "Cycle counts — ref vs AVX2", rows, LEVEL_ORDER, "compact"
    )
    out += render_throughput_table(rows, LEVEL_ORDER, "compact")

    if liboqs_data:
        out.append("## Comparison with liboqs peers\n")
        out += render_liboqs_table(rows, liboqs_data)
    else:
        out.append(
            "> _liboqs peer data not available._  "
            "Set `LIBOQS_SPEED_KEM`, `LIBOQS_INSTALL`, or `LIBOQS_SRC` "
            "and re-run `bench_compare.sh`.\n"
        )

    print("".join(out))


if __name__ == "__main__":
    main()
