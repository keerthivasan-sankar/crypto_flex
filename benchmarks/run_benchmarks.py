#!/usr/bin/env python3
"""
benchmarks/run_benchmarks.py
============================

Reproducible, standard-library performance benchmarking suite for CryptoFlex.

Measures:
  1. Primitive KEM operations (X25519, ML-KEM-768, ML-KEM-1024):
     - keygen, encapsulate, decapsulate
  2. Profile-level key lifecycle (classical_only, hybrid_standard, hybrid_high):
     - establish_keys, derive_root_key, recover_root_key
  3. One-shot AEAD (encrypt / decrypt) across 1 KB, 64 KB, 1 MB, 10 MB
  4. Streaming AEAD (encrypt_stream / decrypt_stream) across 1 KB, 64 KB, 1 MB, 10 MB, 100 MB
  5. Approximate memory consumption in a separate pass (tracemalloc + process RSS)

Outputs:
  - benchmark_results.json (metadata, statistical summaries, raw samples, memory pass)
  - benchmark_results.csv  (flat tabular summary matching JSON)
  - BENCHMARK_SUMMARY.md   (Markdown report)
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import gc
import importlib.metadata
import io
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptoflex.api import decrypt, derive_root_key, encrypt, establish_keys, recover_root_key
from cryptoflex.policy import Constraint, PolicyDecision
from cryptoflex.profiles import PROFILES, SecurityProfile, get_profile
from cryptoflex.sources import ClassicalSource, PQCSource, oqs
from cryptoflex.streaming import decrypt_stream, encrypt_stream

ONE_SHOT_SIZES: dict[str, int] = {
    "1KB": 1024,
    "64KB": 64 * 1024,
    "1MB": 1024 * 1024,
    "10MB": 10 * 1024 * 1024,
}

STREAMING_SIZES: dict[str, int] = {
    "1KB": 1024,
    "64KB": 64 * 1024,
    "1MB": 1024 * 1024,
    "10MB": 10 * 1024 * 1024,
    "100MB": 100 * 1024 * 1024,
}


class _FixedProfileEngine:
    """Minimal PolicyEngine-compatible adapter to benchmark a specific profile."""

    def __init__(self, profile: SecurityProfile):
        self._profile = profile

    def decide(
        self,
        constraint: Constraint = Constraint.BALANCED,
        *,
        require_quantum_safe: bool = False,
    ) -> PolicyDecision:
        return PolicyDecision(
            profile=self._profile,
            reason=f"benchmark fixed profile '{self._profile.profile_id}'",
            degraded=False,
            min_accepted_profile=self._profile.profile_id,
        )


def percentile_linear(sorted_values: list[float], pct: float) -> float:
    """Deterministic linear-interpolation percentile (0 <= pct <= 100)."""
    if not sorted_values:
        raise ValueError("sorted_values must not be empty")
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return float(sorted_values[lo])
    frac = rank - lo
    return float(sorted_values[lo] + frac * (sorted_values[hi] - sorted_values[lo]))


def compute_stats(samples_ns: list[int], payload_bytes: int | None = None) -> dict[str, Any]:
    """Compute latency and throughput statistics from nanosecond samples."""
    if not samples_ns:
        raise ValueError("samples_ns must not be empty")

    samples_ms = [ns / 1_000_000.0 for ns in samples_ns]
    sorted_ms = sorted(samples_ms)
    n = len(samples_ms)

    mean_ms = statistics.fmean(samples_ms)
    median_ms = statistics.median(sorted_ms)
    stddev_ms = statistics.stdev(samples_ms) if n > 1 else 0.0
    p95_ms = percentile_linear(sorted_ms, 95.0)
    p99_ms = percentile_linear(sorted_ms, 99.0)
    min_ms = sorted_ms[0]
    max_ms = sorted_ms[-1]

    mean_s = mean_ms / 1000.0
    median_s = median_ms / 1000.0
    ops_per_sec = (1.0 / mean_s) if mean_s > 0.0 else None

    throughput_mib_s = None
    throughput_mb_s = None
    median_throughput_mib_s = None
    if payload_bytes is not None and payload_bytes > 0:
        if mean_s > 0.0:
            throughput_mib_s = payload_bytes / (mean_s * 1024.0 * 1024.0)
            throughput_mb_s = payload_bytes / (mean_s * 1_000_000.0)
        if median_s > 0.0:
            median_throughput_mib_s = payload_bytes / (median_s * 1024.0 * 1024.0)

    return {
        "iterations": n,
        "min_ms": min_ms,
        "median_ms": median_ms,
        "mean_ms": mean_ms,
        "stddev_ms": stddev_ms,
        "p95_ms": p95_ms,
        "p99_ms": p99_ms,
        "max_ms": max_ms,
        "ops_per_sec": ops_per_sec,
        "throughput_mib_s": throughput_mib_s,
        "throughput_mb_s": throughput_mb_s,
        "median_throughput_mib_s": median_throughput_mib_s,
    }


def _pkg_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _git_commit(repo_root: Path) -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or None
    except Exception:
        return None


def _process_rss_bytes() -> int | None:
    """Return current process resident set size (RSS) in bytes, if available."""
    if sys.platform == "win32":
        try:
            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
            handle = ctypes.windll.kernel32.GetCurrentProcess()
            if ctypes.windll.psapi.GetProcessMemoryInfo(
                handle, ctypes.byref(counters), counters.cb
            ):
                return int(counters.WorkingSetSize)
        except Exception:
            return None
    else:
        try:
            with open("/proc/self/statm", "r", encoding="utf-8") as f:
                parts = f.read().split()
            if len(parts) >= 2:
                return int(parts[1]) * os.sysconf("SC_PAGE_SIZE")
        except Exception:
            pass
    return None


def collect_environment_metadata(repo_root: Path) -> dict[str, Any]:
    """Collect hardware, OS, Python, dependency, and PQC availability metadata."""
    oqs_lib_ver = None
    if oqs is not None:
        try:
            oqs_lib_ver = oqs.oqs_version()
        except Exception:
            oqs_lib_ver = None

    enabled_profiles = {pid: prof.is_available() for pid, prof in PROFILES.items()}
    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": _git_commit(repo_root),
        "cryptoflex_version": _pkg_version("cryptoflex"),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "cryptography_version": _pkg_version("cryptography"),
        "liboqs_python_version": _pkg_version("liboqs-python"),
        "liboqs_c_version": oqs_lib_ver,
        "cryptoflex_disable_pqc_env": os.environ.get("CRYPTOFLEX_DISABLE_PQC"),
        "native_pqc_available": any(
            v for k, v in enabled_profiles.items() if k != "classical_only"
        ),
        "enabled_profiles": enabled_profiles,
    }


def _measure_latency(
    fn: Callable[[], Any],
    iterations: int,
    warmup: int,
    payload_bytes: int | None = None,
    pre_call: Callable[[], None] | None = None,
) -> tuple[dict[str, Any], list[float]]:
    """Run warmup iterations then measure `iterations` calls using perf_counter_ns."""
    gc.collect()
    for _ in range(warmup):
        if pre_call is not None:
            pre_call()
        fn()

    samples_ns: list[int] = []
    for _ in range(iterations):
        if pre_call is not None:
            pre_call()
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        samples_ns.append(t1 - t0)

    stats = compute_stats(samples_ns, payload_bytes=payload_bytes)
    raw_ms = [ns / 1_000_000.0 for ns in samples_ns]
    return stats, raw_ms


def _measure_memory(
    fn: Callable[[], Any],
    iterations: int = 3,
    pre_call: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Measure Python heap peak (tracemalloc) and process RSS in a separate pass."""
    gc.collect()
    rss_before = _process_rss_bytes()
    peak_python_bytes = 0

    tracemalloc.start()
    try:
        for _ in range(iterations):
            if pre_call is not None:
                pre_call()
            tracemalloc.reset_peak()
            res = fn()
            _, peak = tracemalloc.get_traced_memory()
            if peak > peak_python_bytes:
                peak_python_bytes = peak
            del res
    finally:
        tracemalloc.stop()

    gc.collect()
    rss_after = _process_rss_bytes()
    return {
        "iterations": iterations,
        "python_tracemalloc_peak_bytes": peak_python_bytes,
        "python_tracemalloc_peak_mib": peak_python_bytes / (1024.0 * 1024.0),
        "process_rss_before_bytes": rss_before,
        "process_rss_after_bytes": rss_after,
        "note": "tracemalloc measures Python heap allocations only; native C allocations (OpenSSL/liboqs) are not captured by tracemalloc.",
    }


def _unavailable_entry(
    category: str,
    target: str,
    operation: str,
    size_label: str | None = None,
    size_bytes: int | None = None,
    reason: str = "not available in current environment",
) -> dict[str, Any]:
    return {
        "category": category,
        "target": target,
        "operation": operation,
        "size_label": size_label,
        "size_bytes": size_bytes,
        "status": "unavailable",
        "reason": reason,
        "stats": None,
        "memory": None,
        "raw_samples_ms": [],
    }


def _iterations_for_size(size_bytes: int, base_iterations: int, quick: bool) -> tuple[int, int]:
    """Choose sensible iteration and warmup counts scaled by payload size."""
    if quick:
        if size_bytes >= 100 * 1024 * 1024:
            return 2, 1
        if size_bytes >= 10 * 1024 * 1024:
            return 3, 1
        return 5, 1

    if size_bytes >= 100 * 1024 * 1024:
        return 10, 2
    if size_bytes >= 10 * 1024 * 1024:
        return 20, 3
    if size_bytes >= 1024 * 1024:
        return min(base_iterations, 25), 3
    return base_iterations, max(3, base_iterations // 10)


def run_suite(
    base_iterations: int = 50,
    one_shot_sizes: dict[str, int] | None = None,
    streaming_sizes: dict[str, int] | None = None,
    quick: bool = False,
) -> dict[str, Any]:
    """Execute the full benchmark suite and return structured results."""
    one_shot_sizes = one_shot_sizes if one_shot_sizes is not None else ONE_SHOT_SIZES
    streaming_sizes = streaming_sizes if streaming_sizes is not None else STREAMING_SIZES

    env_meta = collect_environment_metadata(REPO_ROOT)
    results: list[dict[str, Any]] = []

    # Pre-generate payloads outside timed sections
    all_sizes = {**one_shot_sizes, **streaming_sizes}
    payloads: dict[str, bytes] = {
        label: os.urandom(nbytes) for label, nbytes in all_sizes.items()
    }

    prim_iters = 10 if quick else base_iterations
    prim_warmup = 2 if quick else max(5, base_iterations // 10)
    mem_iters = 1 if quick else 3

    # ------------------------------------------------------------------
    # 1. Primitive KEM benchmarks (X25519, ML-KEM-768, ML-KEM-1024)
    # ------------------------------------------------------------------
    primitive_specs: list[tuple[str, Callable[[], Any]]] = [
        ("x25519", ClassicalSource),
        ("mlkem768", lambda: PQCSource("ML-KEM-768")),
        ("mlkem1024", lambda: PQCSource("ML-KEM-1024")),
    ]

    for prim_name, factory in primitive_specs:
        src = factory()
        if not src.is_available():
            for op in ("keygen", "encapsulate", "decapsulate"):
                results.append(_unavailable_entry("primitive", prim_name, op))
            continue

        pub, priv = src.generate_keypair()
        enc = src.encapsulate(pub)
        # Verify primitive round trip before timing
        recovered = src.decapsulate(priv, enc.ciphertext)
        if recovered != enc.shared_secret:
            raise RuntimeError(f"Primitive round-trip verification failed for {prim_name}")

        kg_stats, kg_raw = _measure_latency(src.generate_keypair, prim_iters, prim_warmup)
        kg_mem = _measure_memory(src.generate_keypair, iterations=mem_iters)
        results.append({
            "category": "primitive",
            "target": prim_name,
            "operation": "keygen",
            "size_label": None,
            "size_bytes": None,
            "status": "ok",
            "reason": None,
            "stats": kg_stats,
            "memory": kg_mem,
            "raw_samples_ms": kg_raw,
        })

        enc_stats, enc_raw = _measure_latency(lambda s=src, p=pub: s.encapsulate(p), prim_iters, prim_warmup)
        enc_mem = _measure_memory(lambda s=src, p=pub: s.encapsulate(p), iterations=mem_iters)
        results.append({
            "category": "primitive",
            "target": prim_name,
            "operation": "encapsulate",
            "size_label": None,
            "size_bytes": None,
            "status": "ok",
            "reason": None,
            "stats": enc_stats,
            "memory": enc_mem,
            "raw_samples_ms": enc_raw,
        })

        dec_stats, dec_raw = _measure_latency(
            lambda s=src, pr=priv, ct=enc.ciphertext: s.decapsulate(pr, ct),
            prim_iters,
            prim_warmup,
        )
        dec_mem = _measure_memory(
            lambda s=src, pr=priv, ct=enc.ciphertext: s.decapsulate(pr, ct),
            iterations=mem_iters,
        )
        results.append({
            "category": "primitive",
            "target": prim_name,
            "operation": "decapsulate",
            "size_label": None,
            "size_bytes": None,
            "status": "ok",
            "reason": None,
            "stats": dec_stats,
            "memory": dec_mem,
            "raw_samples_ms": dec_raw,
        })

    # ------------------------------------------------------------------
    # 2. Profile-level benchmarks (classical_only, hybrid_standard, hybrid_high)
    # ------------------------------------------------------------------
    for pid in ("classical_only", "hybrid_standard", "hybrid_high"):
        prof = get_profile(pid)
        if not prof.is_available():
            for op in ("establish_keys", "derive_root_key", "recover_root_key"):
                results.append(_unavailable_entry("profile", pid, op))
            for label, nbytes in one_shot_sizes.items():
                for op in ("encrypt", "decrypt"):
                    results.append(_unavailable_entry("one_shot", pid, op, label, nbytes))
            for label, nbytes in streaming_sizes.items():
                for op in ("encrypt_stream", "decrypt_stream"):
                    results.append(_unavailable_entry("streaming", pid, op, label, nbytes))
            continue

        engine = _FixedProfileEngine(prof)
        keyset = establish_keys(engine)
        derived = derive_root_key(keyset.public_bundle)
        if recover_root_key(keyset.private_handles, derived.header) != derived.root_key:
            raise RuntimeError(f"Root key recovery check failed for {pid}")

        # 2a. establish_keys
        ek_stats, ek_raw = _measure_latency(lambda e=engine: establish_keys(e), prim_iters, prim_warmup)
        ek_mem = _measure_memory(lambda e=engine: establish_keys(e), iterations=mem_iters)
        results.append({
            "category": "profile",
            "target": pid,
            "operation": "establish_keys",
            "size_label": None,
            "size_bytes": None,
            "status": "ok",
            "reason": None,
            "stats": ek_stats,
            "memory": ek_mem,
            "raw_samples_ms": ek_raw,
        })

        # 2b. derive_root_key
        dr_stats, dr_raw = _measure_latency(
            lambda b=keyset.public_bundle: derive_root_key(b), prim_iters, prim_warmup
        )
        dr_mem = _measure_memory(lambda b=keyset.public_bundle: derive_root_key(b), iterations=mem_iters)
        results.append({
            "category": "profile",
            "target": pid,
            "operation": "derive_root_key",
            "size_label": None,
            "size_bytes": None,
            "status": "ok",
            "reason": None,
            "stats": dr_stats,
            "memory": dr_mem,
            "raw_samples_ms": dr_raw,
        })

        # 2c. recover_root_key
        rk_stats, rk_raw = _measure_latency(
            lambda ph=keyset.private_handles, h=derived.header: recover_root_key(ph, h),
            prim_iters,
            prim_warmup,
        )
        rk_mem = _measure_memory(
            lambda ph=keyset.private_handles, h=derived.header: recover_root_key(ph, h),
            iterations=mem_iters,
        )
        results.append({
            "category": "profile",
            "target": pid,
            "operation": "recover_root_key",
            "size_label": None,
            "size_bytes": None,
            "status": "ok",
            "reason": None,
            "stats": rk_stats,
            "memory": rk_mem,
            "raw_samples_ms": rk_raw,
        })

        # 2d. One-shot encrypt / decrypt across payload sizes
        for label, nbytes in one_shot_sizes.items():
            pt = payloads[label]
            iters, warmup = _iterations_for_size(nbytes, base_iterations, quick)
            blob = encrypt(keyset.public_bundle, pt)
            if decrypt(keyset.private_handles, blob) != pt:
                raise RuntimeError(f"One-shot round-trip failed for {pid} {label}")

            e_stats, e_raw = _measure_latency(
                lambda b=keyset.public_bundle, p=pt: encrypt(b, p),
                iters,
                warmup,
                payload_bytes=nbytes,
            )
            e_mem = _measure_memory(lambda b=keyset.public_bundle, p=pt: encrypt(b, p), iterations=mem_iters)
            results.append({
                "category": "one_shot",
                "target": pid,
                "operation": "encrypt",
                "size_label": label,
                "size_bytes": nbytes,
                "status": "ok",
                "reason": None,
                "stats": e_stats,
                "memory": e_mem,
                "raw_samples_ms": e_raw,
            })

            d_stats, d_raw = _measure_latency(
                lambda ph=keyset.private_handles, bl=blob: decrypt(ph, bl),
                iters,
                warmup,
                payload_bytes=nbytes,
            )
            d_mem = _measure_memory(lambda ph=keyset.private_handles, bl=blob: decrypt(ph, bl), iterations=mem_iters)
            results.append({
                "category": "one_shot",
                "target": pid,
                "operation": "decrypt",
                "size_label": label,
                "size_bytes": nbytes,
                "status": "ok",
                "reason": None,
                "stats": d_stats,
                "memory": d_mem,
                "raw_samples_ms": d_raw,
            })
            del blob

        # 2e. Streaming encrypt_stream / decrypt_stream across payload sizes
        for label, nbytes in streaming_sizes.items():
            pt = payloads[label]
            iters, warmup = _iterations_for_size(nbytes, base_iterations, quick)

            # Prepare encrypted stream outside timed sections and verify round trip
            src_io = io.BytesIO(pt)
            enc_io = io.BytesIO()
            encrypt_stream(keyset.public_bundle, src_io, enc_io)
            enc_bytes = enc_io.getvalue()
            del enc_io

            dec_check_in = io.BytesIO(enc_bytes)
            dec_check_out = io.BytesIO()
            decrypt_stream(keyset.private_handles, dec_check_in, dec_check_out)
            if dec_check_out.getvalue() != pt:
                raise RuntimeError(f"Streaming round-trip failed for {pid} {label}")
            del dec_check_in, dec_check_out

            stream_holder: dict[str, io.BytesIO] = {}

            def _prep_enc(p_src: io.BytesIO = src_io) -> None:
                p_src.seek(0)
                stream_holder["out"] = io.BytesIO()

            se_stats, se_raw = _measure_latency(
                lambda b=keyset.public_bundle, s=src_io: encrypt_stream(b, s, stream_holder["out"]),
                iters,
                warmup,
                payload_bytes=nbytes,
                pre_call=_prep_enc,
            )
            se_mem = _measure_memory(
                lambda b=keyset.public_bundle, s=src_io: encrypt_stream(b, s, stream_holder["out"]),
                iterations=mem_iters,
                pre_call=_prep_enc,
            )
            stream_holder.clear()
            results.append({
                "category": "streaming",
                "target": pid,
                "operation": "encrypt_stream",
                "size_label": label,
                "size_bytes": nbytes,
                "status": "ok",
                "reason": None,
                "stats": se_stats,
                "memory": se_mem,
                "raw_samples_ms": se_raw,
            })

            enc_src_io = io.BytesIO(enc_bytes)

            def _prep_dec(p_src: io.BytesIO = enc_src_io) -> None:
                p_src.seek(0)
                stream_holder["out"] = io.BytesIO()

            sd_stats, sd_raw = _measure_latency(
                lambda ph=keyset.private_handles, s=enc_src_io: decrypt_stream(ph, s, stream_holder["out"]),
                iters,
                warmup,
                payload_bytes=nbytes,
                pre_call=_prep_dec,
            )
            sd_mem = _measure_memory(
                lambda ph=keyset.private_handles, s=enc_src_io: decrypt_stream(ph, s, stream_holder["out"]),
                iterations=mem_iters,
                pre_call=_prep_dec,
            )
            stream_holder.clear()
            del enc_src_io, enc_bytes, src_io
            results.append({
                "category": "streaming",
                "target": pid,
                "operation": "decrypt_stream",
                "size_label": label,
                "size_bytes": nbytes,
                "status": "ok",
                "reason": None,
                "stats": sd_stats,
                "memory": sd_mem,
                "raw_samples_ms": sd_raw,
            })

    return {
        "schema_version": 1,
        "environment": env_meta,
        "results": results,
    }


def write_outputs(data: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    """Write JSON, CSV, and Markdown summary files into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "benchmark_results.json"
    json_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    csv_path = out_dir / "benchmark_results.csv"
    fieldnames = [
        "category",
        "target",
        "operation",
        "size_label",
        "size_bytes",
        "status",
        "iterations",
        "min_ms",
        "median_ms",
        "mean_ms",
        "stddev_ms",
        "p95_ms",
        "p99_ms",
        "max_ms",
        "ops_per_sec",
        "throughput_mib_s",
        "median_throughput_mib_s",
        "throughput_mb_s",
        "python_tracemalloc_peak_bytes",
        "process_rss_after_bytes",
    ]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in data["results"]:
            st = row["stats"] or {}
            mem = row["memory"] or {}
            writer.writerow({
                "category": row["category"],
                "target": row["target"],
                "operation": row["operation"],
                "size_label": row["size_label"] or "",
                "size_bytes": row["size_bytes"] if row["size_bytes"] is not None else "",
                "status": row["status"],
                "iterations": st.get("iterations", ""),
                "min_ms": f"{st['min_ms']:.6f}" if "min_ms" in st else "",
                "median_ms": f"{st['median_ms']:.6f}" if "median_ms" in st else "",
                "mean_ms": f"{st['mean_ms']:.6f}" if "mean_ms" in st else "",
                "stddev_ms": f"{st['stddev_ms']:.6f}" if "stddev_ms" in st else "",
                "p95_ms": f"{st['p95_ms']:.6f}" if "p95_ms" in st else "",
                "p99_ms": f"{st['p99_ms']:.6f}" if "p99_ms" in st else "",
                "max_ms": f"{st['max_ms']:.6f}" if "max_ms" in st else "",
                "ops_per_sec": f"{st['ops_per_sec']:.3f}" if st.get("ops_per_sec") is not None else "",
                "throughput_mib_s": f"{st['throughput_mib_s']:.3f}" if st.get("throughput_mib_s") is not None else "",
                "median_throughput_mib_s": f"{st['median_throughput_mib_s']:.3f}" if st.get("median_throughput_mib_s") is not None else "",
                "throughput_mb_s": f"{st['throughput_mb_s']:.3f}" if st.get("throughput_mb_s") is not None else "",
                "python_tracemalloc_peak_bytes": mem.get("python_tracemalloc_peak_bytes", ""),
                "process_rss_after_bytes": mem.get("process_rss_after_bytes") or "",
            })

    md_path = out_dir / "BENCHMARK_SUMMARY.md"
    env = data["environment"]
    lines = [
        "# CryptoFlex Performance Benchmark Summary",
        "",
        "## Environment",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Timestamp (UTC) | `{env['timestamp_utc']}` |",
        f"| Git Commit | `{env['git_commit']}` |",
        f"| CryptoFlex Version | `{env['cryptoflex_version']}` |",
        f"| Python | `{env['python_version']} ({env['python_implementation']})` |",
        f"| Platform | `{env['platform']}` |",
        f"| Machine / CPU | `{env['machine']}` / `{env['processor']}` (`{env['cpu_count']}` logical CPUs) |",
        f"| `cryptography` | `{env['cryptography_version']}` |",
        f"| `liboqs-python` / `liboqs` | `{env['liboqs_python_version']}` / `{env['liboqs_c_version']}` |",
        f"| Native PQC Available | `{env['native_pqc_available']}` |",
        "",
        "## Results",
        "",
        "| Category | Target | Operation | Size | Status | N | Median (ms) | Mean (ms) | Stddev (ms) | p95 (ms) | p99 (ms) | Median Throughput (MiB/s) | Mean Throughput (MiB/s) | Python Peak Heap (MiB) |",
        "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in data["results"]:
        sz = row["size_label"] or "-"
        if row["status"] != "ok":
            lines.append(
                f"| {row['category']} | `{row['target']}` | `{row['operation']}` | {sz} | unavailable | - | - | - | - | - | - | - | - | - |"
            )
            continue
        st = row["stats"]
        mem = row["memory"] or {}
        mtp = f"{st['median_throughput_mib_s']:.2f}" if st.get("median_throughput_mib_s") is not None else "-"
        tp = f"{st['throughput_mib_s']:.2f}" if st.get("throughput_mib_s") is not None else "-"
        pk = f"{mem['python_tracemalloc_peak_mib']:.3f}" if "python_tracemalloc_peak_mib" in mem else "-"
        lines.append(
            f"| {row['category']} | `{row['target']}` | `{row['operation']}` | {sz} | ok | "
            f"{st['iterations']} | {st['median_ms']:.4f} | {st['mean_ms']:.4f} | {st['stddev_ms']:.4f} | "
            f"{st['p95_ms']:.4f} | {st['p99_ms']:.4f} | {mtp} | {tp} | {pk} |"
        )

    lines.extend([
        "",
        "## Notes & Limitations",
        "",
        "- Results apply strictly to the disclosed hardware, OS, Python, `cryptography`, and `liboqs` versions above.",
        "- `tracemalloc` measures CPython heap allocations only and does not capture native C library allocations (OpenSSL / `liboqs`).",
        "- Streaming benchmarks use `io.BytesIO` to isolate cryptographic and framing overhead from host disk I/O.",
        "- Standalone `ML-KEM-768` and `ML-KEM-1024` are benchmarked at the `PQCSource` primitive layer because `PROFILES` defines only `classical_only`, `hybrid_standard`, and `hybrid_high`.",
    ])
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {"json": json_path, "csv": csv_path, "markdown": md_path}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run CryptoFlex v0.5.5 performance benchmarks.")
    parser.add_argument("--iterations", type=int, default=50, help="Base iteration count for latency benchmarks.")
    parser.add_argument("--quick", action="store_true", help="Run a fast smoke benchmark with reduced sizes/iterations.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "results",
        help="Directory for JSON, CSV, and Markdown outputs.",
    )
    args = parser.parse_args(argv)

    if args.quick:
        one_shot = {"1KB": 1024, "64KB": 64 * 1024}
        streaming = {"1KB": 1024, "64KB": 64 * 1024, "1MB": 1024 * 1024}
        data = run_suite(base_iterations=5, one_shot_sizes=one_shot, streaming_sizes=streaming, quick=True)
    else:
        data = run_suite(base_iterations=args.iterations, quick=False)

    paths = write_outputs(data, args.output_dir)
    for kind, p in paths.items():
        print(f"Wrote {kind}: {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
