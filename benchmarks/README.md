# CryptoFlex Performance Benchmarking Suite

This directory contains the reproducible, standard-library benchmarking suite for **CryptoFlex v0.5.5**.

## What Is Measured

1. **Primitive KEM latency (`ClassicalSource`, `PQCSource`):**
   - `x25519`: `generate_keypair`, `encapsulate`, `decapsulate`
   - `mlkem768` (`ML-KEM-768`): `generate_keypair`, `encapsulate`, `decapsulate`
   - `mlkem1024` (`ML-KEM-1024`): `generate_keypair`, `encapsulate`, `decapsulate`
2. **Profile key lifecycle (`classical_only`, `hybrid_standard`, `hybrid_high`):**
   - `establish_keys`, `derive_root_key`, `recover_root_key`
3. **One-shot AEAD (`encrypt`, `decrypt`):**
   - Payload sizes: `1KB`, `64KB`, `1MB`, `10MB`
4. **Streaming AEAD (`encrypt_stream`, `decrypt_stream`):**
   - Payload sizes: `1KB`, `64KB`, `1MB`, `10MB`, `100MB` (64 KB chunks)

Unavailable algorithms or profiles (e.g., when native `liboqs` is absent) are recorded with `status="unavailable"` rather than `0`.

## Methodology

- **Pre-allocation, GC isolation, & warm-up:** Test payloads (`os.urandom`), `KeySet`s, ciphertexts, and `io.BytesIO` stream cursors are prepared outside timed blocks, and `gc.collect()` runs before each latency measurement batch. Warm-up iterations run before timing starts with `time.perf_counter_ns()`.
- **Iteration counts by payload size:** With `--iterations 50`, sub-1 MB payloads run `50` measured iterations, `1MB` runs `25` iterations, `10MB` runs `20` iterations, and `100MB` runs `10` iterations.
- **Round-trip validation:** Every configuration verifies KEM shared-secret agreement, root-key recovery, and encrypt/decrypt round trips before measurement.
- **Separate latency and memory passes:** Latency runs never enable `tracemalloc`, avoiding profiler overhead in timing samples. A separate pass measures CPython heap peak via `tracemalloc` and process RSS.
- **Statistics:** Reports `iterations`, `min_ms`, `median_ms`, `mean_ms`, `stddev_ms` (sample stddev), `p95_ms`, `p99_ms`, `max_ms`, `ops_per_sec`, `median_throughput_mib_s` (`MiB/s = bytes / (median_s * 1024^2)`), `throughput_mib_s` (`MiB/s = bytes / (mean_s * 1024^2)`), and `throughput_mb_s` (`MB/s = bytes / (mean_s * 10^6)`), plus raw per-iteration samples in JSON.

## Environment Requirements & Reproducibility

Running the full PQC benchmark requires `cryptoflex[pqc]` and native `liboqs` (`liboqs-python` / `liboqs`). When using a dedicated native-PQC virtual environment on Windows, invoke its interpreter directly, for example:

```powershell
<pqc_venv>\Scripts\python.exe
```

If native PQC is unavailable (or disabled via `CRYPTOFLEX_DISABLE_PQC=1`), PQC primitives and hybrid profiles are explicitly recorded as `unavailable` rather than zero.

```bash
# Quick smoke benchmark
python benchmarks/run_benchmarks.py --quick

# Full benchmark suite (use the native-PQC interpreter above for ML-KEM / hybrid results)
python benchmarks/run_benchmarks.py --iterations 50

# Regenerate SVG charts from JSON results
python benchmarks/generate_charts.py
```

Outputs are written to `benchmarks/results/`:
- `benchmark_results.json`
- `benchmark_results.csv`
- `BENCHMARK_SUMMARY.md`
- `latency_keygen_kem.svg`
- `throughput_streaming.svg`

## Limitations

1. **No standalone `ML-KEM-768` profile in `PROFILES`:** High-level `encrypt()` / `decrypt()` / `*_stream()` accept only registered profiles (`classical_only`, `hybrid_standard`, `hybrid_high`). Standalone `ML-KEM-768` and `ML-KEM-1024` are benchmarked at the `PQCSource` primitive layer.
2. **Bulk AEAD algorithm:** All three profiles use AES-256-GCM for bulk encryption and streaming; observed throughput differences between profiles reflect KEM/header setup, memory allocation, and host noise rather than faster AES-GCM encryption.
3. **Memory measurement scope:** `tracemalloc` captures CPython heap allocations only; native C allocations inside OpenSSL (`cryptography`) and `liboqs` are not captured by `tracemalloc`, and process RSS reflects whole-process resident memory.
4. **In-memory `BytesIO` streaming:** Streaming benchmarks use `io.BytesIO` to isolate cryptographic and framing overhead from disk I/O.
5. **Reduced sample counts & host specificity:** Larger payloads use fewer iterations (`25` at `1MB`, `20` at `10MB`, `10` at `100MB`) to keep runtime and memory bounded, which increases sensitivity to OS scheduling/thermal variance on a Windows workstation. Do not compare numbers collected across different CPUs, OSes, Python builds, or library versions as equivalent.
