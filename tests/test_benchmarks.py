import csv
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from benchmarks.generate_charts import generate_charts
from benchmarks.run_benchmarks import (
    _unavailable_entry,
    compute_stats,
    percentile_linear,
    run_suite,
    write_outputs,
)


def test_percentile_linear_deterministic():
    vals = [1.0, 2.0, 3.0, 4.0, 5.0]
    assert percentile_linear(vals, 0.0) == 1.0
    assert percentile_linear(vals, 50.0) == 3.0
    assert percentile_linear(vals, 95.0) == 4.8
    assert percentile_linear(vals, 100.0) == 5.0
    assert percentile_linear([42.0], 99.0) == 42.0


def test_compute_stats_exact_values():
    # 1ms, 2ms, 3ms, 4ms in nanoseconds
    samples_ns = [1_000_000, 2_000_000, 3_000_000, 4_000_000]
    st = compute_stats(samples_ns, payload_bytes=1024 * 1024)
    assert st["iterations"] == 4
    assert st["min_ms"] == 1.0
    assert st["median_ms"] == 2.5
    assert st["mean_ms"] == 2.5
    assert round(st["stddev_ms"], 6) == round((5.0 / 3.0) ** 0.5, 6)
    assert round(st["p95_ms"], 6) == 3.85
    assert round(st["p99_ms"], 6) == 3.97
    assert st["max_ms"] == 4.0
    assert round(st["ops_per_sec"], 6) == 400.0
    assert round(st["median_throughput_mib_s"], 6) == 400.0
    assert round(st["throughput_mib_s"], 6) == 400.0


def test_compute_stats_single_sample_stddev_zero():
    st = compute_stats([2_000_000])
    assert st["iterations"] == 1
    assert st["stddev_ms"] == 0.0
    assert st["median_ms"] == 2.0


def test_unavailable_entry_is_not_zero():
    entry = _unavailable_entry("primitive", "mlkem768", "keygen")
    assert entry["status"] == "unavailable"
    assert entry["stats"] is None
    assert entry["memory"] is None


def test_json_csv_consistency_and_svg_validity(tmp_path: Path):
    data = {
        "schema_version": 1,
        "environment": {
            "timestamp_utc": "2026-12-07T00:00:00Z",
            "git_commit": "0" * 40,
            "cryptoflex_version": "0.5.5",
            "python_version": "3.11.0",
            "python_implementation": "CPython",
            "platform": "TestOS",
            "os": "TestOS",
            "os_release": "1.0",
            "machine": "AMD64",
            "processor": "TestCPU",
            "cpu_count": 4,
            "cryptography_version": "50.0.2",
            "liboqs_python_version": None,
            "liboqs_c_version": None,
            "cryptoflex_disable_pqc_env": None,
            "native_pqc_available": False,
            "enabled_profiles": {"classical_only": True, "hybrid_standard": False, "hybrid_high": False},
        },
        "results": [
            {
                "category": "primitive",
                "target": "x25519",
                "operation": "keygen",
                "size_label": None,
                "size_bytes": None,
                "status": "ok",
                "reason": None,
                "stats": compute_stats([1_000_000, 2_000_000]),
                "memory": {
                    "iterations": 1,
                    "python_tracemalloc_peak_bytes": 1024,
                    "python_tracemalloc_peak_mib": 1024 / (1024 * 1024),
                    "process_rss_before_bytes": 10000,
                    "process_rss_after_bytes": 10000,
                },
                "raw_samples_ms": [1.0, 2.0],
            },
            _unavailable_entry("primitive", "mlkem768", "keygen"),
            {
                "category": "streaming",
                "target": "classical_only",
                "operation": "encrypt_stream",
                "size_label": "1MB",
                "size_bytes": 1024 * 1024,
                "status": "ok",
                "reason": None,
                "stats": compute_stats([2_000_000, 4_000_000], payload_bytes=1024 * 1024),
                "memory": {
                    "iterations": 1,
                    "python_tracemalloc_peak_bytes": 2048,
                    "python_tracemalloc_peak_mib": 2048 / (1024 * 1024),
                    "process_rss_before_bytes": 10000,
                    "process_rss_after_bytes": 12000,
                },
                "raw_samples_ms": [2.0, 4.0],
            },
            {
                "category": "streaming",
                "target": "classical_only",
                "operation": "decrypt_stream",
                "size_label": "1MB",
                "size_bytes": 1024 * 1024,
                "status": "ok",
                "reason": None,
                "stats": compute_stats([2_000_000, 4_000_000], payload_bytes=1024 * 1024),
                "memory": {
                    "iterations": 1,
                    "python_tracemalloc_peak_bytes": 2048,
                    "python_tracemalloc_peak_mib": 2048 / (1024 * 1024),
                    "process_rss_before_bytes": 10000,
                    "process_rss_after_bytes": 12000,
                },
                "raw_samples_ms": [2.0, 4.0],
            },
        ],
    }

    paths = write_outputs(data, tmp_path)
    loaded = json.loads(paths["json"].read_text(encoding="utf-8"))
    with open(paths["csv"], "r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == len(loaded["results"])
    assert rows[1]["status"] == "unavailable"
    assert rows[1]["median_ms"] == ""
    assert rows[1]["median_throughput_mib_s"] == ""
    assert float(rows[0]["median_ms"]) == loaded["results"][0]["stats"]["median_ms"]
    assert float(rows[2]["median_throughput_mib_s"]) == round(loaded["results"][2]["stats"]["median_throughput_mib_s"], 3)
    assert float(rows[2]["throughput_mib_s"]) == round(loaded["results"][2]["stats"]["throughput_mib_s"], 3)

    svg_paths = generate_charts(paths["json"], tmp_path)
    for svg_file in svg_paths.values():
        root = ET.parse(svg_file).getroot()
        assert root.tag == "{http://www.w3.org/2000/svg}svg"
    streaming_svg = svg_paths["throughput_streaming"].read_text(encoding="utf-8")
    assert "encrypt:" in streaming_svg
    assert "decrypt:" in streaming_svg


def test_run_suite_with_pqc_disabled_marks_unavailable(monkeypatch):
    monkeypatch.setenv("CRYPTOFLEX_DISABLE_PQC", "1")
    data = run_suite(
        base_iterations=2,
        one_shot_sizes={"1KB": 1024},
        streaming_sizes={"1KB": 1024},
        quick=True,
    )
    assert data["environment"]["native_pqc_available"] is False
    results = data["results"]

    for target in ("mlkem768", "mlkem1024", "hybrid_standard", "hybrid_high"):
        matching = [r for r in results if r["target"] == target]
        assert matching, f"Expected entries for {target}"
        for entry in matching:
            assert entry["status"] == "unavailable"
            assert entry["stats"] is None
            assert entry["memory"] is None

    for target in ("x25519", "classical_only"):
        matching = [r for r in results if r["target"] == target]
        assert matching, f"Expected entries for {target}"
        for entry in matching:
            assert entry["status"] == "ok"
            assert entry["stats"] is not None
