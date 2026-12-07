#!/usr/bin/env python3
"""
benchmarks/generate_charts.py
=============================

Generates pure-Python SVG charts from benchmarks/results/benchmark_results.json.
No external plotting libraries (e.g., matplotlib) are required.
"""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from typing import Any


def _esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def _find_metric(
    results: list[dict[str, Any]],
    category: str,
    target: str,
    operation: str,
    size_label: str | None = None,
) -> dict[str, Any] | None:
    for row in results:
        if (
            row["category"] == category
            and row["target"] == target
            and row["operation"] == operation
            and row.get("size_label") == size_label
        ):
            return row
    return None


def generate_keygen_kem_svg(data: dict[str, Any]) -> str:
    """Generate grouped bar chart of median latency (ms) for keygen, encap/derive, decap/recover."""
    env = data["environment"]
    results = data["results"]

    groups = [
        ("X25519 (primitive)", "primitive", "x25519", ("keygen", "encapsulate", "decapsulate")),
        ("ML-KEM-768 (primitive)", "primitive", "mlkem768", ("keygen", "encapsulate", "decapsulate")),
        ("ML-KEM-1024 (primitive)", "primitive", "mlkem1024", ("keygen", "encapsulate", "decapsulate")),
        ("classical_only (profile)", "profile", "classical_only", ("establish_keys", "derive_root_key", "recover_root_key")),
        ("hybrid_standard (profile)", "profile", "hybrid_standard", ("establish_keys", "derive_root_key", "recover_root_key")),
        ("hybrid_high (profile)", "profile", "hybrid_high", ("establish_keys", "derive_root_key", "recover_root_key")),
    ]
    series_labels = ["Keygen", "Encapsulate / Derive", "Decapsulate / Recover"]
    series_colors = ["#58a6ff", "#3fb950", "#d29922"]

    values: list[list[float | None]] = []
    max_val = 0.0
    for _, cat, target, ops in groups:
        row_vals: list[float | None] = []
        for op in ops:
            entry = _find_metric(results, cat, target, op)
            if entry and entry["status"] == "ok" and entry["stats"]:
                v = float(entry["stats"]["median_ms"])
                row_vals.append(v)
                if v > max_val:
                    max_val = v
            else:
                row_vals.append(None)
        values.append(row_vals)

    if max_val <= 0.0:
        max_val = 1.0

    W = 820
    H = 440
    MARGIN_L = 195
    MARGIN_R = 90
    BAR_W = W - MARGIN_L - MARGIN_R
    TOP_Y = 115
    GROUP_H = 44
    BAR_H = 10
    BAR_GAP = 3

    lines: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        f'  <rect width="{W}" height="{H}" rx="12" fill="#0d1117"/>',
        f'  <text x="{W//2}" y="34" text-anchor="middle" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="18" font-weight="700" fill="#e6edf3">CryptoFlex v{_esc(env.get("cryptoflex_version", ""))} — Keygen &amp; KEM Latency (Median ms)</text>',
        f'  <text x="{W//2}" y="56" text-anchor="middle" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="12" fill="#8b949e">Python {_esc(env.get("python_version", ""))} · {_esc(env.get("os", ""))} {_esc(env.get("machine", ""))} · Native PQC: {_esc(env.get("native_pqc_available", False))}</text>',
    ]

    # Legend
    lx = 195
    for label, col in zip(series_labels, series_colors):
        lines.append(f'  <rect x="{lx}" y="76" width="12" height="12" rx="2" fill="{col}"/>')
        lines.append(f'  <text x="{lx + 18}" y="86" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="11" fill="#e6edf3">{_esc(label)}</text>')
        lx += 165

    for gi, ((g_label, _, _, _), g_vals) in enumerate(zip(groups, values)):
        gy = TOP_Y + gi * GROUP_H
        lines.append(f'  <text x="{MARGIN_L - 12}" y="{gy + 20}" text-anchor="end" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="12" fill="#e6edf3">{_esc(g_label)}</text>')
        for si, (val, col) in enumerate(zip(g_vals, series_colors)):
            by = gy + si * (BAR_H + BAR_GAP)
            lines.append(f'  <rect x="{MARGIN_L}" y="{by}" width="{BAR_W}" height="{BAR_H}" rx="2" fill="#161b22"/>')
            if val is None:
                lines.append(f'  <text x="{MARGIN_L + 6}" y="{by + 9}" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="9" fill="#8b949e">unavailable</text>')
            else:
                fw = max(2, int(BAR_W * (val / max_val)))
                lines.append(f'  <rect x="{MARGIN_L}" y="{by}" width="{fw}" height="{BAR_H}" rx="2" fill="{col}"/>')
                lines.append(f'  <text x="{MARGIN_L + BAR_W + 8}" y="{by + 9}" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="10" fill="#8b949e">{val:.3f} ms</text>')

    fy = H - 30
    lines.append(f'  <line x1="32" y1="{fy - 14}" x2="{W - 32}" y2="{fy - 14}" stroke="#30363d" stroke-width="1"/>')
    lines.append(f'  <text x="{W//2}" y="{fy}" text-anchor="middle" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="10" fill="#6e7681">Local benchmark on {_esc(env.get("platform", ""))} (lower is faster). Do not compare across unlike hardware.</text>')
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def _streaming_median_tp(entry: dict[str, Any] | None) -> float | None:
    if not entry or entry.get("status") != "ok" or not entry.get("stats"):
        return None
    st = entry["stats"]
    val = st.get("median_throughput_mib_s")
    if val is None:
        val = st.get("throughput_mib_s")
    return float(val) if val is not None else None


def generate_streaming_throughput_svg(data: dict[str, Any]) -> str:
    """Generate grouped bar chart of streaming encrypt/decrypt median throughput (MiB/s)."""
    env = data["environment"]
    results = data["results"]

    profiles = [
        ("classical_only", "#58a6ff"),
        ("hybrid_standard", "#3fb950"),
        ("hybrid_high", "#a371f7"),
    ]
    ops = [
        ("encrypt_stream", "encrypt", 1.0),
        ("decrypt_stream", "decrypt", 0.55),
    ]
    sizes = ["1KB", "64KB", "1MB", "10MB", "100MB"]
    present_sizes = [
        s for s in sizes
        if any(
            _find_metric(results, "streaming", p, op, s) is not None
            for p, _ in profiles
            for op, _, _ in ops
        )
    ]
    if not present_sizes:
        present_sizes = ["1MB"]

    max_tp = 0.0
    for s in present_sizes:
        for p, _ in profiles:
            for op, _, _ in ops:
                tp = _streaming_median_tp(_find_metric(results, "streaming", p, op, s))
                if tp is not None:
                    max_tp = max(max_tp, tp)
    if max_tp <= 0.0:
        max_tp = 1.0

    W = 860
    BAR_H = 10
    BAR_GAP = 2
    GROUP_GAP = 14
    ROW_H = len(profiles) * len(ops) * (BAR_H + BAR_GAP) + GROUP_GAP
    TOP_Y = 128
    H = TOP_Y + len(present_sizes) * ROW_H + 64
    MARGIN_L = 130
    MARGIN_R = 130
    BAR_W = W - MARGIN_L - MARGIN_R

    lines: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        f'  <rect width="{W}" height="{H}" rx="12" fill="#0d1117"/>',
        f'  <text x="{W//2}" y="34" text-anchor="middle" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="18" font-weight="700" fill="#e6edf3">CryptoFlex v{_esc(env.get("cryptoflex_version", ""))} — Streaming AEAD Encrypt &amp; Decrypt Median Throughput (MiB/s)</text>',
        f'  <text x="{W//2}" y="56" text-anchor="middle" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="12" fill="#8b949e">Python {_esc(env.get("python_version", ""))} · {_esc(env.get("os", ""))} {_esc(env.get("machine", ""))} · io.BytesIO (64 KB chunks) · X-axis: MiB/s (median)</text>',
    ]

    lx = 125
    for p, col in profiles:
        lines.append(f'  <rect x="{lx}" y="76" width="12" height="12" rx="2" fill="{col}"/>')
        lines.append(f'  <text x="{lx + 18}" y="86" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="11" fill="#e6edf3">{_esc(p)}</text>')
        lx += 155
    lines.append(f'  <text x="{lx + 10}" y="86" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="11" fill="#8b949e">Solid = encrypt_stream · Faded = decrypt_stream</text>')

    lines.append(f'  <text x="{MARGIN_L}" y="110" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="10" fill="#8b949e">Payload Size</text>')
    lines.append(f'  <text x="{MARGIN_L + BAR_W // 2}" y="110" text-anchor="middle" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="10" fill="#8b949e">Median Throughput (MiB/s)</text>')

    for si, s_label in enumerate(present_sizes):
        sy = TOP_Y + si * ROW_H
        lines.append(f'  <text x="{MARGIN_L - 12}" y="{sy + 42}" text-anchor="end" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="12" font-weight="600" fill="#e6edf3">{_esc(s_label)}</text>')
        bar_idx = 0
        for p, col in profiles:
            for op, op_short, opacity in ops:
                by = sy + bar_idx * (BAR_H + BAR_GAP)
                bar_idx += 1
                lines.append(f'  <rect x="{MARGIN_L}" y="{by}" width="{BAR_W}" height="{BAR_H}" rx="2" fill="#161b22"/>')
                tp = _streaming_median_tp(_find_metric(results, "streaming", p, op, s_label))
                if tp is not None:
                    fw = max(2, int(BAR_W * (tp / max_tp)))
                    lines.append(f'  <rect x="{MARGIN_L}" y="{by}" width="{fw}" height="{BAR_H}" rx="2" fill="{col}" fill-opacity="{opacity}"/>')
                    lines.append(f'  <text x="{MARGIN_L + BAR_W + 8}" y="{by + 9}" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="9" fill="#8b949e">{op_short}: {tp:.1f} MiB/s</text>')
                else:
                    lines.append(f'  <text x="{MARGIN_L + 6}" y="{by + 9}" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="9" fill="#8b949e">{op_short}: unavailable</text>')

    fy = H - 24
    lines.append(f'  <line x1="32" y1="{fy - 16}" x2="{W - 32}" y2="{fy - 16}" stroke="#30363d" stroke-width="1"/>')
    lines.append(f'  <text x="{W//2}" y="{fy}" text-anchor="middle" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="10" fill="#6e7681">Higher MiB/s (median) is faster. All profiles use AES-256-GCM for bulk AEAD; differences reflect KEM/header setup and run-to-run variance, not faster AES-GCM.</text>')
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def generate_charts(input_json: Path, out_dir: Path) -> dict[str, Path]:
    data = json.loads(input_json.read_text(encoding="utf-8"))
    out_dir.mkdir(parents=True, exist_ok=True)
    p1 = out_dir / "latency_keygen_kem.svg"
    p2 = out_dir / "throughput_streaming.svg"
    p1.write_text(generate_keygen_kem_svg(data), encoding="utf-8")
    p2.write_text(generate_streaming_throughput_svg(data), encoding="utf-8")
    return {"latency_keygen_kem": p1, "throughput_streaming": p2}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate SVG benchmark charts.")
    parser.add_argument(
        "--input",
        type=Path,
        default=Path(__file__).resolve().parent / "results" / "benchmark_results.json",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "results",
    )
    args = parser.parse_args(argv)
    paths = generate_charts(args.input, args.output_dir)
    for k, p in paths.items():
        print(f"Wrote {k}: {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
