# CryptoFlex Performance Benchmark Summary

## Environment

| Field | Value |
|---|---|
| Timestamp (UTC) | `2026-12-07T13:34:39Z` |
| Git Commit | `d2098dfa2397f98354a9d40227f9c1580a8f969d` |
| CryptoFlex Version | `0.5.5` |
| Python | `3.11.0 (CPython)` |
| Platform | `Windows-10-10.0.26300-SP0` |
| Machine / CPU | `AMD64` / `AMD64 Family 25 Model 117 Stepping 2, AuthenticAMD` (`12` logical CPUs) |
| `cryptography` | `50.0.2` |
| `liboqs-python` / `liboqs` | `0.16.0` / `0.16.0` |
| Native PQC Available | `True` |

## Results

| Category | Target | Operation | Size | Status | N | Median (ms) | Mean (ms) | Stddev (ms) | p95 (ms) | p99 (ms) | Median Throughput (MiB/s) | Mean Throughput (MiB/s) | Python Peak Heap (MiB) |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| primitive | `x25519` | `keygen` | - | ok | 50 | 0.0561 | 0.0589 | 0.0076 | 0.0722 | 0.0898 | - | - | 0.000 |
| primitive | `x25519` | `encapsulate` | - | ok | 50 | 0.1121 | 0.1212 | 0.0273 | 0.1472 | 0.2245 | - | - | 0.000 |
| primitive | `x25519` | `decapsulate` | - | ok | 50 | 0.0538 | 0.0546 | 0.0025 | 0.0597 | 0.0644 | - | - | 0.000 |
| primitive | `mlkem768` | `keygen` | - | ok | 50 | 0.3662 | 0.3867 | 0.0660 | 0.4453 | 0.6921 | - | - | 0.012 |
| primitive | `mlkem768` | `encapsulate` | - | ok | 50 | 0.4456 | 0.4763 | 0.1158 | 0.6253 | 0.9338 | - | - | 0.018 |
| primitive | `mlkem768` | `decapsulate` | - | ok | 50 | 0.5088 | 0.5413 | 0.0949 | 0.7134 | 0.9525 | - | - | 0.008 |
| primitive | `mlkem1024` | `keygen` | - | ok | 50 | 0.5885 | 0.5807 | 0.1330 | 0.7542 | 1.0004 | - | - | 0.014 |
| primitive | `mlkem1024` | `encapsulate` | - | ok | 50 | 0.6637 | 0.7019 | 0.0909 | 0.8921 | 1.0539 | - | - | 0.015 |
| primitive | `mlkem1024` | `decapsulate` | - | ok | 50 | 0.7726 | 0.7916 | 0.1089 | 0.9965 | 1.1864 | - | - | 0.009 |
| profile | `classical_only` | `establish_keys` | - | ok | 50 | 0.0651 | 0.0658 | 0.0024 | 0.0705 | 0.0758 | - | - | 0.001 |
| profile | `classical_only` | `derive_root_key` | - | ok | 50 | 0.1397 | 0.1414 | 0.0063 | 0.1493 | 0.1654 | - | - | 0.001 |
| profile | `classical_only` | `recover_root_key` | - | ok | 50 | 0.0745 | 0.0766 | 0.0098 | 0.0825 | 0.1145 | - | - | 0.001 |
| one_shot | `classical_only` | `encrypt` | 1KB | ok | 50 | 0.1531 | 0.1476 | 0.0641 | 0.1688 | 0.3657 | 6.38 | 6.62 | 0.006 |
| one_shot | `classical_only` | `decrypt` | 1KB | ok | 50 | 0.0809 | 0.0867 | 0.0134 | 0.1150 | 0.1367 | 12.06 | 11.27 | 0.007 |
| one_shot | `classical_only` | `encrypt` | 64KB | ok | 50 | 0.1643 | 0.1614 | 0.0256 | 0.1846 | 0.2207 | 380.29 | 387.23 | 0.129 |
| one_shot | `classical_only` | `decrypt` | 64KB | ok | 50 | 0.1038 | 0.1047 | 0.0026 | 0.1091 | 0.1142 | 601.83 | 596.98 | 0.130 |
| one_shot | `classical_only` | `encrypt` | 1MB | ok | 25 | 1.2218 | 1.2256 | 0.1193 | 1.3849 | 1.4062 | 818.46 | 815.95 | 2.004 |
| one_shot | `classical_only` | `decrypt` | 1MB | ok | 25 | 1.1237 | 1.1717 | 0.1453 | 1.4815 | 1.6166 | 889.92 | 853.47 | 2.005 |
| one_shot | `classical_only` | `encrypt` | 10MB | ok | 20 | 11.6337 | 11.8044 | 1.8752 | 14.9788 | 16.7437 | 859.57 | 847.14 | 20.004 |
| one_shot | `classical_only` | `decrypt` | 10MB | ok | 20 | 9.1339 | 9.2345 | 0.5817 | 10.0161 | 10.4276 | 1094.82 | 1082.89 | 20.005 |
| streaming | `classical_only` | `encrypt_stream` | 1KB | ok | 50 | 0.1477 | 0.1577 | 0.0258 | 0.2205 | 0.2468 | 6.61 | 6.19 | 0.007 |
| streaming | `classical_only` | `decrypt_stream` | 1KB | ok | 50 | 0.0945 | 0.1184 | 0.0603 | 0.2419 | 0.3519 | 10.34 | 8.25 | 0.010 |
| streaming | `classical_only` | `encrypt_stream` | 64KB | ok | 50 | 0.1594 | 0.1733 | 0.0351 | 0.2346 | 0.3190 | 392.10 | 360.55 | 0.138 |
| streaming | `classical_only` | `decrypt_stream` | 64KB | ok | 50 | 0.1235 | 0.1268 | 0.0094 | 0.1448 | 0.1545 | 506.28 | 492.73 | 0.326 |
| streaming | `classical_only` | `encrypt_stream` | 1MB | ok | 25 | 1.5530 | 1.6020 | 0.1250 | 1.8687 | 1.8967 | 643.92 | 624.21 | 1.255 |
| streaming | `classical_only` | `decrypt_stream` | 1MB | ok | 25 | 2.0542 | 2.0789 | 0.0948 | 2.2402 | 2.3616 | 486.81 | 481.01 | 1.557 |
| streaming | `classical_only` | `encrypt_stream` | 10MB | ok | 20 | 31.1168 | 31.3813 | 0.8719 | 33.0290 | 33.6476 | 321.37 | 318.66 | 11.023 |
| streaming | `classical_only` | `decrypt_stream` | 10MB | ok | 20 | 34.7585 | 36.3590 | 3.6017 | 43.5748 | 43.6925 | 287.70 | 275.04 | 11.408 |
| streaming | `classical_only` | `encrypt_stream` | 100MB | ok | 10 | 236.7069 | 255.4546 | 48.3789 | 338.1223 | 370.8991 | 422.46 | 391.46 | 104.147 |
| streaming | `classical_only` | `decrypt_stream` | 100MB | ok | 10 | 248.7022 | 253.1825 | 10.5356 | 269.8224 | 271.6490 | 402.09 | 394.97 | 104.642 |
| profile | `hybrid_standard` | `establish_keys` | - | ok | 50 | 0.4424 | 0.5009 | 0.1465 | 0.7984 | 1.0595 | - | - | 0.013 |
| profile | `hybrid_standard` | `derive_root_key` | - | ok | 50 | 0.6041 | 0.6565 | 0.1330 | 0.9545 | 1.0854 | - | - | 0.018 |
| profile | `hybrid_standard` | `recover_root_key` | - | ok | 50 | 0.5973 | 0.6257 | 0.0708 | 0.7246 | 0.9159 | - | - | 0.010 |
| one_shot | `hybrid_standard` | `encrypt` | 1KB | ok | 50 | 0.6297 | 0.6533 | 0.0766 | 0.7760 | 0.9468 | 1.55 | 1.49 | 0.018 |
| one_shot | `hybrid_standard` | `decrypt` | 1KB | ok | 50 | 0.6287 | 0.6453 | 0.1032 | 0.7575 | 1.0345 | 1.55 | 1.51 | 0.013 |
| one_shot | `hybrid_standard` | `encrypt` | 64KB | ok | 50 | 0.6337 | 0.6835 | 0.1274 | 1.0062 | 1.1444 | 98.63 | 91.45 | 0.141 |
| one_shot | `hybrid_standard` | `decrypt` | 64KB | ok | 50 | 0.6399 | 0.6537 | 0.0369 | 0.7337 | 0.7757 | 97.68 | 95.62 | 0.136 |
| one_shot | `hybrid_standard` | `encrypt` | 1MB | ok | 25 | 1.4099 | 1.4429 | 0.1211 | 1.7158 | 1.8097 | 709.27 | 693.06 | 2.016 |
| one_shot | `hybrid_standard` | `decrypt` | 1MB | ok | 25 | 1.3841 | 1.4247 | 0.1708 | 1.5730 | 2.0545 | 722.49 | 701.88 | 2.011 |
| one_shot | `hybrid_standard` | `encrypt` | 10MB | ok | 20 | 8.1376 | 8.1747 | 0.4365 | 8.7963 | 9.1846 | 1228.87 | 1223.28 | 20.016 |
| one_shot | `hybrid_standard` | `decrypt` | 10MB | ok | 20 | 7.5436 | 7.3753 | 0.6270 | 8.1493 | 8.1586 | 1325.63 | 1355.88 | 20.011 |
| streaming | `hybrid_standard` | `encrypt_stream` | 1KB | ok | 50 | 0.6331 | 0.6840 | 0.1505 | 0.9479 | 1.3193 | 1.54 | 1.43 | 0.022 |
| streaming | `hybrid_standard` | `decrypt_stream` | 1KB | ok | 50 | 0.6455 | 0.6913 | 0.1121 | 0.9786 | 1.1041 | 1.51 | 1.41 | 0.018 |
| streaming | `hybrid_standard` | `encrypt_stream` | 64KB | ok | 50 | 0.6512 | 0.7275 | 0.1616 | 1.1291 | 1.1608 | 95.98 | 85.91 | 0.152 |
| streaming | `hybrid_standard` | `decrypt_stream` | 64KB | ok | 50 | 0.6795 | 0.7088 | 0.0793 | 0.8894 | 0.9991 | 91.98 | 88.18 | 0.331 |
| streaming | `hybrid_standard` | `encrypt_stream` | 1MB | ok | 25 | 2.1259 | 2.1932 | 0.1984 | 2.6282 | 2.7266 | 470.39 | 455.95 | 1.268 |
| streaming | `hybrid_standard` | `decrypt_stream` | 1MB | ok | 25 | 2.3893 | 2.4667 | 0.1989 | 2.8215 | 2.9005 | 418.53 | 405.40 | 1.562 |
| streaming | `hybrid_standard` | `encrypt_stream` | 10MB | ok | 20 | 22.0054 | 22.1284 | 0.8256 | 22.7724 | 24.8269 | 454.43 | 451.91 | 11.037 |
| streaming | `hybrid_standard` | `decrypt_stream` | 10MB | ok | 20 | 24.1275 | 24.4948 | 0.9029 | 26.3765 | 26.8753 | 414.46 | 408.25 | 11.413 |
| streaming | `hybrid_standard` | `encrypt_stream` | 100MB | ok | 10 | 279.2015 | 285.3627 | 17.7704 | 315.0077 | 316.4979 | 358.16 | 350.43 | 104.160 |
| streaming | `hybrid_standard` | `decrypt_stream` | 100MB | ok | 10 | 304.5991 | 311.0598 | 17.8890 | 339.0870 | 344.8581 | 328.30 | 321.48 | 104.648 |
| profile | `hybrid_high` | `establish_keys` | - | ok | 50 | 0.6053 | 0.6441 | 0.1027 | 0.8972 | 1.0194 | - | - | 0.014 |
| profile | `hybrid_high` | `derive_root_key` | - | ok | 50 | 0.7580 | 0.7827 | 0.0584 | 0.9088 | 0.9681 | - | - | 0.016 |
| profile | `hybrid_high` | `recover_root_key` | - | ok | 50 | 0.8173 | 0.8803 | 0.1715 | 1.2696 | 1.4797 | - | - | 0.011 |
| one_shot | `hybrid_high` | `encrypt` | 1KB | ok | 50 | 0.7894 | 0.8281 | 0.1322 | 1.0934 | 1.2579 | 1.24 | 1.18 | 0.017 |
| one_shot | `hybrid_high` | `decrypt` | 1KB | ok | 50 | 0.8177 | 0.8507 | 0.0902 | 1.0822 | 1.1740 | 1.19 | 1.15 | 0.014 |
| one_shot | `hybrid_high` | `encrypt` | 64KB | ok | 50 | 0.8182 | 0.8528 | 0.1237 | 1.0042 | 1.3923 | 76.39 | 73.29 | 0.138 |
| one_shot | `hybrid_high` | `decrypt` | 64KB | ok | 50 | 0.8460 | 0.9103 | 0.1712 | 1.3261 | 1.5349 | 73.88 | 68.66 | 0.137 |
| one_shot | `hybrid_high` | `encrypt` | 1MB | ok | 25 | 1.6389 | 1.7447 | 0.2530 | 2.3382 | 2.3538 | 610.17 | 573.17 | 2.013 |
| one_shot | `hybrid_high` | `decrypt` | 1MB | ok | 25 | 1.6333 | 1.6822 | 0.1351 | 1.7462 | 2.1641 | 612.26 | 594.47 | 2.012 |
| one_shot | `hybrid_high` | `encrypt` | 10MB | ok | 20 | 10.2117 | 10.2803 | 0.4718 | 11.0506 | 11.4659 | 979.27 | 972.74 | 20.014 |
| one_shot | `hybrid_high` | `decrypt` | 10MB | ok | 20 | 10.5592 | 10.6047 | 0.3539 | 11.1646 | 11.2037 | 947.04 | 942.97 | 20.012 |
| streaming | `hybrid_high` | `encrypt_stream` | 1KB | ok | 50 | 0.8015 | 0.8196 | 0.0515 | 0.9273 | 0.9881 | 1.22 | 1.19 | 0.020 |
| streaming | `hybrid_high` | `decrypt_stream` | 1KB | ok | 50 | 0.8316 | 0.8711 | 0.1257 | 1.0408 | 1.3687 | 1.17 | 1.12 | 0.020 |
| streaming | `hybrid_high` | `encrypt_stream` | 64KB | ok | 50 | 0.8326 | 0.9382 | 0.2201 | 1.3408 | 1.6694 | 75.07 | 66.62 | 0.150 |
| streaming | `hybrid_high` | `decrypt_stream` | 64KB | ok | 50 | 0.8870 | 0.9925 | 0.2171 | 1.4672 | 1.6768 | 70.46 | 62.97 | 0.332 |
| streaming | `hybrid_high` | `encrypt_stream` | 1MB | ok | 25 | 2.4585 | 2.5577 | 0.2527 | 3.1927 | 3.2673 | 406.75 | 390.97 | 1.266 |
| streaming | `hybrid_high` | `decrypt_stream` | 1MB | ok | 25 | 2.5413 | 2.6713 | 0.2892 | 3.3644 | 3.4234 | 393.50 | 374.35 | 1.563 |
| streaming | `hybrid_high` | `encrypt_stream` | 10MB | ok | 20 | 22.2001 | 22.2363 | 0.6570 | 23.3216 | 23.8342 | 450.45 | 449.71 | 11.034 |
| streaming | `hybrid_high` | `decrypt_stream` | 10MB | ok | 20 | 24.4910 | 24.7255 | 1.1561 | 26.5777 | 28.2036 | 408.31 | 404.44 | 11.414 |
| streaming | `hybrid_high` | `encrypt_stream` | 100MB | ok | 10 | 290.1050 | 296.1781 | 22.0643 | 329.9283 | 352.2434 | 344.70 | 337.63 | 104.158 |
| streaming | `hybrid_high` | `decrypt_stream` | 100MB | ok | 10 | 272.6010 | 278.5766 | 19.9596 | 314.5310 | 319.2824 | 366.84 | 358.97 | 104.649 |

## Notes & Limitations

- Results apply strictly to the disclosed hardware, OS, Python, `cryptography`, and `liboqs` versions above.
- `tracemalloc` measures CPython heap allocations only and does not capture native C library allocations (OpenSSL / `liboqs`).
- Streaming benchmarks use `io.BytesIO` to isolate cryptographic and framing overhead from host disk I/O.
- Standalone `ML-KEM-768` and `ML-KEM-1024` are benchmarked at the `PQCSource` primitive layer because `PROFILES` defines only `classical_only`, `hybrid_standard`, and `hybrid_high`.
