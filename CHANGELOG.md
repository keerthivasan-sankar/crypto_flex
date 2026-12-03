# Changelog

This project uses [Semantic Versioning](https://semver.org/). Because
`cryptoflex` writes a versioned on-disk header (`FORMAT_VERSION` in
`cryptoflex/header.py`), this changelog tracks **two separate version
numbers** that don't necessarily move together:

- **Package version** (`pyproject.toml`) - normal semver for the
  Python API surface.
- **Header format version** (`FORMAT_VERSION`) - only bumped when the
  on-disk byte layout changes. A header format bump is a breaking
  change for anyone with existing encrypted files and will always be
  called out explicitly here.

## [0.5.5] - 2026-12-02

### Supply Chain & SBOM Hardening
- **CycloneDX 1.5 Runtime SBOM Generation**: Implemented separate generation of Base Runtime (`dist/SBOM.json`) and PQC Runtime (`dist/SBOM-pqc.json`) SBOMs in release CI (`.github/workflows/build-wheels.yml`), using clean isolated virtual environments (`.sbom_runtime` and `.sbom_pqc`) that install the built pure-Python wheel (`cryptoflex-0.5.5-py3-none-any.whl`).
- **Deterministic SBOM Normalization (`scripts/normalize_sbom.py`)**:
  - Removed installer/bootstrap packages (`pip`, `setuptools`, `wheel`) that are environment artifacts introduced by `python -m venv` rather than runtime application dependencies.
  - Pruned dependency edges originating from bootstrap packages (e.g. `setuptools -> pip` introduced by setuptools testing metadata).
  - Established explicit empty dependency arrays (`"dependsOn": []`) for terminal leaf packages (e.g. `pycparser`, `liboqs-python`) to conform to CycloneDX 1.5 dependency graph semantics.
  - Added strict refusal (`NormalizationRefused`, exit code 2) if any non-bootstrap component depends on a bootstrap package, preventing inadvertent omission of true runtime dependencies.
  - Guaranteed deterministic, idempotent formatting preserving key order, 2-space indentation, line endings, and trailing newlines.
- **Fail-Closed SBOM Verifier (`scripts/verify_sbom.py`)**:
  - Validates documents against the official CycloneDX 1.5 Draft-07 JSON schema (`scripts/bom-1.5.schema.json`), failing closed if `jsonschema` is unavailable.
  - Validates unique component `bom-ref` registry and rejects duplicate or missing identifiers.
  - Enforces dependency graph completeness: requires explicit dependency entries for all registered components and explicit `"dependsOn": []` for leaves.
  - Validates graph reachability from the root component via BFS traversal, rejecting disconnected or orphan components.
  - Enforces required direct runtime dependencies on root (`cryptography` for Base; `cryptography` and `liboqs-python` for PQC).
  - Performs strict two-way inventory reconciliation against target environments via `pip list --format=json` (`installed_runtime == sbom_components`).
  - Detects and rejects build/scanner tooling contamination (`SCANNER_PACKAGES`).
- **CI Pipeline Integration & Enforcement**:
  - Pinned SBOM tooling in `.github/workflows/build-wheels.yml` (`cyclonedx-bom==4.1.2`, `jsonschema==4.23.0`, `pip==26.2.1`).
  - Added `pip install jsonschema==4.23.0` to CI test workflows (`.github/workflows/tests.yml`) across Python 3.10, 3.11, and 3.12 matrices.
  - Enforced that both Base and PQC SBOMs must be generated, normalized, and verified before `SHA256SUMS.txt` generation and artifact upload.
  - Added automated GitHub Actions build provenance attestations (`actions/attest-build-provenance`).

### Build & Packaging Integrity
- **Reproducibility Verification Hard Gate**: Verified byte-for-byte reproducibility of wheel and sdist outputs via `scripts/verify_reproducibility.py` within the controlled release pipeline.
- **Release Metadata**: Automated generation of `dist/metadata.json` binding commit SHA, commit timestamp (`SOURCE_DATE_EPOCH`), toolchain versions, and artifact hashes.
- **Reproducibility Tooling & Diagnostics**: Updated `scripts/reproduce_release.py` with Windows CryptoAPI CA-bundle helper (`ensure_windows_system_ca_bundle()`) and packaging diagnostics; URL/redirect validation lives in `.github/workflows/verify-reproducibility.yml`.
- **Pre-tag Candidate Validation**: Verified candidate build on `main` at commit `f4bc71d2a55f6037585c19887901bff24653d760` (Build Package run `45432803464`). Candidate artifacts generated and attested. Superseded by the tagged release below.
- **Release Validation**: Tag `v0.5.5` (annotated) points at merge commit `2c0a3f2f75b8b785837abad2c09dae0e146a2101` (PR #21: gated provenance attestation to tag pushes, added `jsonschema==4.23.0` to the dev extra, and made one SBOM-verifier test assert its error text). Build Package run `46669734062` (push on `v0.5.5`) produced the attested wheel and sdist. Wheel SHA256 `d05c0e10583b260394bf7c4c784c338844510f01a01a7f61384b13bc35deda62`; sdist SHA256 `36233e09a1639af8be79e3704ee11caf8e9d3d185dc04ad8f029458cfe99596f`. CI on the release commit: `tests` 5/5 jobs passed (Python 3.10-3.12: 269 passed, 22 skipped; with real PQC: 287 passed, 4 skipped; reproducibility passed), plus Windows CA Bundle Validation, Dependency Graph and both Build Package runs. Local run without liboqs: 273 passed, 18 skipped.

## [0.5.4] - September 2026

### Security / Build Integrity Fix
- **Remove `--trusted-host` from `prepare_fresh_build_environment()`**
  ([`scripts/verify_reproducibility.py`](scripts/verify_reproducibility.py)):
  Removed the three `--trusted-host pypi.org`, `--trusted-host files.pythonhosted.org`,
  and `--trusted-host pypi.python.org` arguments that were passed to pip during fresh
  isolated build environment setup. These flags are unnecessary on the GitHub Actions
  runner (which has a correctly configured CA bundle) and unnecessarily weaken normal
  HTTPS certificate verification. Normal TLS verification is now used unconditionally.
- No certificate-bypass mechanism was substituted.
- **Reproducibility Scope**: CryptoFlex v0.5.4 is reproducible within the controlled GitHub Actions build environment using the pinned build toolchain and isolated build environments. The release hard gate verifies:
  - deterministic wheel output within the controlled build procedure
  - deterministic raw sdist output within the controlled build procedure
  - parity between the verifier rebuild and the release-run reference artifacts
  This verification does not constitute independent multi-machine reproduction, an independent cryptographic audit, or a formal supply-chain security certification.
- **Independent Reproduction Framework**: Documented the independent multi-machine reproduction procedure and evidence template in [`docs/PACKAGING.md`](docs/PACKAGING.md#3-independent-multi-machine-reproduction-procedure) and provided the reproduction helper [`scripts/reproduce_release.py`](scripts/reproduce_release.py). Defined the distinction between controlled pipeline reproducibility and genuine independent reproduction.
- **Final Reproduction Helper Tooling**: Updated [`scripts/reproduce_release.py`](scripts/reproduce_release.py) with a build-time backend wrapper hook that canonicalizes packaging serialization attributes (line endings in metadata files, wheel file permission attributes `create_system=3`, `external_attr`, and sdist gzip container `OS=0x03` Unix).
- **Controlled Parity Verified**: Achieved 100% byte-for-byte wheel parity (`cryptoflex-0.5.4-py3-none-any.whl`, 43,924 bytes, SHA-256 `97c74a58487766c987d4be413d7905bfa9101ccdcbceeec64c9df7406aa62794`), decompressed raw TAR payload byte parity (358,400 bytes, SHA-256 `7d446aea2adcb9a784cb01eb8a3e28764879e6ed39f6a06941dc5fb09b618368`), and gzip container header parity under the controlled reproduction procedure.
- **Cryptographic Code Unchanged**: Re-confirmed that no cryptographic algorithms, key derivations, wire format rules, or security implementation code were altered for this tooling work.
- **Developer Troubleshooting Note**: If local development environments (e.g., Windows) encounter CA certificate verification issues during fresh virtual environment creation, they should be resolved via the machine's trusted certificate store or network configuration rather than disabling TLS verification.

### Validation
- pytest: 194 collected, 194 passed, 0 failed, 0 skipped
- `python -m py_compile scripts/verify_reproducibility.py`: PASS
- `git diff --check`: PASS
- Only `scripts/verify_reproducibility.py`, `pyproject.toml`, `README.md`, and
  `CHANGELOG.md` changed; no source code, cryptographic implementation, tests,
  CI workflow logic, or packaging configuration modified.

## [0.5.3] - September 2026

### Security / Hardening
- strengthened malformed ML-KEM ciphertext validation/testing
- improved adversarial validation coverage
- narrowed security documentation claims where appropriate
- documented memory-hygiene and security limitations accurately

### Reproducibility / Build Integrity
- CryptoFlex reproducibility verification hardening completed
- current main commit: `a5cb9d80c16b25624243ad1f791c0186afdd7e00` (`origin/main` synchronized)
- reference build uses a fresh isolated virtual environment (`.build_venv`)
- pinned build toolchain:
  - pip 26.2.1
  - build 1.6.0
  - setuptools 84.0.0
  - wheel 0.48.0
- source tree extraction uses tracked Git content through git archive
- SOURCE_DATE_EPOCH is derived from the resolved commit timestamp
- byte-for-byte reproducibility verification for wheel and sdist artifacts:
  - wheel reproducibility: verified
  - raw sdist reproducibility: verified
  - normalized sdist diagnostic: verified
  - reference artifact parity: verified

### Supply Chain / SBOM
- clarified build-environment SBOM scope
- explicitly distinguished build-environment SBOM from product/runtime SBOM
- documented external native liboqs boundary
- GitHub Actions Build Package workflow (Run ID: 36008675386, Result: SUCCESS):
  - Verify Reproducibility hard release gate: SUCCESS
  - CycloneDX SBOM generation: SUCCESS
  - SHA256SUMS generation: SUCCESS
  - Provenance attestation: SUCCESS
  - Artifact upload: SUCCESS

### Validation & Release Audit
- local test result: 194 collected, 176 passed, 18 skipped, 0 failed
- the 18 skipped tests are related to the optional native liboqs PQC backend not being installed locally
- py_compile (`scripts/verify_reproducibility.py`): PASS
- git diff --check: PASS
- tracked secret/token scan: PASS
- absolute local-path scan: PASS

## [0.5.2] - Release Candidate

### PR 2 Targeted Security Hardening (Discussion #2534 Remediation)
- **Review Remediation**: Addressed community feedback and reviewer comments from Mahidul Haque and Michael Baentsch (dated 6 Sept and 11 Sept 2026).
- **CI Hardening**: Restored exact SHA-pinning for GitHub Actions (`checkout`, `setup-python`, `upload-artifact`). Introduced genuine two-build reproducibility verification failing closed on divergence, and generated `SHA256SUMS.txt`. Configured provenance attestation (`actions/attest-build-provenance@v1`). Remote execution of provenance generation is not verified.
- **Claim Accuracy**: Softened combiner documentation to clarify it is a project-specific construction without formal proof. Conducted repository-wide timing-language audit, correctly classifying limitations and softening unsupported guarantees (e.g., removing absolute side-channel resistance claims).

### Fixes for community feedback (Discussion #2534) - Round 2
- **Authenticated Stream Framing**: Completely rewrote the `cryptoflex.streaming` wire format. Every frame is now strongly typed (`DATA` or `FINAL`). Stream termination is enforced via a mandatory AES-GCM authenticated `FINAL` frame, fixing the `CRYPTO-STREAM-01` truncation vulnerability. Legacy streams using the unauthenticated `0x00000000` marker are rejected.
- **Strict Policy Enforcement**: `PolicyEngine` now explicitly returns `degraded=True` when a profile contains mixed `approved` and `deprecated` components. Any component marked `disallowed` or `unknown` causes immediate hard rejection.
- **Strict Keystore Integrity**: `export_keyset_bytes` performs structural consistency checks before writing to disk. `import_keyset_bytes` strictly validates base64 key payloads and `profile_id` presence in `PROFILES`.
- **CLI Safety**: Added path aliasing checks to `cryptoflex encrypt/decrypt/migrate` to prevent accidental destructive overwrites if `--in` and `--out` resolve to the same file.

### Release Hardening & Verification
- **Dependency Security Floor**: Raised `cryptography` dependency baseline to `>=50.0.0,<51.0.0`.
- **CI Verification**: Aligned minimum-version compatibility verification to `cryptography==50.0.0`.
- **Validation Evidence**: Confirmed 138 automated tests passing and 10/10 `verify_local.py` checks passing.
- **Build Readiness**: Successfully verified package build producing sdist and wheel without environmental bypasses.
- **Documentation Alignment**: Re-aligned repository to honest "Release Candidate" status, preserving research-prototype positioning and existing security hardening restrictions.

## [0.5.1] - 2026-09-08

### Security Hardening (OQS Review Remediation Phase A - Round 1)
- **Policy Fail-Closed**: Enforce strict validation of `algorithm_status.json` metadata; missing or unknown status causes immediate profile rejection.
- **Strict Keystore Structural Validation**: Keystore import now enforces exact counts of components in `PublicBundle` and matching of algorithms to prevent subset/superset downgrades.
- **Independent Test Vectors**: Added independent implementation in `tests/test_vectors.py` to verify JSON KAT vectors using `cryptography` primitives independently of CryptoFlex.
- **CI Modernization**: Pinned liboqs CI integration to the stable `0.16.0` release.

## [0.5.0] - 2026-09-07

### Security Hardening (OQS Review Prep)
- **Error Normalization**: Modified `PQCSource.decapsulate()` to perform exact ciphertext length validation dynamically rather than blindly catching exceptions.
- **Threat Model Accuracy**: Corrected claims regarding constant-time behavior at the Python layer and downgraded formal combiner theorems to a "Hybrid Combiner Design Goal".
- **Documentation Alignment**: Rewrote `PACKAGING.md` to reflect the pure-Python build without embedded native wheels. Added a static reference `SBOM.md`.
- **Reproducible Evidence**: Added deterministic representative implementation vectors in `tests/vectors/`.

## [0.4.1] - 2026-09-03

### Added
- **Argon2id Keystore Protection**: Upgraded `cryptoflex.keystore` to support Argon2id password key derivation (`CFLA` header magic; $m=32\text{MB}, t=3, p=1$) as the new default for `export_keyset_bytes()`, while maintaining full backward compatibility with Scrypt (`CFLK` magic header).
- **Best-Effort Memory Hygiene**: Added `cryptoflex.utils.zeroize(buffer)` helper to wipe sensitive `bytearray` and `memoryview` objects in-place (`0x00`). Note that Python's memory allocator makes true deterministic zeroization impossible (e.g., intermediate immutable `bytes` copies may persist), but this provides defense-in-depth against simple RAM retention risks.
- **CLI Migration Command**: Added `cryptoflex migrate` CLI subcommand allowing users to re-encrypt existing `.cflx` files under a new recipient `PublicBundle` to upgrade security profiles completely offline.

## [0.4.0] - 2026-09-03

### Security Hardening
- **Bypass-proof assertions**: Replaced `assert nonce is not None` in `api.py` and `streaming.py` with explicit `ValueError` checks, ensuring assertions cannot be bypassed when running Python under optimized mode (`python -O`).
- **Scrypt Work Factor**: Upgraded Scrypt parameter `N` in `keystore.py` from $2^{15}$ (32,768) to $2^{17}$ (131,072) to comply with OWASP key derivation guidelines against password brute-forcing.
- **CLI Password Security**: Updated CLI commands to resolve passwords securely via `getpass.getpass()` or `CRYPTOFLEX_PASSWORD` environment variable, making `--password` optional with a process-list visibility warning.
- **`liboqs` Lifetime Management**: Fixed `sources.py` `PQCSource.encapsulate()` to replace unsupported `with` context manager usage with explicit `try/finally` and `.free()` calls.
- **Stream Sanity Bounds**: Enforced `MAX_CHUNK_SIZE` (9 MB) and `MAX_HEADER_SIZE` (64 KB) in `streaming.py` to prevent stream buffer crashes and unreadable files.

### Added
- **Ephemeral Messaging (Per-Message Ephemeral Keying)**: `cryptoflex.ephemeral` module providing `ephemeral_encrypt()`, `ephemeral_decrypt()`, and `WireMessage` dataclass. Fresh sender-side ephemeral key material is generated and discarded per call. This does **not** provide full forward secrecy against later compromise of the recipient's long-term private key.
- **Property-Based Header Fuzzing**: `tests/test_fuzz_header.py` with `hypothesis` strategy testing 200+ byte mutations to verify `CryptoflexHeader.from_bytes()` raises only `HeaderParseError`.
- **12 Ephemeral Messaging Tests**: `tests/test_ephemeral.py` covering round-trips, uniqueness, tampering, wrong keys, downgrade prevention, empty/large payloads, and multi-message independence.

## [0.3.0] - 2026-08-31

### Added
- **Streaming AEAD API**: `encrypt_stream()` and `decrypt_stream()` in `cryptoflex.streaming` for memory-efficient processing of multi-GB payloads using 64 KB chunks with 4-byte sequence counters bound to AES-GCM nonces and AAD.
- **Password-Wrapped Keystore**: `export_keyset_bytes()` and `import_keyset_bytes()` in `cryptoflex.keystore` to encrypt private key handles under Scrypt + AES-256-GCM.
- **CLI Tooling**: `cryptoflex.cli` entrypoint for terminal `keygen`, `encrypt`, `decrypt`, and `info` header inspection.

## [0.2.0] - 2026-08-30

### Security Fixes (Discussion #2534)
- **Header v2 Format**: Added 12-byte random nonce to header; full header byte string authenticated as AES-256-GCM Associated Data (AAD).
- **Canonical Combiner**: Rewrote `combiner.py` to use length-prefixed injective encoding with domain separation context string (`b"cryptoflex-hybrid-kem-combiner-v2"`) and HKDF-SHA384.
- **Explicit Downgrade Protection**: Added `strength_level` integers to profiles and `min_profile` parameters to `decrypt()`, raising `DowngradeError` prior to decapsulation.
- **Uniform Error Boundaries**: All cryptographic failures collapse into generic `DecryptionError` to reduce error-type disclosure. No constant-time guarantee is made at the Python/liboqs integration layer.

## [0.1.0] - initial release

- Header format version: 1
- Initial `classical_only`, `hybrid_standard`, `hybrid_high` profiles.
- Status: early, unaudited. See README "Status" section.
