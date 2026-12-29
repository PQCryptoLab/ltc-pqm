# LTC-PQM — Test Report
## 2026-12-30

**Project:** PQCryptoLab / LTC-PQM  
**Baseline version:** v0.1.0  
**Baseline commit:** 627b724  
**Branch:** main  
**Status:** Research prototype — not audited

## 1. Test Environment

- Hardware: AMD Ryzen 7 5800HS
- RAM: 32 GB
- Environment: Ubuntu on WSL2
- Rust: 1.101.0
- Cargo: 1.101.0
- SP1 CLI: 6.10.0
- Python: 3.14.4

## 2. Baseline Verification

The public GitHub repository was cloned into a separate
working directory.

The baseline Git state was verified:

- Branch: main
- Commit: 627b724
- Tag: v0.1.0
- Working tree: clean before local test additions

The original local project and its backup were preserved.

## 3. Rust Test Results

The complete Rust test suite was executed using:

`cargo test`

Results:

| Test module | Passed |
|---|---:|
| policy.rs | 3 |
| relation.rs | 7 |
| policy_edge_cases.rs | 6 |
| policy_property_tests.rs | 5 |
| **Total integration tests** | **21** |

Failed integration tests: 0.

The library unit-test target and documentation-test
target contained zero tests.

## 4. Additional Edge-Case Tests

The new policy edge-case tests cover:

- Empty transaction output rejection.
- Integer overflow rejection during output summation.
- Acceptance when total outputs equal the spent input value.
- CompactSize script-length boundaries:
  252 / 253 bytes.
- CompactSize script-length boundaries:
  65535 / 65536 bytes.
- Malformed P2PKH script rejection.

## 5. Deterministic Property-Style Tests

Five test functions cover the following properties:

- CompactSize output-count boundary at 252 / 253.
- Deterministic output serialization.
- Deterministic output hashing.
- Detection of output-value changes.
- Rejection of zero-filled malformed scripts
  with lengths from 0 through 64.
- Input amount sweep over values 0 through 499.

These are deterministic tests, not exhaustive fuzz testing.

## 6. Python Reference Verification

Command:

`python3 check_vectors.py`

Reported results:

- Compressed HASH160:
  `751e76e8199196d454941c45d1b3a323f1433bd6`
- Uncompressed HASH160:
  `91b24bf9f5288532960ac687abb035127b1d28a5`
- Litecoin address:
  `LVuDpNCSSj6pQ7t9Pv6d6sUkLKoqDEVUnJ`
- Reported vector count: 205

## 7. Compiler Warnings

Two non-fatal compiler warnings remain:

1. Deprecated `ProjectivePoint::generator()`.
   Suggested replacement: `ProjectivePoint::GENERATOR`.

2. Unused import: `Group`.

These warnings did not prevent compilation or test execution.

## 8. Scope and Limitations

This test round validates selected native Rust relation
and transaction-policy functions.

It does NOT establish:

- Full Litecoin consensus validity.
- UTXO membership or blockchain-state verification.
- Production-ready quantum-resistant migration.
- Complete SP1 proof security.
- Formal cryptographic security.
- Independent security audit.
- Exhaustive fuzz-test coverage.

The current prototype's relation checks the relationship
between a supplied secret key and a public P2PKH HASH160.
The public digest binds the declared public inputs.

Further work is required to establish complete
transaction and migration semantics.

## 9. SP1 Testing Status

SP1 program and script source files were inspected.

The following areas remain for dedicated testing:

- Proof generation and independent verification.
- Pinned verifying-key validation.
- Modified public-value rejection.
- Corrupted and truncated proof rejection.
- Witness/public-input binding.
- Reproducible build and verifier behavior.

No new SP1 proof-generation result is claimed in this report.

## 10. Local Changes

The following files were added locally:

- `.gitignore`
- `docs/testing/2026-12-30-test-report.md`
- `tests/policy_edge_cases.rs`
- `tests/policy_property_tests.rs`

These changes have not yet been committed or pushed.

## 11. Conclusion

On 2026-12-30, the LTC-PQM v0.1.0 baseline
was successfully tested with 21 passing Rust integration
tests and 205 reported Python reference vectors.

This is a reproducible testing milestone for the research
prototype, not evidence of production readiness or
cryptographic security.

Further SP1-specific testing and independent review are
required.
