# LTC-PQM — Preliminary SP1 Proof of Concept

**Status: experimental research prototype. Not production-ready. Not a Litecoin consensus proposal.**

LTC-PQM explores a possible migration path from legacy Litecoin P2PKH outputs to post-quantum destinations. This repository contains an early reference relation and an SP1 zkVM proof-of-concept demonstrating knowledge of a secp256k1 secret scalar whose public key serialization hashes to a supplied HASH160 value, with a digest binding a small set of migration-related public inputs.

## What this prototype demonstrates

- `x -> Q = xG -> HASH160(Serialize(Q))` for compressed and uncompressed secp256k1 public keys.
- A Rust reference implementation and a separate Python implementation used to generate 205 deterministic test vectors.
- An SP1 6.10.0 Core-mode proof generated for one synthetic, publicly disclosed test key.
- A separate verifier process accepted the saved proof.
- The recorded run exercised 11 negative cases at the application/verifier interface; several fail at public-input/digest checks before cryptographic proof verification. Four forged-public-value cases were also rejected by the SDK as `Invalid public values`.

## Recorded demonstration measurements

| Measurement | Recorded result |
|---|---:|
| Proof-generation timer inside the program | 68.979 s |
| Proof file size | 5,824,091 bytes (about 5.56 MiB) |
| Proof-verification timer inside the program | 284 ms |
| Separate verifier process wall time | 5.07 s |
| Separate verifier process maximum RSS | about 595 MiB |
| Proof-generation process wall time | 1 min 56.44 s |
| Proof-generation process maximum RSS | about 13.04 GiB |

The internal timers and whole-process wall times measure different scopes and must not be conflated. These are single-machine, single-run observations, not general performance guarantees. See `docs/TEST-RESULTS.md` and the raw logs under `sp1/`.

## Critical limitations

- **Not zero-knowledge:** the SP1 Core proof configuration used here does not provide witness secrecy. Never use a real wallet private key with this prototype.
- **Synthetic test data only:** the secret scalar embedded in the demonstration code is deliberately public test material and is not a wallet key.
- **No Litecoin UTXO membership proof:** the prototype does not prove that the referenced output exists in the canonical Litecoin UTXO set or remains unspent.
- **No full transaction binding:** the current transaction model has one input and omits transaction version, sequence, locktime, and other consensus details.
- **Placeholder PQ output:** the destination script is illustrative; no final post-quantum script format or ML-DSA verification is implemented.
- **No consensus integration:** no Litecoin Core, mempool, wallet, fork, or consensus changes are implemented.
- **Limited negative-test coverage:** the recorded negative cases do not constitute comprehensive malformed-proof, fuzz, cross-program, or independent-verifier testing.
- **Reproducible builds unresolved:** program identifiers may differ across build environments; a reproducible build process and independent audit are still required.
- **Not audited:** this code has not received a professional cryptographic or security audit.

## Repository layout

- `src/` — Rust reference relation and public-input policy helpers.
- `tests/` — relation, serialization, policy, and deterministic vector tests.
- `check_vectors.py` — independent Python secp256k1/HASH160 vector generator/check support.
- `sp1/program/` — zkVM guest program.
- `sp1/script/` — host-side execution, proving, and verification harness.
- `docs/TEST-RESULTS.md` — scope and interpretation of recorded tests and measurements.
- `sp1/prove.log`, `sp1/verify.log` — raw logs from the recorded run.

Proof binary files are intentionally excluded from this initial source publication to avoid committing multiple ~5.8 MB proof artifacts. They can be made available separately with checksums if a reproducibility package is prepared.

## Reproducing the reference tests

From the repository root, with a compatible Rust toolchain installed:

```bash
cargo test
python3 check_vectors.py
```

For SP1-specific commands and prerequisites, see [`sp1/README.md`](sp1/README.md). The SP1 toolchain version and dependency lockfile are included, but the build is not yet claimed to be bit-for-bit reproducible across machines.

## Research status

This is an early proof-of-concept, not a completed migration design. Open research includes true witness-hiding proof construction, UTXO-set membership, complete transaction binding, PQ destination format and signature validation, cross-chain replay protection, reproducible builds, resource optimization, and independent review.

## License and commercial use

This project is published under the [PQCryptoLab Research and Non-Commercial License (PRNCL)](LICENSE). You may study, test, modify, and redistribute the project for non-commercial purposes under its terms. **Commercial use requires prior written permission** from the copyright holder. See [COMMERCIAL-LICENSING.md](COMMERCIAL-LICENSING.md) for the contact and request process.

This is a custom source-available, non-commercial license; it is not an OSI-approved open-source license. Third-party components remain subject to their own licenses.
