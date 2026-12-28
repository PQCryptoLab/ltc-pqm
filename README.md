# LTC-PQM — Preliminary SP1 Proof of Concept

**Status: Experimental research prototype. Not production-ready. Not a Litecoin consensus proposal.**

LTC-PQM explores a possible migration path from legacy Litecoin P2PKH outputs to post-quantum destinations.

This repository contains an early reference implementation and an SP1 zkVM proof-of-concept. The prototype demonstrates a computational relation involving knowledge of a secp256k1 secret scalar whose corresponding public key serialization hashes to a supplied HASH160 value. A digest also binds a limited set of migration-related public inputs.

The project is an early technical experiment. It does not yet implement a complete, secure, or deployable Litecoin migration protocol.

## What This Prototype Demonstrates

- The relation `x -> Q = xG -> HASH160(Serialize(Q))` for compressed and uncompressed secp256k1 public keys.
- A Rust reference implementation and a separate Python implementation used to generate and check 205 deterministic test vectors.
- An SP1 6.10.0 Core-mode proof generated for one synthetic, publicly disclosed test key.
- Successful verification of the saved proof in a separate verifier process.
- Eleven recorded negative cases at the application/verifier interface. Several were rejected by public-input or digest checks before cryptographic proof verification. Four forged-public-value cases were also rejected by the SDK as `Invalid public values`.

These results demonstrate an initial working proof-of-concept, not a complete security guarantee.

## Recorded Demonstration Measurements

The following measurements were recorded during a single demonstration run:

| Measurement | Recorded result |
|---|---:|
| Proof-generation timer inside the program | 68.979 s |
| Proof file size | 5,824,091 bytes (about 5.56 MiB) |
| Proof-verification timer inside the program | 284 ms |
| Separate verifier process wall time | 5.07 s |
| Separate verifier process maximum RSS | About 595 MiB |
| Proof-generation process wall time | 1 min 56.44 s |
| Proof-generation process maximum RSS | About 13.04 GiB |

The internal program timers and whole-process wall times measure different execution scopes and must not be directly compared.

These are single-machine, single-run observations. They are not performance guarantees or independently reproduced benchmarks.

For further details, see [docs/TEST-RESULTS.md](docs/TEST-RESULTS.md).

## Critical Limitations

The following limitations are important and must be considered before interpreting or building upon the prototype.

- **Not zero-knowledge:** The SP1 Core proof configuration used in this experiment does not provide witness secrecy. Never use a real wallet private key with this prototype.
- **Synthetic test data only:** The secret scalar embedded in the demonstration code is deliberately public test material. It is not a real wallet key.
- **No Litecoin UTXO membership proof:** The prototype does not prove that a referenced output exists in the canonical Litecoin UTXO set or remains unspent.
- **Incomplete transaction binding:** The current transaction model covers one input and does not include transaction version, sequence, locktime, or other consensus details.
- **Placeholder post-quantum output:** The destination script is illustrative. No final post-quantum script format or ML-DSA signature verification is implemented.
- **No Litecoin consensus integration:** No Litecoin Core, mempool, wallet, fork, or consensus changes are implemented.
- **Limited negative-test coverage:** The recorded negative cases do not constitute comprehensive malformed-proof, fuzz, cross-program, or independent-verifier testing.
- **Reproducible builds unresolved:** Program identifiers may differ across build environments. A reproducible build process and independent verification are still required.
- **No professional security audit:** The code has not undergone a professional cryptographic or security audit.

## Repository Structure

```text
ltc-pqm/
├── docs/
│   ├── CHANGELOG.md
│   ├── STATUS.md
│   └── TEST-RESULTS.md
├── sp1/
│   ├── program/
│   │   └── src/main.rs
│   ├── script/
│   │   ├── build.rs
│   │   ├── pinned_vkey.txt
│   │   └── src/main.rs
│   ├── Cargo.toml
│   └── Cargo.lock
├── src/
│   ├── lib.rs
│   └── policy.rs
├── tests/
│   ├── policy.rs
│   ├── relation.rs
│   └── vectors.txt
├── check_vectors.py
├── Cargo.toml
├── Cargo.lock
├── COMMERCIAL-LICENSING.md
├── LICENSE
└── README.md
```

The repository contains the source code, reference tests, documentation, and SP1 host/guest implementation.

Proof binary files and raw execution logs are intentionally excluded from this initial source publication. The recorded proof artifacts can be distributed separately with checksums if a reproducibility package is prepared.

## Reproducing the Reference Tests

From the repository root, with a compatible Rust toolchain and Python 3 installed:

```bash
cargo test
python3 check_vectors.py
```

These commands run the native Rust tests and the independent Python vector checker.

For SP1-specific execution, proving, and verification, use the host-side script project under `sp1/script/` and the included Cargo configuration.

The SP1 toolchain version and dependency lockfile are included. However, the project does not yet claim bit-for-bit reproducible builds across different machines or environments.

## Research Status and Future Work

LTC-PQM is an early proof-of-concept, not a completed migration protocol.

Open research and engineering tasks include:

- True witness-hiding proof construction.
- Litecoin UTXO-set membership verification.
- Complete transaction binding.
- A defined post-quantum destination format.
- Post-quantum signature validation, including evaluation of ML-DSA.
- Cross-chain replay protection.
- Reproducible builds and independent verification.
- Proof size and resource optimization.
- Independent cryptographic and security review.

The project is published to support research, experimentation, and responsible technical discussion around possible post-quantum migration approaches for Litecoin.

## License and Commercial Use

This project is published under the **PQCryptoLab Research and Non-Commercial License (PRNCL) Version 1.0**.

You may study, test, modify, and redistribute the project for non-commercial purposes, subject to the terms of the license.

**Commercial use requires prior written permission from the copyright holder.**

For commercial licensing requests, permissions, and collaboration inquiries, see [COMMERCIAL-LICENSING.md](COMMERCIAL-LICENSING.md).

This is a custom source-available, non-commercial license. It is not an OSI-approved open-source license.

Third-party libraries, dependencies, and other separately licensed components remain subject to their respective licenses.

---

**PQCryptoLab**  
Research initiative: Litecoin Post-Quantum Migration  
Contact: ganyecz6@gmail.com
