# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/);
before 1.0, a minor version (0.x) may break the API or the wire protocol.

## 0.1.0 (unreleased)

First release as `blindmatch` (crate, command line tool and Python package).

- PSI on the RFC 9497 VOPRF (ristretto255, SHA-512) with batched DLEQ proofs, checked against
  the RFC test vectors and the independent `voprf` crate.
- gRPC service (`blindmatch.v1.Psi`) with streaming setup and reveal calls; verified
  intersection and cardinality modes, either of which can be turned off.
- Command line tool: `serve`, `intersect`, `swap` (both peers learn the result) and `token`.
- Access control: TLS and mutual TLS, bearer tokens (at least 32 characters, unique) or a custom
  authenticator, per identity item quotas and setup download quotas, trusted reverse proxies
  (`x-forwarded-for`), an audit log.
- Limits against resource exhaustion: request size, per call timeouts that include the time
  the client takes to read, concurrency caps per call kind and per client, reveal call budget,
  minimum batch size per message.
- Client: public key pinning, server certificate pinning by fingerprint, connect and call
  timeouts, a cap on the server set it will download, set size padding.
- Python bindings (PyO3, abi3 wheels for Python 3.10+) with the same options.
- Built on curve25519-dalek 5.1, which fixes RUSTSEC-2026-0620 (wrong results from the
  AVX-512 backend on attacker-chosen points; 4.x builds were only affected on nightly).
