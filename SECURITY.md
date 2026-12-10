# Security

blindmatch implements Private Set Intersection on the verifiable oblivious PRF of RFC 9497 (ristretto255, SHA-512). Read the [security page](https://jsempereh.github.io/blindmatch/security.html) for the threat model and the limits of the protocol before using it with real data.

**Status.** The cryptographic primitives come from `curve25519-dalek`. The code in this repository has not had an independent security audit.

**Reporting a vulnerability.** Please do not open a public issue. Use the repository's private vulnerability reporting (GitHub: Security, then Report a vulnerability), or contact the maintainer directly.

**Supported versions.** Only the latest release receives fixes.
