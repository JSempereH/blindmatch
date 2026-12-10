"""blindmatch: Private Set Intersection with a verifiable server.

One party serves a set (`Server`). Another asks which of its own items are in it
(`Client`). The server learns only the size of the client set; the client learns
the intersection, or only its size (if it follows the protocol), and can check that the server answered
honestly. The cryptography runs in Rust (RFC 9497 VOPRF over ristretto255).
"""
from ._native import (
    SUITE,
    Client,
    ProtocolError,
    PsiError,
    PublicKeyMismatchError,
    RequestTooLargeError,
    RpcError,
    Server,
    TransportError,
    VerificationError,
    generate_secret_key,
    public_key,
)

__all__ = [
    "SUITE",
    "Client",
    "ProtocolError",
    "PsiError",
    "PublicKeyMismatchError",
    "RequestTooLargeError",
    "RpcError",
    "Server",
    "TransportError",
    "VerificationError",
    "generate_secret_key",
    "public_key",
]
