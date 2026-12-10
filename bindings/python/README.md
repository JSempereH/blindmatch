# blindmatch for Python

Private Set Intersection with a verifiable server. One party serves a set, another asks which of its own items are in it. The server learns only the size of the client set. The client learns the intersection (or only its size, if it follows the protocol) and can check that the server answered honestly.

The cryptography runs in Rust ([RFC 9497](https://www.rfc-editor.org/rfc/rfc9497) VOPRF over ristretto255, with DLEQ proofs). This package is a thin binding.

```
pip install blindmatch            # or, from a clone: maturin develop --release
```

```python
import blindmatch

with blindmatch.Server(["alice", "bob", "carol"], insecure=True) as server:
    port = server.start()                       # 127.0.0.1, free port
    with blindmatch.Client.connect(f"127.0.0.1:{port}", insecure=True) as client:
        client.intersect(["bob", "carol", "dave"])    # [b'bob', b'carol']
        client.cardinality(["bob", "carol", "dave"])  # 2
```

`insecure=True` is plaintext, for local tests only. See the [documentation](https://jsempereh.github.io/blindmatch/python.html) for TLS, authentication, key pinning, quotas and padding.
