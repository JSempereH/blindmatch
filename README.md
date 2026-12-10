# blindmatch

Private Set Intersection as a gRPC service, with a Rust library and Python bindings.

Documentation: **https://jsempereh.github.io/blindmatch/**

One party serves a set. Another asks which of its own items are in it. The server learns only the size of the client set. The client learns the intersection (or just its size), and can **verify** that the server answered honestly.

```
cargo install blindmatch          # the command line tool (Rust library: cargo add blindmatch)
pip install blindmatch            # the Python package

printf 'alice\nbob\ncarol\n' > server.txt
printf 'bob\ncarol\ndave\n'  > client.txt

blindmatch serve server.txt --address 127.0.0.1:50051 --insecure        # terminal 1
blindmatch intersect client.txt --server 127.0.0.1:50051 --insecure     # terminal 2
bob
carol
```

`--insecure` is plaintext and only for local tests. Use TLS otherwise.

If both sides need the result, run `blindmatch swap SET --peer HOST:PORT --cert C --key K --ca CA` on each side. Each peer answers exactly one reveal call and intersects once, over mutual TLS; pass the peer's certificate fingerprint with `--peer-fingerprint`. The two passes are independent, so a dishonest peer can use a different set in each; read the [swap notes](https://jsempereh.github.io/blindmatch/usage.html#swap).

```rust
use blindmatch::{ClientSecurity, PsiClient, PsiServer, Security, ServerConfig};

#[tokio::main]
async fn main() -> blindmatch::Result<()> {
    let server = PsiServer::new(&["alice", "bob", "carol"], ServerConfig::new(Security::Insecure))?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:50051").await?; // bind first
    tokio::spawn(server.serve_listener(listener, std::future::pending()));

    let mut client = PsiClient::connect("127.0.0.1:50051", ClientSecurity::Insecure).await?;
    client.intersect(&["bob", "carol", "dave"]).await?;    // bob, carol
    client.cardinality(&["bob", "carol", "dave"]).await?;  // 2
    Ok(())
}
```

```python
import blindmatch

with blindmatch.Server(["alice", "bob", "carol"], insecure=True) as server:
    port = server.start()
    with blindmatch.Client.connect(f"127.0.0.1:{port}", insecure=True) as client:
        client.intersect(["bob", "carol", "dave"])     # [b'bob', b'carol']
        client.cardinality(["bob", "carol", "dave"])   # 2
```

## Design

- The verifiable oblivious PRF of [RFC 9497](https://www.rfc-editor.org/rfc/rfc9497) (ristretto255, SHA-512, VOPRF mode) used as a PSI, through `curve25519-dalek` (constant time, secrets wiped on drop).
- Every `intersect` response carries a batched DLEQ proof that the server used one key. A dishonest server is detected, and receivers can pin its public key.
- Access control built in: TLS and mutual TLS, bearer tokens or your own authenticator, per client quotas, an audit log, request timeouts and concurrency limits.
- Optional padding hides set sizes. Optional fixed key gives a stable public key.
- All received points are validated. Parallel batch arithmetic (rayon), streaming gRPC (tonic).
- Semi-honest security for the sender. Read the [security notes](https://jsempereh.github.io/blindmatch/security.html) before deploying, in particular the points about low entropy identifiers and cardinality queries: cardinality mode hides the matching items only from receivers that follow the protocol.

The wire contract is [proto/blindmatch/v1/psi.proto](proto/blindmatch/v1/psi.proto). Clients in other languages need an RFC 9497 implementation for the receiver side, so the Rust or Python receiver is the recommended route.

## How it was checked

RFC 9497 test vectors (byte for byte, including the DLEQ proof), interoperability with the independent `voprf` crate in both directions, property tests, adversarial and dishonest server tests, `clippy -D warnings`, `cargo deny` (advisories, licenses, sources), and the same behaviors through the Python bindings. There has been no independent security audit.


## Development

```
cargo test -p blindmatch                                # unit, integration and interoperability tests
cargo clippy --workspace --all-targets -- -D warnings
cargo run --release --example bench -- 100000       # time each protocol step
cd bindings/python && maturin develop && python -m pytest
```

Requires Rust 1.88 or newer. The build vendors `protoc`, so nothing else needs to be installed. `make docs` serves the documentation locally. Changes are listed in [CHANGELOG.md](CHANGELOG.md), and [RELEASING.md](RELEASING.md) describes how a release is published.

## License

MIT
