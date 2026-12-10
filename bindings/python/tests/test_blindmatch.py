import datetime
import threading
import time

import pytest

import blindmatch


@pytest.fixture
def served():
    items = [f"id-{i}" for i in range(300)]
    with blindmatch.Server(items, insecure=True) as server:
        port = server.start()
        yield server, port


def connect(port, **kw):
    return blindmatch.Client.connect(f"127.0.0.1:{port}", insecure=True, **kw)


def test_intersect_and_cardinality(served):
    _, port = served
    mine = [f"id-{i}" for i in range(250, 400)]
    with connect(port) as c:
        assert c.intersect(mine) == [f"id-{i}".encode() for i in range(250, 300)]
        assert c.cardinality(mine) == 50


def test_bytes_str_and_iterables(served):
    _, port = served
    with connect(port) as c:
        assert c.intersect([b"id-1", "id-2", "nope"]) == [b"id-1", b"id-2"]
        assert c.intersect(x for x in ("id-3", "id-4")) == [b"id-3", b"id-4"]
        assert c.intersect(("id-5",)) == [b"id-5"]
        assert c.intersect([]) == []
        assert c.cardinality([]) == 0
        assert c.intersect(["id-1", "id-1"]) == [b"id-1"]  # duplicates removed
        # Non ASCII, empty and binary items.
        with blindmatch.Server(["café", b"\x00\xff", ""], insecure=True) as s2:
            p2 = s2.start()
            with connect(p2) as c2:
                assert c2.intersect(["café", b"\x00\xff", "", "x"]) == ["café".encode(), b"\x00\xff", b""]


def test_bad_item_types(served):
    _, port = served
    with connect(port) as c:
        with pytest.raises(TypeError):
            c.intersect("a single string")
        with pytest.raises(TypeError):
            c.intersect(b"bytes")
        with pytest.raises(TypeError):
            c.intersect([1, 2, 3])
    with pytest.raises(TypeError):
        blindmatch.Server([1], insecure=True)


def test_update_items_rotates_the_key(served):
    server, port = served
    before = server.public_key
    assert isinstance(before, bytes) and len(before) == 32
    with connect(port) as c:
        assert c.intersect(["id-1"]) == [b"id-1"]
        server.update_items(["other"])
        assert server.public_key != before
        assert c.intersect(["id-1"]) == []
        assert c.intersect(["other"]) == [b"other"]


def test_pinning_and_persistent_key():
    secret = blindmatch.generate_secret_key()
    pk = blindmatch.public_key(secret)
    assert len(secret) == 32 and len(pk) == 32
    with blindmatch.Server(["a", "b"], insecure=True, secret_key=secret) as s:
        port = s.start()
        assert s.public_key == pk
        with connect(port, public_key=pk) as c:
            assert c.intersect(["a", "z"]) == [b"a"]
        with connect(port, public_key=blindmatch.public_key(blindmatch.generate_secret_key())) as c:
            with pytest.raises(blindmatch.PublicKeyMismatchError):
                c.intersect(["a"])
    with pytest.raises(ValueError):
        blindmatch.Server(["a"], insecure=True, secret_key=b"short")
    with pytest.raises(ValueError):
        blindmatch.Server(["a"], insecure=True, secret_key=bytes(32))  # zero is not a key


TOKEN = "0123456789abcdef0123456789abcdef"


def test_weak_tokens_and_bad_options_are_refused():
    for tokens in [{"alice": "short"}, {"alice": TOKEN, "bob": TOKEN}, {"": TOKEN}]:
        with pytest.raises(ValueError):
            blindmatch.Server(["a"], insecure=True, tokens=tokens)
    with pytest.raises(ValueError):
        blindmatch.Server(["a"], insecure=True, trusted_proxies=["not-a-network"])
    blindmatch.Server(["a"], insecure=True, trusted_proxies=["10.0.0.0/8", "::1"])


def test_authentication_and_quota():
    with blindmatch.Server(
        [f"id-{i}" for i in range(20)],
        insecure=True,
        tokens={"alice": TOKEN},
        quota_items=10,
        quota_window=3600,
    ) as s:
        port = s.start()
        with connect(port) as c:
            with pytest.raises(blindmatch.RpcError) as e:
                c.intersect(["id-1"])
            assert e.value.code == "UNAUTHENTICATED"
        with connect(port, headers={"authorization": f"Bearer {TOKEN}"}) as c:
            assert len(c.intersect([f"id-{i}" for i in range(6)])) == 6
            with pytest.raises(blindmatch.RpcError) as e:
                c.intersect([f"id-{i}" for i in range(6)])
            assert e.value.code == "RESOURCE_EXHAUSTED"
            assert isinstance(e.value, blindmatch.PsiError)


def test_padding_and_limits():
    with blindmatch.Server(["a", "b", "c"], insecure=True, padding_multiple=16, max_request_size=20) as s:
        port = s.start()
        with connect(port, padding_exact=10) as c:
            assert c.intersect(["b", "z"]) == [b"b"]
        with connect(port) as c:
            with pytest.raises(blindmatch.RequestTooLargeError):
                c.intersect([str(i) for i in range(21)])
        with connect(port, max_server_set_size=5) as c:  # the server set is padded to 16
            with pytest.raises(blindmatch.RequestTooLargeError):
                c.intersect(["a"])
        with connect(port, padding_exact=2) as c:
            with pytest.raises(blindmatch.ProtocolError):
                c.intersect(["a", "b", "c"])
    with pytest.raises(ValueError):
        blindmatch.Server(["a"], insecure=True, padding_multiple=4, padding_exact=8)


def test_secure_by_default():
    with pytest.raises(ValueError):
        blindmatch.Server(["a"])  # neither TLS nor insecure=True
    with pytest.raises(ValueError):
        blindmatch.Server(["a"], insecure=True, cert=b"x", key=b"y")
    with pytest.raises(ValueError):
        blindmatch.Client.connect("127.0.0.1:1", insecure=True, ca=b"x")
    with pytest.raises(ValueError):
        blindmatch.Client.connect("127.0.0.1:1", cert=b"x")
    # Without insecure=True the client speaks TLS, so a plaintext server is refused.
    with blindmatch.Server(["a"], insecure=True) as s:
        port = s.start()
        with pytest.raises(blindmatch.PsiError):
            with blindmatch.Client.connect(f"127.0.0.1:{port}") as c:
                c.intersect(["a"])


def test_lifecycle():
    s = blindmatch.Server(["a"], insecure=True)
    port = s.start()
    with pytest.raises(RuntimeError):
        s.start()
    c = connect(port)
    assert c.intersect(["a"]) == [b"a"]
    c.close()
    with pytest.raises(blindmatch.ProtocolError):
        c.intersect(["a"])
    s.stop()
    s.stop()  # idempotent
    with pytest.raises(blindmatch.TransportError):
        connect(port)
    with pytest.raises(ValueError):
        s.start("not an address")


def test_modes_and_reveal_budget():
    with blindmatch.Server(["a", "b"], insecure=True, allow_intersect=False) as s:
        with connect(s.start()) as c:
            with pytest.raises(blindmatch.RpcError) as e:
                c.intersect(["a"])
            assert e.value.code == "PERMISSION_DENIED"
            assert c.cardinality(["a", "z"]) == 1
    with blindmatch.Server(["a", "b"], insecure=True, max_reveal_calls=1) as s:
        with connect(s.start()) as c:
            assert c.intersect(["a"]) == [b"a"]
            with pytest.raises(blindmatch.RpcError):
                c.intersect(["a"])
    with pytest.raises(ValueError):
        blindmatch.Server(["a"], insecure=True, allow_intersect=False, allow_cardinality=False)


def test_setup_download_quota():
    with blindmatch.Server(["a"], insecure=True, setup_downloads=1) as s:
        with connect(s.start()) as c:
            assert c.intersect(["a"]) == [b"a"]
            with pytest.raises(blindmatch.RpcError) as e:
                c.intersect(["a"])
            assert e.value.code == "RESOURCE_EXHAUSTED"
    with blindmatch.Server(["a"], insecure=True, setup_downloads=None) as s:
        with connect(s.start()) as c:
            for _ in range(3):
                assert c.intersect(["a"]) == [b"a"]


def test_client_timeout():
    import socket

    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen()
    try:
        port = silent.getsockname()[1]
        start = time.monotonic()
        with pytest.raises(blindmatch.TransportError):
            with connect(port, connect_timeout=0.3, timeout=0.3) as c:
                c.intersect(["a"])
        assert time.monotonic() - start < 3
    finally:
        silent.close()
    with pytest.raises(ValueError):
        connect(1, timeout=0)


def test_suite_constant():
    assert blindmatch.SUITE == "blindmatch-v1-voprf-ristretto255-sha512"


def test_gil_is_released_during_calls():
    items = [f"id-{i}" for i in range(6000)]
    with blindmatch.Server(items, insecure=True) as s:
        port = s.start()
        done = threading.Event()
        result = []

        def work():
            with connect(port) as c:
                result.append(len(c.intersect(items)))
            done.set()

        t = threading.Thread(target=work)
        t.start()
        ticks = 0
        deadline = time.time() + 120
        while not done.is_set() and time.time() < deadline:
            ticks += 1
            time.sleep(0.001)
        t.join()
        assert result == [6000]
        assert ticks > 20  # the main thread kept running while Rust worked


# ---- TLS -------------------------------------------------------------------------


def _certs():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def key():
        return ec.generate_private_key(ec.SECP256R1())

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    now = datetime.datetime.now(datetime.timezone.utc)

    def cert(subject_key, cn, issuer_key, issuer_cn, ca=False, san=None):
        b = (
            x509.CertificateBuilder()
            .subject_name(name(cn))
            .issuer_name(name(issuer_cn))
            .public_key(subject_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if san:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
        return b.sign(issuer_key, hashes.SHA256())

    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
    pkey = lambda k: k.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    ca_key, srv_key, cli_key = key(), key(), key()
    ca = cert(ca_key, "ca", ca_key, "ca", ca=True)
    srv = cert(srv_key, "localhost", ca_key, "ca", san="localhost")
    cli = cert(cli_key, "client", ca_key, "ca", san="client")
    return pem(ca), pem(srv), pkey(srv_key), pem(cli), pkey(cli_key)


def test_mutual_tls():
    pytest.importorskip("cryptography")
    ca, srv, srv_key, cli, cli_key = _certs()
    with blindmatch.Server(["a", "b", "c"], cert=srv, key=srv_key, client_ca=ca) as s:
        port = s.start()
        target = f"localhost:{port}"
        with blindmatch.Client.connect(target, ca=ca, cert=cli, key=cli_key) as c:
            assert c.intersect(["b", "c", "d"]) == [b"b", b"c"]
            assert c.cardinality(["b", "c", "d"]) == 2
        # No client certificate.
        with pytest.raises(blindmatch.PsiError):
            with blindmatch.Client.connect(target, ca=ca) as c:
                c.intersect(["b"])
        # Pinned server certificate: the right fingerprint works, any other is refused.
        import hashlib

        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        der = x509.load_pem_x509_certificate(srv).public_bytes(serialization.Encoding.DER)
        good = hashlib.sha256(der).digest()
        with blindmatch.Client.connect(
            target, ca=ca, cert=cli, key=cli_key, server_cert_sha256=good
        ) as c:
            assert c.intersect(["b", "z"]) == [b"b"]
        with pytest.raises(blindmatch.TransportError):
            blindmatch.Client.connect(target, ca=ca, cert=cli, key=cli_key, server_cert_sha256=bytes(32))
        # Server certificate not trusted.
        other_ca = _certs()[0]
        with pytest.raises(blindmatch.PsiError):
            with blindmatch.Client.connect(target, ca=other_ca, cert=cli, key=cli_key) as c:
                c.intersect(["b"])
