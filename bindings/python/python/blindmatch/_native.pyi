from types import TracebackType
from typing import Iterable, Mapping, Optional, Sequence, Type, Union

SUITE: str

Item = Union[bytes, str]

class PsiError(Exception): ...
class VerificationError(PsiError): ...
class PublicKeyMismatchError(PsiError): ...
class ProtocolError(PsiError): ...
class RequestTooLargeError(PsiError): ...
class TransportError(PsiError): ...

class RpcError(PsiError):
    code: str

class Client:
    @staticmethod
    def connect(
        target: str,
        *,
        insecure: bool = False,
        ca: Optional[bytes] = None,
        cert: Optional[bytes] = None,
        key: Optional[bytes] = None,
        public_key: Optional[bytes] = None,
        padding_multiple: Optional[int] = None,
        padding_exact: Optional[int] = None,
        max_server_set_size: int = 20_000_000,
        headers: Optional[Mapping[str, str]] = None,
        connect_timeout: float = 10.0,
        timeout: float = 600.0,
        server_cert_sha256: Optional[bytes] = None,
    ) -> "Client": ...
    def intersect(self, items: Iterable[Item]) -> list[bytes]: ...
    def cardinality(self, items: Iterable[Item]) -> int: ...
    def close(self) -> None: ...
    def __enter__(self) -> "Client": ...
    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc: Optional[BaseException],
        tb: Optional[TracebackType],
    ) -> None: ...

class Server:
    def __init__(
        self,
        items: Iterable[Item],
        *,
        insecure: bool = False,
        cert: Optional[bytes] = None,
        key: Optional[bytes] = None,
        client_ca: Optional[bytes] = None,
        secret_key: Optional[bytes] = None,
        tokens: Optional[Mapping[str, str]] = None,
        quota_items: Optional[int] = None,
        quota_window: Optional[float] = None,
        padding_multiple: Optional[int] = None,
        padding_exact: Optional[int] = None,
        max_request_size: int = 1_000_000,
        request_timeout: float = 600.0,
        max_concurrent_requests: int = 16,
        max_concurrent_per_client: int = 2,
        allow_intersect: bool = True,
        allow_cardinality: bool = True,
        max_reveal_calls: Optional[int] = None,
        setup_downloads: Optional[int] = 60,
        setup_window: float = 3600.0,
        trusted_proxies: Optional[Sequence[str]] = None,
    ) -> None: ...
    def start(self, address: str = "127.0.0.1:0") -> int: ...
    def stop(self) -> None: ...
    def update_items(self, items: Iterable[Item]) -> None: ...
    @property
    def public_key(self) -> bytes: ...
    def __enter__(self) -> "Server": ...
    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc: Optional[BaseException],
        tb: Optional[TracebackType],
    ) -> None: ...

def generate_secret_key() -> bytes: ...
def public_key(secret_key: bytes) -> bytes: ...
