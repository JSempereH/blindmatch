//! Python bindings for blindmatch. A thin layer: all cryptography runs in the Rust crate.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use blindmatch::{
    Authenticator, ClientOptions, ClientSecurity, ClientTls, Error, Padding, PsiClient, PsiServer,
    Quota, SecretKey, Security, ServerConfig, ServerTls,
};
use pyo3::exceptions::{PyException, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyBytes, PyList, PyString};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

pyo3::create_exception!(
    _native,
    PsiError,
    PyException,
    "Base class of all blindmatch errors."
);
pyo3::create_exception!(
    _native,
    VerificationError,
    PsiError,
    "The server's response failed DLEQ verification."
);
pyo3::create_exception!(
    _native,
    PublicKeyMismatchError,
    PsiError,
    "The server's public key is not the pinned one."
);
pyo3::create_exception!(
    _native,
    ProtocolError,
    PsiError,
    "The peer broke the protocol."
);
pyo3::create_exception!(
    _native,
    RequestTooLargeError,
    PsiError,
    "The request is larger than the server accepts."
);
pyo3::create_exception!(
    _native,
    RpcError,
    PsiError,
    "A gRPC call failed. The `code` attribute holds the status code name."
);
pyo3::create_exception!(_native, TransportError, PsiError, "The connection failed.");

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("blindmatch")
            .build()
            .expect("failed to start the tokio runtime")
    })
}

/// "ResourceExhausted" -> "RESOURCE_EXHAUSTED"
fn code_name(code: blindmatch::StatusCode) -> String {
    let mut out = String::new();
    for (i, c) in format!("{code:?}").chars().enumerate() {
        if c.is_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_uppercase());
    }
    out
}

fn to_py_err(py: Python<'_>, e: Error) -> PyErr {
    let msg = e.to_string();
    match e {
        Error::Verification => VerificationError::new_err(msg),
        Error::PublicKeyMismatch => PublicKeyMismatchError::new_err(msg),
        Error::RequestTooLarge { .. } | Error::ServerSetTooLarge { .. } => {
            RequestTooLargeError::new_err(msg)
        }
        Error::InvalidPoint | Error::Protocol(_) | Error::PaddingTooSmall { .. } => {
            ProtocolError::new_err(msg)
        }
        Error::Config(_) => PyValueError::new_err(msg),
        Error::Rpc(status) => {
            let err = RpcError::new_err(status.message().to_string());
            let _ = err.value(py).setattr("code", code_name(status.code()));
            err
        }
        Error::Transport(_) | Error::Io(_) | Error::Timeout(_) => TransportError::new_err(msg),
    }
}

/// Convert a Python iterable of `bytes` or `str` into byte strings.
fn items(obj: &Bound<'_, PyAny>) -> PyResult<Vec<Vec<u8>>> {
    if obj.is_instance_of::<PyString>() || obj.is_instance_of::<PyBytes>() {
        return Err(PyTypeError::new_err(
            "pass a list of items, not a single string or bytes",
        ));
    }
    obj.try_iter()?
        .map(|item| {
            let item = item?;
            if let Ok(s) = item.cast::<PyString>() {
                Ok(s.to_cow()?.as_bytes().to_vec())
            } else if let Ok(b) = item.cast::<PyBytes>() {
                Ok(b.as_bytes().to_vec())
            } else {
                Err(PyTypeError::new_err("items must be bytes or str"))
            }
        })
        .collect()
}

fn to_list<'py>(py: Python<'py>, values: &[Vec<u8>]) -> PyResult<Bound<'py, PyList>> {
    PyList::new(py, values.iter().map(|v| PyBytes::new(py, v)))
}

fn padding(multiple: Option<usize>, exact: Option<usize>) -> PyResult<Padding> {
    match (multiple, exact) {
        (Some(_), Some(_)) => Err(PyValueError::new_err(
            "pass padding_multiple or padding_exact, not both",
        )),
        (Some(m), None) => Ok(Padding::Multiple(m)),
        (None, Some(n)) => Ok(Padding::Exact(n)),
        (None, None) => Ok(Padding::None),
    }
}

fn key32(bytes: &[u8], what: &str) -> PyResult<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{what} must be exactly 32 bytes")))
}

fn valid_key(bytes: &[u8; 32]) -> PyResult<SecretKey> {
    SecretKey::from_bytes(bytes).map_err(|_| {
        PyValueError::new_err("secret_key must be a canonical, non zero 32 byte scalar")
    })
}

fn seconds(secs: f64, what: &str) -> PyResult<Duration> {
    match Duration::try_from_secs_f64(secs) {
        Ok(d) if !d.is_zero() => Ok(d),
        _ => Err(PyValueError::new_err(format!(
            "{what} must be a positive number of seconds"
        ))),
    }
}

fn pem(b: &Option<PyBackedBytes>) -> Option<Vec<u8>> {
    b.as_ref().map(|b| b.as_ref().to_vec())
}

/// A receiver: computes intersections with a remote blindmatch server.
#[pyclass(module = "blindmatch")]
struct Client {
    inner: Mutex<Option<PsiClient>>,
}

#[pymethods]
impl Client {
    /// Connect to `host:port`. TLS is the default; pass `insecure=True` for plaintext (tests only).
    #[staticmethod]
    #[pyo3(signature = (target, *, insecure=false, ca=None, cert=None, key=None, public_key=None,
                        padding_multiple=None, padding_exact=None, max_server_set_size=20_000_000,
                        headers=None, connect_timeout=10.0, timeout=600.0,
                        server_cert_sha256=None))]
    #[allow(clippy::too_many_arguments)]
    fn connect(
        py: Python<'_>,
        target: &str,
        insecure: bool,
        ca: Option<PyBackedBytes>,
        cert: Option<PyBackedBytes>,
        key: Option<PyBackedBytes>,
        public_key: Option<PyBackedBytes>,
        padding_multiple: Option<usize>,
        padding_exact: Option<usize>,
        max_server_set_size: usize,
        headers: Option<HashMap<String, String>>,
        connect_timeout: f64,
        timeout: f64,
        server_cert_sha256: Option<PyBackedBytes>,
    ) -> PyResult<Client> {
        if insecure
            && (ca.is_some() || cert.is_some() || key.is_some() || server_cert_sha256.is_some())
        {
            return Err(PyValueError::new_err(
                "insecure=True cannot be combined with TLS options",
            ));
        }
        if cert.is_some() != key.is_some() {
            return Err(PyValueError::new_err(
                "pass both cert and key for mutual TLS",
            ));
        }
        let security = if insecure {
            ClientSecurity::Insecure
        } else {
            ClientSecurity::Tls(ClientTls {
                ca_pem: pem(&ca),
                cert_pem: pem(&cert),
                key_pem: pem(&key),
                server_cert_sha256: server_cert_sha256
                    .map(|f| key32(f.as_ref(), "server_cert_sha256"))
                    .transpose()?,
            })
        };
        let options = ClientOptions {
            pinned_public_key: public_key
                .map(|k| key32(k.as_ref(), "public_key"))
                .transpose()?,
            padding: padding(padding_multiple, padding_exact)?,
            max_server_set_size,
            headers: headers.unwrap_or_default().into_iter().collect(),
            connect_timeout: seconds(connect_timeout, "connect_timeout")?,
            request_timeout: seconds(timeout, "timeout")?,
        };
        let target = target.to_string();
        let client = py
            .detach(|| runtime().block_on(PsiClient::connect_with(&target, security, options)))
            .map_err(|e| to_py_err(py, e))?;
        Ok(Client {
            inner: Mutex::new(Some(client)),
        })
    }

    /// Items of `items` (bytes or str) that the server also holds, in your order.
    /// Every response is verified against the server's public key.
    fn intersect<'py>(
        &self,
        py: Python<'py>,
        items_obj: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyList>> {
        let items = items(items_obj)?;
        let found = py
            .detach(|| {
                let mut guard = self.inner.lock().unwrap();
                let client = guard
                    .as_mut()
                    .ok_or_else(|| Error::Protocol("client is closed".into()))?;
                runtime().block_on(client.intersect(&items))
            })
            .map_err(|e| to_py_err(py, e))?;
        to_list(py, &found)
    }

    /// Size of the intersection only. The server shuffles, so no item is identified.
    /// This mode has no proofs: a dishonest server can make the count wrong.
    fn cardinality(&self, py: Python<'_>, items_obj: &Bound<'_, PyAny>) -> PyResult<usize> {
        let items = items(items_obj)?;
        py.detach(|| {
            let mut guard = self.inner.lock().unwrap();
            let client = guard
                .as_mut()
                .ok_or_else(|| Error::Protocol("client is closed".into()))?;
            runtime().block_on(client.cardinality(&items))
        })
        .map_err(|e| to_py_err(py, e))
    }

    fn close(&self) {
        *self.inner.lock().unwrap() = None;
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __exit__(&self, _t: Py<PyAny>, _v: Py<PyAny>, _tb: Py<PyAny>) {
        self.close();
    }
}

struct Running {
    stop: oneshot::Sender<()>,
    handle: tokio::task::JoinHandle<()>,
}

/// A sender: serves a set so that receivers can compute intersections with it.
#[pyclass(module = "blindmatch")]
struct Server {
    server: PsiServer,
    running: Mutex<Option<Running>>,
}

#[pymethods]
impl Server {
    /// `items` is an iterable of bytes or str. Pass TLS (`cert` and `key`, PEM bytes) or
    /// `insecure=True`. `tokens` maps client ids to bearer tokens.
    /// `allow_intersect=False` refuses verified intersection; it only restrains clients that
    /// follow the protocol, since a malicious client can still tell which items matched
    /// from a cardinality answer.
    #[new]
    #[pyo3(signature = (items, *, insecure=false, cert=None, key=None, client_ca=None, secret_key=None,
                        tokens=None, quota_items=None, quota_window=None, padding_multiple=None,
                        padding_exact=None, max_request_size=1_000_000, request_timeout=600.0,
                        max_concurrent_requests=16, max_concurrent_per_client=2,
                        allow_intersect=true, allow_cardinality=true, max_reveal_calls=None,
                        setup_downloads=Some(60), setup_window=3600.0, trusted_proxies=None))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        items: &Bound<'_, PyAny>,
        insecure: bool,
        cert: Option<PyBackedBytes>,
        key: Option<PyBackedBytes>,
        client_ca: Option<PyBackedBytes>,
        secret_key: Option<PyBackedBytes>,
        tokens: Option<HashMap<String, String>>,
        quota_items: Option<u64>,
        quota_window: Option<f64>,
        padding_multiple: Option<usize>,
        padding_exact: Option<usize>,
        max_request_size: usize,
        request_timeout: f64,
        max_concurrent_requests: usize,
        max_concurrent_per_client: usize,
        allow_intersect: bool,
        allow_cardinality: bool,
        max_reveal_calls: Option<u64>,
        setup_downloads: Option<u64>,
        setup_window: f64,
        trusted_proxies: Option<Vec<String>>,
    ) -> PyResult<Server> {
        let items = self::items(items)?;
        let security = if insecure {
            if cert.is_some() || key.is_some() || client_ca.is_some() {
                return Err(PyValueError::new_err(
                    "insecure=True cannot be combined with TLS options",
                ));
            }
            Security::Insecure
        } else {
            match (&cert, &key) {
                (Some(c), Some(k)) => Security::Tls(ServerTls {
                    cert_pem: c.as_ref().to_vec(),
                    key_pem: k.as_ref().to_vec(),
                    client_ca_pem: pem(&client_ca),
                }),
                _ => return Err(PyValueError::new_err("pass cert and key, or insecure=True")),
            }
        };
        let mut config = ServerConfig::new(security);
        config.max_request_size = max_request_size;
        config.padding = padding(padding_multiple, padding_exact)?;
        config.request_timeout = Duration::try_from_secs_f64(request_timeout).map_err(|_| {
            PyValueError::new_err("request_timeout must be a positive number of seconds")
        })?;
        config.max_concurrent_requests = max_concurrent_requests;
        config.max_concurrent_per_client = max_concurrent_per_client;
        config.allow_intersect = allow_intersect;
        config.allow_cardinality = allow_cardinality;
        config.max_reveal_calls = max_reveal_calls;
        config.trusted_proxies = trusted_proxies
            .unwrap_or_default()
            .iter()
            .map(|n| n.parse::<blindmatch::IpNet>())
            .collect::<blindmatch::Result<_>>()
            .map_err(|e| to_py_err(py, e))?;
        config.setup_quota = match setup_downloads {
            Some(max_items) => Some(Quota {
                max_items,
                window: seconds(setup_window, "setup_window")?,
            }),
            None => None,
        };
        if let Some(k) = secret_key {
            let bytes = key32(k.as_ref(), "secret_key")?;
            config.secret_key = Some(valid_key(&bytes)?);
        }
        if let Some(t) = tokens {
            config.authenticator = Some(Authenticator::bearer(t).map_err(|e| to_py_err(py, e))?);
        }
        match (quota_items, quota_window) {
            (Some(max_items), Some(secs)) => {
                let window = Duration::try_from_secs_f64(secs).map_err(|_| {
                    PyValueError::new_err("quota_window must be a positive number of seconds")
                })?;
                config.quota = Some(Quota { max_items, window });
            }
            (None, None) => {}
            _ => {
                return Err(PyValueError::new_err(
                    "pass both quota_items and quota_window",
                ))
            }
        }
        let server = py
            .detach(|| PsiServer::new(&items, config))
            .map_err(|e| to_py_err(py, e))?;
        Ok(Server {
            server,
            running: Mutex::new(None),
        })
    }

    /// Start serving in the background and return the port. Use port 0 to pick a free one.
    #[pyo3(signature = (address="127.0.0.1:0"))]
    fn start(&self, py: Python<'_>, address: &str) -> PyResult<u16> {
        let mut running = self.running.lock().unwrap();
        if running.is_some() {
            return Err(PyRuntimeError::new_err("server is already running"));
        }
        let addr: std::net::SocketAddr = address.parse().map_err(|_| {
            PyValueError::new_err("address must look like host:port with a numeric IP")
        })?;
        let listener = py
            .detach(|| runtime().block_on(tokio::net::TcpListener::bind(addr)))
            .map_err(|e| to_py_err(py, Error::Io(e)))?;
        let port = listener
            .local_addr()
            .map_err(|e| to_py_err(py, Error::Io(e)))?
            .port();
        let (stop, rx) = oneshot::channel::<()>();
        let server = self.server.clone();
        let handle = runtime().spawn(async move {
            let _ = server
                .serve_listener(listener, async {
                    let _ = rx.await;
                })
                .await;
        });
        *running = Some(Running { stop, handle });
        Ok(port)
    }

    /// Replace the set. Unless a `secret_key` was given, a fresh key is generated.
    fn update_items(&self, py: Python<'_>, items_obj: &Bound<'_, PyAny>) -> PyResult<()> {
        let items = items(items_obj)?;
        py.detach(|| self.server.update_items(&items))
            .map_err(|e| to_py_err(py, e))
    }

    /// The 32 byte public key receivers verify (and may pin).
    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.server.public_key())
    }

    fn stop(&self, py: Python<'_>) {
        let running = self.running.lock().unwrap().take();
        if let Some(r) = running {
            let _ = r.stop.send(());
            py.detach(|| {
                let _ = runtime().block_on(r.handle);
            });
        }
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __exit__(&self, py: Python<'_>, _t: Py<PyAny>, _v: Py<PyAny>, _tb: Py<PyAny>) {
        self.stop(py);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(r) = self.running.get_mut().unwrap().take() {
            let _ = r.stop.send(());
        }
    }
}

/// A new random secret key (32 bytes) for `Server(secret_key=...)`. Store it like any secret.
#[pyfunction]
fn generate_secret_key(py: Python<'_>) -> Bound<'_, PyBytes> {
    PyBytes::new(py, &SecretKey::generate().to_bytes()[..])
}

/// The public key (32 bytes) for a secret key, to give to clients for pinning.
#[pyfunction]
fn public_key(py: Python<'_>, secret_key: PyBackedBytes) -> PyResult<Bound<'_, PyBytes>> {
    let bytes = key32(secret_key.as_ref(), "secret_key")?;
    let key = valid_key(&bytes)?;
    Ok(PyBytes::new(py, &key.public_key()))
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Client>()?;
    m.add_class::<Server>()?;
    m.add_function(wrap_pyfunction!(generate_secret_key, m)?)?;
    m.add_function(wrap_pyfunction!(public_key, m)?)?;
    m.add("SUITE", blindmatch::SUITE)?;
    let py = m.py();
    m.add("PsiError", py.get_type::<PsiError>())?;
    m.add("VerificationError", py.get_type::<VerificationError>())?;
    m.add(
        "PublicKeyMismatchError",
        py.get_type::<PublicKeyMismatchError>(),
    )?;
    m.add("ProtocolError", py.get_type::<ProtocolError>())?;
    m.add(
        "RequestTooLargeError",
        py.get_type::<RequestTooLargeError>(),
    )?;
    m.add("RpcError", py.get_type::<RpcError>())?;
    m.add("TransportError", py.get_type::<TransportError>())?;
    Ok(())
}
