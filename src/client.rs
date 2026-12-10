//! gRPC client running the receiver side of the protocol.

use std::future::Future;
use std::time::Duration;

use tonic::metadata::{AsciiMetadataKey, AsciiMetadataValue};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::Request;
use tracing::warn;

use crate::error::{Error, Result};
use crate::group::{decode, Element, Point, Proof, SUITE};
use crate::proto::psi_client::PsiClient as PsiGrpc;
use crate::proto::{GetInfoRequest, GetSetupRequest, RevealRequest};
use crate::protocol::{Padding, Receiver, Revealed};

/// PEM material for the client side of TLS. With no `ca_pem` the system trust store is used.
#[derive(Clone, Default)]
pub struct ClientTls {
    pub ca_pem: Option<Vec<u8>>,
    /// Client certificate and key, for servers that require mutual TLS.
    pub cert_pem: Option<Vec<u8>>,
    pub key_pem: Option<Vec<u8>>,
    /// SHA-256 of the server certificate (DER). If set, the server must present exactly this
    /// certificate, in addition to the usual CA and host name checks.
    pub server_cert_sha256: Option<[u8; 32]>,
}

/// Transport security. There is deliberately no default: choose one.
#[derive(Clone)]
pub enum ClientSecurity {
    /// Plaintext. For loopback and tests only.
    Insecure,
    Tls(ClientTls),
}

/// Optional client settings.
#[derive(Clone)]
pub struct ClientOptions {
    /// The sender public key you expect, obtained out of band. Calls fail with
    /// `PublicKeyMismatch` if the server presents another one. Without it, proofs only
    /// show that the server used *a* consistent key, not which one.
    pub pinned_public_key: Option<Point>,
    /// Hide the size of your set by adding dummy items (default: none).
    pub padding: Padding,
    /// Refuse to download a server set larger than this many elements (default 20,000,000).
    pub max_server_set_size: usize,
    /// Extra metadata sent with every call, e.g. `("authorization", "Bearer <token>")`.
    pub headers: Vec<(String, String)>,
    /// Longest `connect_with` may take, TCP and TLS handshakes included (default 10 seconds).
    pub connect_timeout: Duration,
    /// Longest one `intersect` or `cardinality` call may take from start to result, so a slow
    /// or malicious server cannot hang the client (default 10 minutes).
    pub request_timeout: Duration,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            pinned_public_key: None,
            padding: Padding::None,
            max_server_set_size: 20_000_000,
            headers: Vec::new(),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(600),
        }
    }
}

/// Computes the intersection between a local set and a remote `PsiServer`.
///
/// The server learns the size of your set (or its padded size) and nothing else.
/// You learn the intersection and the size of the server set.
pub struct PsiClient {
    grpc: PsiGrpc<Channel>,
    options: ClientOptions,
    headers: Vec<(AsciiMetadataKey, AsciiMetadataValue)>,
}

fn to_points(raw: Vec<Vec<u8>>) -> Result<Vec<Point>> {
    raw.into_iter()
        .map(|p| {
            p.try_into()
                .map_err(|_| Error::Protocol("point is not 32 bytes".into()))
        })
        .collect()
}

fn to_point(raw: &[u8]) -> Result<Point> {
    let p: Point = raw
        .try_into()
        .map_err(|_| Error::Protocol("public key is not 32 bytes".into()))?;
    decode(&p).map_err(|_| Error::Protocol("public key is not a valid group element".into()))?;
    Ok(p)
}

/// Run `f`, failing with `Error::Timeout` if it takes longer than `limit`.
async fn within<T>(limit: Duration, f: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(limit, f)
        .await
        .unwrap_or(Err(Error::Timeout(limit)))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Error::Protocol("worker failed".into()))
}

impl PsiClient {
    /// Connect to `host:port` with default options.
    pub async fn connect(target: &str, security: ClientSecurity) -> Result<Self> {
        Self::connect_with(target, security, ClientOptions::default()).await
    }

    pub async fn connect_with(
        target: &str,
        security: ClientSecurity,
        options: ClientOptions,
    ) -> Result<Self> {
        let headers = options
            .headers
            .iter()
            .map(|(k, v)| {
                let k = AsciiMetadataKey::from_bytes(k.to_ascii_lowercase().as_bytes())
                    .map_err(|_| Error::Protocol(format!("invalid header name {k:?}")))?;
                let v = AsciiMetadataValue::try_from(v.as_str())
                    .map_err(|_| Error::Protocol("invalid header value".into()))?;
                Ok((k, v))
            })
            .collect::<Result<Vec<_>>>()?;
        if matches!(security, ClientSecurity::Insecure)
            && headers.iter().any(|(k, _)| k.as_str() == "authorization")
        {
            warn!("sending an authorization header over plaintext: credentials are unencrypted");
        }
        // With a pinned certificate the TLS handshake is done in `tls::connect_pinned`, so
        // tonic itself sees a plain connection.
        let pinned = match &security {
            ClientSecurity::Tls(t) => t.server_cert_sha256,
            ClientSecurity::Insecure => None,
        };
        let scheme = match security {
            ClientSecurity::Tls(_) if pinned.is_none() => "https",
            _ => "http",
        };
        let mut endpoint = Endpoint::from_shared(format!("{scheme}://{target}"))
            .map_err(|_| Error::Protocol(format!("invalid server address {target:?}")))?
            .connect_timeout(options.connect_timeout)
            // Detect a dead connection instead of waiting on it until the call timeout.
            .tcp_keepalive(Some(Duration::from_secs(60)))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(20))
            .keep_alive_while_idle(false);
        if let (ClientSecurity::Tls(t), Some(expected)) = (&security, pinned) {
            let channel = within(
                options.connect_timeout,
                crate::tls::connect_pinned(endpoint, t, expected),
            )
            .await?;
            return Ok(PsiClient {
                grpc: PsiGrpc::new(channel),
                options,
                headers,
            });
        }
        if let ClientSecurity::Tls(t) = security {
            let mut tls = ClientTlsConfig::new();
            tls = match &t.ca_pem {
                Some(ca) => tls.ca_certificate(Certificate::from_pem(ca)),
                None => tls.with_native_roots(),
            };
            if let (Some(cert), Some(key)) = (&t.cert_pem, &t.key_pem) {
                tls = tls.identity(Identity::from_pem(cert, key));
            }
            endpoint = endpoint.tls_config(tls)?;
        }
        let channel = within(options.connect_timeout, async {
            Ok(endpoint.connect().await?)
        })
        .await?;
        Ok(PsiClient {
            grpc: PsiGrpc::new(channel),
            options,
            headers,
        })
    }

    fn request<T>(&self, message: T) -> Request<T> {
        let mut req = Request::new(message);
        for (k, v) in &self.headers {
            req.metadata_mut().insert(k.clone(), v.clone());
        }
        req
    }

    /// Check the suite and the key, and download the sender set. Returns (public key, setup).
    async fn handshake(&mut self) -> Result<(Point, Vec<Element>, u64)> {
        let info = self
            .grpc
            .get_info(self.request(GetInfoRequest {}))
            .await?
            .into_inner();
        if info.suite != SUITE {
            return Err(Error::Protocol(format!(
                "unsupported suite {:?}, expected {SUITE:?}",
                info.suite
            )));
        }
        let public_key = to_point(&info.public_key)?;
        if let Some(pinned) = &self.options.pinned_public_key {
            if *pinned != public_key {
                return Err(Error::PublicKeyMismatch);
            }
        }
        if info.set_size > self.options.max_server_set_size as u64 {
            return Err(Error::ServerSetTooLarge {
                size: info.set_size,
                max: self.options.max_server_set_size,
            });
        }

        let mut stream = self
            .grpc
            .get_setup(self.request(GetSetupRequest {}))
            .await?
            .into_inner();
        let mut total = None;
        let mut setup: Vec<Element> = Vec::new();
        while let Some(msg) = stream.message().await? {
            if msg.public_key != public_key {
                return Err(Error::Protocol(
                    "setup was made with a different public key".into(),
                ));
            }
            match total {
                None => {
                    if msg.total > self.options.max_server_set_size as u64 {
                        return Err(Error::ServerSetTooLarge {
                            size: msg.total,
                            max: self.options.max_server_set_size,
                        });
                    }
                    total = Some(msg.total);
                }
                Some(t) if t != msg.total => {
                    return Err(Error::Protocol("setup size changed".into()))
                }
                _ => {}
            }
            setup.extend(to_points(msg.elements)?);
            if setup.len() as u64 > total.unwrap_or(0) {
                return Err(Error::Protocol("setup is longer than announced".into()));
            }
        }
        if total != Some(setup.len() as u64) {
            return Err(Error::Protocol("incomplete setup from server".into()));
        }
        Ok((public_key, setup, info.max_request_size))
    }

    fn check_size(n: usize, max: u64) -> Result<()> {
        if max != 0 && n as u64 > max {
            return Err(Error::RequestTooLarge {
                got: n,
                max: max as usize,
            });
        }
        Ok(())
    }

    /// Items of `items` that are also in the server set, in your order, duplicates removed.
    ///
    /// Every response is verified with the server's DLEQ proof (RFC 9497): a server that
    /// answers with anything other than its one key is detected and the call fails with
    /// `Error::Verification`. Fails with `Error::Timeout` after `request_timeout`.
    pub async fn intersect<T: AsRef<[u8]>>(&mut self, items: &[T]) -> Result<Vec<Vec<u8>>> {
        let limit = self.options.request_timeout;
        within(limit, self.intersect_inner(items)).await
    }

    async fn intersect_inner<T: AsRef<[u8]>>(&mut self, items: &[T]) -> Result<Vec<Vec<u8>>> {
        if items.is_empty() {
            return Ok(vec![]);
        }
        let owned: Vec<Vec<u8>> = items.iter().map(|i| i.as_ref().to_vec()).collect();
        let padding = self.options.padding;
        let receiver = blocking(move || Receiver::new(&owned, padding)).await??;
        let (public_key, setup, max) = self.handshake().await?;
        Self::check_size(receiver.request().len(), max)?;

        let messages: Vec<RevealRequest> = receiver
            .batches()
            .map(|b| RevealRequest {
                public_key: public_key.to_vec(),
                points: b.iter().map(|p| p.to_vec()).collect(),
            })
            .collect();
        let expected = messages.len();
        let mut inbound = self
            .grpc
            .reveal(self.request(tokio_stream::iter(messages)))
            .await?
            .into_inner();
        let mut responses = Vec::with_capacity(expected);
        while let Some(msg) = inbound.message().await? {
            if responses.len() == expected {
                return Err(Error::Protocol(
                    "more response batches than requested".into(),
                ));
            }
            let proof: Option<Proof> = match msg.proof.len() {
                0 => None,
                64 => Some(msg.proof.try_into().unwrap()),
                _ => return Err(Error::Protocol("proof is not 64 bytes".into())),
            };
            responses.push(Revealed {
                evaluated: to_points(msg.points)?,
                proof,
            });
        }
        blocking(move || receiver.intersection(&public_key, &setup, &responses)).await?
    }

    /// Size of the intersection only. The server shuffles, so no item is identified by this
    /// client (which uses one shared blind, as the mode requires).
    ///
    /// This mode carries no proofs (the shuffle hides which answer belongs to which item),
    /// so a dishonest server can make the count wrong. It still cannot learn your items.
    /// Fails with `Error::Timeout` after `request_timeout`.
    pub async fn cardinality<T: AsRef<[u8]>>(&mut self, items: &[T]) -> Result<usize> {
        let limit = self.options.request_timeout;
        within(limit, self.cardinality_inner(items)).await
    }

    async fn cardinality_inner<T: AsRef<[u8]>>(&mut self, items: &[T]) -> Result<usize> {
        if items.is_empty() {
            return Ok(0);
        }
        let owned: Vec<Vec<u8>> = items.iter().map(|i| i.as_ref().to_vec()).collect();
        let padding = self.options.padding;
        let receiver = blocking(move || Receiver::new_cardinality(&owned, padding)).await??;
        let (public_key, setup, max) = self.handshake().await?;
        Self::check_size(receiver.request().len(), max)?;

        let messages: Vec<RevealRequest> = receiver
            .batches()
            .map(|b| RevealRequest {
                public_key: public_key.to_vec(),
                points: b.iter().map(|p| p.to_vec()).collect(),
            })
            .collect();
        let mut inbound = self
            .grpc
            .reveal_shuffled(self.request(tokio_stream::iter(messages)))
            .await?
            .into_inner();
        let mut evaluated = Vec::with_capacity(receiver.request().len());
        while let Some(msg) = inbound.message().await? {
            evaluated.extend(to_points(msg.points)?);
            if evaluated.len() > receiver.request().len() {
                return Err(Error::Protocol("more points than requested".into()));
            }
        }
        blocking(move || receiver.cardinality(&setup, &evaluated)).await?
    }
}
