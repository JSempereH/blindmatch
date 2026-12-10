//! gRPC server exposing a `Sender`.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tokio_stream::Stream;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};
use tracing::{info, warn};

use crate::access::{
    client_ip, default_client_id, AuthContext, Authenticator, IpNet, Quota, QuotaTracker,
};
use crate::error::{Error, Result};
use crate::group::{Point, SecretKey, MAX_BATCH, SUITE};
use crate::proto::psi_server::{Psi, PsiServer as PsiGrpc};
use crate::proto::{
    GetInfoRequest, GetInfoResponse, GetSetupRequest, GetSetupResponse, RevealRequest,
    RevealResponse,
};
use crate::protocol::{Padding, Sender, BATCH_SIZE};

pub const DEFAULT_MAX_REQUEST_SIZE: usize = 1_000_000;

/// Default `ServerConfig::setup_quota`: 60 setup downloads per client identity per hour.
pub const DEFAULT_SETUP_QUOTA: Quota = Quota {
    max_items: 60,
    window: Duration::from_secs(3600),
};

/// PEM material for the server side of TLS.
#[derive(Clone)]
pub struct ServerTls {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    /// If set, clients must present a certificate signed by this CA (mutual TLS).
    pub client_ca_pem: Option<Vec<u8>>,
}

/// Transport security. There is deliberately no default: choose one.
#[derive(Clone)]
pub enum Security {
    /// Plaintext. For loopback and tests only.
    Insecure,
    Tls(ServerTls),
}

/// Server settings. Only `security` is required, see `ServerConfig::new`.
#[derive(Clone)]
pub struct ServerConfig {
    pub security: Security,
    /// Largest number of points a receiver may send in one call (default 1,000,000).
    pub max_request_size: usize,
    /// Hide the true set size by adding dummy elements (default: none).
    pub padding: Padding,
    /// Keep this key for the lifetime of the server, including across `update_items`.
    /// Gives a stable public key that receivers can pin, at the price that receivers can
    /// diff the setups of different set versions. Default: a fresh key per set.
    pub secret_key: Option<SecretKey>,
    /// Cap the items each client identity may submit per time window (default: none).
    pub quota: Option<Quota>,
    /// Cap the setup downloads (`GetSetup` calls) each client identity may start per time
    /// window; `max_items` counts downloads. A download costs the server 32 bytes per set
    /// element for a request of a few bytes, so this bounds that amplification. Default 60
    /// per hour; `None` removes the limit. Clients download the setup on every call.
    pub setup_quota: Option<Quota>,
    /// Decide who the caller is. Default: certificate fingerprint under mutual TLS, else peer IP.
    pub authenticator: Option<Authenticator>,
    /// Reverse proxies or load balancers in front of the server (default: none). A connection
    /// from one of them is attributed to the client address it forwards in `x-forwarded-for`,
    /// so IP based quotas apply per client and not per proxy. List only proxies you control
    /// that overwrite or append that header: anyone else could set it to any address.
    pub trusted_proxies: Vec<IpNet>,
    /// Longest a single GetSetup or Reveal call may run, including the time the client takes
    /// to read the response (default 10 minutes).
    pub request_timeout: Duration,
    /// Calls of each kind (setup downloads, reveals) served at the same time; further calls
    /// get UNAVAILABLE (default 16).
    pub max_concurrent_requests: usize,
    /// Calls one client identity may have open at the same time; further calls get
    /// RESOURCE_EXHAUSTED (default 2). Stops one client from holding every slot.
    pub max_concurrent_per_client: usize,
    /// Serve `Reveal` (verified intersection). Default true.
    pub allow_intersect: bool,
    /// Serve `RevealShuffled` (cardinality only, no proofs). Default true.
    ///
    /// Turning off `allow_intersect` stops honest clients from learning items, but it does
    /// not stop a malicious one: with a different blind per item it can tell which of its
    /// items matched from a shuffled response. Cardinality only protects against receivers
    /// that follow the protocol.
    pub allow_cardinality: bool,
    /// Accept at most this many Reveal / RevealShuffled calls over the life of the server,
    /// counted when a call starts, whether or not it succeeds (default: unlimited).
    pub max_reveal_calls: Option<u64>,
}

impl ServerConfig {
    pub fn new(security: Security) -> Self {
        ServerConfig {
            security,
            max_request_size: DEFAULT_MAX_REQUEST_SIZE,
            padding: Padding::None,
            secret_key: None,
            quota: None,
            setup_quota: Some(DEFAULT_SETUP_QUOTA),
            authenticator: None,
            trusted_proxies: Vec::new(),
            request_timeout: Duration::from_secs(600),
            max_concurrent_requests: 16,
            max_concurrent_per_client: 2,
            allow_intersect: true,
            allow_cardinality: true,
            max_reveal_calls: None,
        }
    }
}

struct Inner {
    sender: RwLock<Arc<Sender>>,
    config: ServerConfig,
    quota: Option<QuotaTracker>,
    setup_quota: Option<QuotaTracker>,
    setup_permits: Arc<Semaphore>,
    reveal_permits: Arc<Semaphore>,
    /// Open calls per client identity. Entries are removed when they reach zero.
    active: Arc<Mutex<HashMap<String, usize>>>,
    /// Reveal calls started, for `max_reveal_calls`.
    reveals_started: AtomicU64,
    /// Number of reveal calls that finished successfully.
    completed: tokio::sync::watch::Sender<u64>,
}

/// Serves a set over gRPC so that receivers can compute an intersection with it.
///
/// Cloning is cheap and clones share state, so keep a clone to call
/// `update_items` while another one is serving.
#[derive(Clone)]
pub struct PsiServer {
    inner: Arc<Inner>,
}

#[derive(Clone, Copy)]
enum Kind {
    Setup,
    Reveal,
}

/// One open call of one client. Releases the per client count on drop.
struct ClientSlot {
    active: Arc<Mutex<HashMap<String, usize>>>,
    client: String,
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut map = self.active.lock().unwrap();
        if let Some(n) = map.get_mut(&self.client) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.client);
            }
        }
    }
}

/// What a running call holds: a global permit for its kind and a per client slot.
struct Slot {
    _global: OwnedSemaphorePermit,
    _client: ClientSlot,
}

type BoxStream<T> = Pin<Box<dyn Stream<Item = std::result::Result<T, Status>> + Send>>;

fn audit_ok(client: &str, rpc: &str, items: usize) {
    info!(target: "blindmatch::audit", client, rpc, items, outcome = "ok");
}

fn audit_denied(client: &str, rpc: &str, reason: &str) {
    warn!(target: "blindmatch::audit", client, rpc, outcome = "denied", reason);
}

impl PsiServer {
    pub fn new<T: AsRef<[u8]>>(items: &[T], config: ServerConfig) -> Result<Self> {
        if !config.allow_intersect && !config.allow_cardinality {
            return Err(Error::Config(
                "allow_intersect and allow_cardinality are both off: nothing to serve".into(),
            ));
        }
        let mutual_tls = matches!(&config.security, Security::Tls(t) if t.client_ca_pem.is_some());
        if config.quota.is_some() && config.authenticator.is_none() && !mutual_tls {
            warn!(
                "quota without an authenticator or mutual TLS: clients are identified by IP \
                 address (IPv6 by /64), which an attacker with many addresses can multiply"
            );
        }
        if matches!(config.security, Security::Insecure) && config.authenticator.is_some() {
            warn!("authentication on a plaintext server: credentials travel unencrypted");
        }
        let sender = Self::build_sender(items, &config)?;
        Ok(PsiServer {
            inner: Arc::new(Inner {
                sender: RwLock::new(Arc::new(sender)),
                quota: config.quota.map(QuotaTracker::new),
                setup_quota: config.setup_quota.map(QuotaTracker::new),
                setup_permits: Arc::new(Semaphore::new(config.max_concurrent_requests)),
                reveal_permits: Arc::new(Semaphore::new(config.max_concurrent_requests)),
                active: Arc::new(Mutex::new(HashMap::new())),
                reveals_started: AtomicU64::new(0),
                completed: tokio::sync::watch::channel(0).0,
                config,
            }),
        })
    }

    fn build_sender<T: AsRef<[u8]>>(items: &[T], config: &ServerConfig) -> Result<Sender> {
        Sender::with_options(items, config.secret_key.clone(), config.padding)
    }

    /// Wait until `count` reveal calls have finished successfully since the server was created.
    ///
    /// Used by `blindmatch swap` to stop serving once the peer has had its turn.
    pub async fn wait_for_reveals(&self, count: u64) {
        let mut rx = self.inner.completed.subscribe();
        // The sender lives in `Inner`, which `self` keeps alive, so this cannot fail.
        let _ = rx.wait_for(|done| *done >= count).await;
    }

    /// The public key receivers verify against (and may pin).
    pub fn public_key(&self) -> Point {
        *self.current().public_key()
    }

    /// Replace the set. Unless `ServerConfig::secret_key` is set a fresh key is generated.
    /// Calls in flight finish with the old set, new calls see the new one.
    pub fn update_items<T: AsRef<[u8]>>(&self, items: &[T]) -> Result<()> {
        let fresh = Arc::new(Self::build_sender(items, &self.inner.config)?);
        *self.inner.sender.write().unwrap() = fresh;
        Ok(())
    }

    fn current(&self) -> Arc<Sender> {
        self.inner.sender.read().unwrap().clone()
    }

    /// Bind `addr` and serve until the process ends.
    pub async fn serve(self, addr: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(addr).await?;
        self.serve_listener(listener, std::future::pending()).await
    }

    /// Serve on an existing listener until `shutdown` completes.
    pub async fn serve_listener<F: Future<Output = ()>>(
        self,
        listener: TcpListener,
        shutdown: F,
    ) -> Result<()> {
        let mut builder = Server::builder()
            .tcp_keepalive(Some(Duration::from_secs(60)))
            .http2_keepalive_interval(Some(Duration::from_secs(30)))
            .http2_keepalive_timeout(Some(Duration::from_secs(20)))
            .max_concurrent_streams(Some(
                (self.inner.config.max_concurrent_requests * 4).max(1) as u32
            ));
        if let Security::Tls(t) = &self.inner.config.security {
            let mut tls =
                ServerTlsConfig::new().identity(Identity::from_pem(&t.cert_pem, &t.key_pem));
            if let Some(ca) = &t.client_ca_pem {
                tls = tls.client_ca_root(Certificate::from_pem(ca));
            }
            builder = builder.tls_config(tls)?;
        }
        builder
            .add_service(PsiGrpc::new(self))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown)
            .await?;
        Ok(())
    }

    /// Identify the caller, or refuse it.
    fn authenticate<T>(
        &self,
        request: &Request<T>,
        rpc: &str,
    ) -> std::result::Result<String, Status> {
        let certs = request.peer_certs();
        let leaf = certs.as_ref().and_then(|c| c.first()).map(|c| c.as_ref());
        let ctx = AuthContext {
            metadata: request.metadata(),
            peer_cert: leaf,
            remote_addr: request.remote_addr(),
            client_ip: client_ip(
                request.remote_addr(),
                request.metadata(),
                &self.inner.config.trusted_proxies,
            ),
        };
        match &self.inner.config.authenticator {
            Some(auth) => auth.authenticate(&ctx).inspect_err(|e| {
                audit_denied(&default_client_id(&ctx), rpc, e.message());
            }),
            None => Ok(default_client_id(&ctx)),
        }
    }

    /// Reserve a per client slot and a global permit for a call, or refuse it.
    fn slot(&self, client: &str, rpc: &str, kind: Kind) -> std::result::Result<Slot, Status> {
        let client_slot = {
            let mut map = self.inner.active.lock().unwrap();
            let n = map.entry(client.to_string()).or_insert(0);
            if *n >= self.inner.config.max_concurrent_per_client {
                if *n == 0 {
                    map.remove(client);
                }
                audit_denied(client, rpc, "too many concurrent calls from this client");
                return Err(Status::resource_exhausted(
                    "too many concurrent calls from this client",
                ));
            }
            *n += 1;
            ClientSlot {
                active: self.inner.active.clone(),
                client: client.to_string(),
            }
        };
        let permits = match kind {
            Kind::Setup => &self.inner.setup_permits,
            Kind::Reveal => &self.inner.reveal_permits,
        };
        // On failure `client_slot` is dropped, which releases the per client count.
        let global = permits.clone().try_acquire_owned().map_err(|_| {
            audit_denied(client, rpc, "server busy");
            Status::unavailable("server busy, try again later")
        })?;
        Ok(Slot {
            _global: global,
            _client: client_slot,
        })
    }

    /// Admit a Reveal or RevealShuffled call: mode allowed, slot free, call budget left.
    fn admit_reveal(&self, client: &str, shuffle: bool) -> std::result::Result<Slot, Status> {
        let (rpc, allowed, what) = if shuffle {
            (
                "reveal_shuffled",
                self.inner.config.allow_cardinality,
                "cardinality",
            )
        } else {
            ("reveal", self.inner.config.allow_intersect, "intersection")
        };
        if !allowed {
            audit_denied(client, rpc, "mode disabled");
            return Err(Status::permission_denied(format!(
                "{what} is disabled on this server"
            )));
        }
        let slot = self.slot(client, rpc, Kind::Reveal)?;
        if let Some(max) = self.inner.config.max_reveal_calls {
            // Refused calls also increment the counter; it only ever grows, which is harmless.
            if self.inner.reveals_started.fetch_add(1, Ordering::SeqCst) >= max {
                audit_denied(client, rpc, "reveal call budget used up");
                return Err(Status::permission_denied(format!(
                    "this server accepts only {max} reveal calls"
                )));
            }
        }
        Ok(slot)
    }

    fn reveal_stream(
        &self,
        client: String,
        slot: Slot,
        mut inbound: Streaming<RevealRequest>,
        shuffle: bool,
    ) -> BoxStream<RevealResponse> {
        let this = self.clone();
        let sender = self.current(); // pinned: a concurrent update cannot mix keys
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let _slot = slot;
            let rpc = if shuffle { "reveal_shuffled" } else { "reveal" };
            let timeout = this.inner.config.request_timeout;
            let run = this.run_reveal(&client, &sender, &mut inbound, shuffle, &tx);
            let outcome = match tokio::time::timeout(timeout, run).await {
                Ok(r) => r,
                Err(_) => Err(Status::deadline_exceeded("request took too long")),
            };
            match outcome {
                Ok(items) => {
                    audit_ok(&client, rpc, items);
                    this.inner.completed.send_modify(|n| *n += 1);
                }
                Err(status) => {
                    audit_denied(&client, rpc, status.message());
                    let _ = tx.send(Err(status)).await;
                }
            }
        });
        Box::pin(ReceiverStream::new(rx))
    }

    /// Process the request stream. Returns the number of items handled.
    async fn run_reveal(
        &self,
        client: &str,
        sender: &Arc<Sender>,
        inbound: &mut Streaming<RevealRequest>,
        shuffle: bool,
        tx: &mpsc::Sender<std::result::Result<RevealResponse, Status>>,
    ) -> std::result::Result<usize, Status> {
        let max = self.inner.config.max_request_size;
        let mut received = 0usize;
        let mut pending: Vec<Point> = Vec::new();
        let mut seen_short = false;
        while let Some(msg) = inbound.message().await? {
            if msg.public_key.as_slice() != sender.public_key() {
                return Err(Status::failed_precondition(
                    "public_key does not match the current setup; fetch the setup again",
                ));
            }
            if msg.points.len() > MAX_BATCH {
                return Err(Status::invalid_argument(format!(
                    "at most {MAX_BATCH} points per message"
                )));
            }
            // Each message costs a proof (and a worker task), so tiny messages would multiply
            // the server's work: only the last message may be shorter than a full batch.
            if msg.points.is_empty() {
                return Err(Status::invalid_argument("empty message"));
            }
            if seen_short {
                return Err(Status::invalid_argument(format!(
                    "only the last message may have fewer than {BATCH_SIZE} points"
                )));
            }
            seen_short = msg.points.len() < BATCH_SIZE;
            received += msg.points.len();
            if received > max {
                return Err(Status::resource_exhausted(format!(
                    "request exceeds {max} points"
                )));
            }
            if let Some(quota) = &self.inner.quota {
                quota
                    .charge(client, msg.points.len() as u64)
                    .map_err(|retry| {
                        Status::resource_exhausted(format!(
                            "quota exceeded, retry in {} seconds",
                            retry.as_secs() + 1
                        ))
                    })?;
            }
            let points: Option<Vec<Point>> = msg
                .points
                .iter()
                .map(|p| p.as_slice().try_into().ok())
                .collect();
            let Some(points) = points else {
                return Err(Status::invalid_argument("points must be 32 bytes"));
            };
            let s = sender.clone();
            if shuffle {
                let out = tokio::task::spawn_blocking(move || s.evaluate(&points))
                    .await
                    .map_err(|_| Status::internal("worker failed"))?
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                pending.extend(out);
            } else {
                let revealed = tokio::task::spawn_blocking(move || s.reveal(&points))
                    .await
                    .map_err(|_| Status::internal("worker failed"))?
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                let response = RevealResponse {
                    points: revealed.evaluated.iter().map(|p| p.to_vec()).collect(),
                    proof: revealed.proof.map(|p| p.to_vec()).unwrap_or_default(),
                };
                if tx.send(Ok(response)).await.is_err() {
                    return Err(Status::cancelled("client went away"));
                }
            }
        }
        if shuffle {
            // Shuffled across the whole request so no order survives.
            pending.shuffle(&mut OsRng);
            for chunk in pending.chunks(BATCH_SIZE) {
                let response = RevealResponse {
                    points: chunk.iter().map(|p| p.to_vec()).collect(),
                    proof: Vec::new(),
                };
                if tx.send(Ok(response)).await.is_err() {
                    return Err(Status::cancelled("client went away"));
                }
            }
        }
        Ok(received)
    }
}

#[tonic::async_trait]
impl Psi for PsiServer {
    async fn get_info(
        &self,
        request: Request<GetInfoRequest>,
    ) -> std::result::Result<Response<GetInfoResponse>, Status> {
        self.authenticate(&request, "get_info")?;
        let sender = self.current();
        Ok(Response::new(GetInfoResponse {
            suite: SUITE.to_string(),
            set_size: sender.len() as u64,
            max_request_size: self.inner.config.max_request_size as u64,
            public_key: sender.public_key().to_vec(),
        }))
    }

    type GetSetupStream = BoxStream<GetSetupResponse>;

    async fn get_setup(
        &self,
        request: Request<GetSetupRequest>,
    ) -> std::result::Result<Response<Self::GetSetupStream>, Status> {
        let client = self.authenticate(&request, "get_setup")?;
        let slot = self.slot(&client, "get_setup", Kind::Setup)?;
        // Charged after the slot, so a refusal for a busy server does not use up the budget.
        if let Some(quota) = &self.inner.setup_quota {
            quota.charge(&client, 1).map_err(|retry| {
                audit_denied(&client, "get_setup", "setup download quota exceeded");
                Status::resource_exhausted(format!(
                    "setup download quota exceeded, retry in {} seconds",
                    retry.as_secs() + 1
                ))
            })?;
        }
        let sender = self.current();
        let timeout = self.inner.config.request_timeout;
        let (tx, rx) = mpsc::channel(2);
        // The slot is held by this task, which ends when the stream is sent, the client goes
        // away or the timeout fires, so a client that stops reading cannot hold it forever.
        tokio::spawn(async move {
            let _slot = slot;
            let total = sender.len();
            let chunks = total.div_ceil(BATCH_SIZE).max(1); // one empty message for an empty set
            let send_all = async {
                for i in 0..chunks {
                    let start = i * BATCH_SIZE;
                    let end = (start + BATCH_SIZE).min(total);
                    let msg = GetSetupResponse {
                        public_key: sender.public_key().to_vec(),
                        total: total as u64,
                        elements: sender.elements()[start..end]
                            .iter()
                            .map(|p| p.to_vec())
                            .collect(),
                    };
                    if tx.send(Ok(msg)).await.is_err() {
                        return false;
                    }
                }
                true
            };
            match tokio::time::timeout(timeout, send_all).await {
                Ok(true) => audit_ok(&client, "get_setup", total),
                Ok(false) => audit_denied(&client, "get_setup", "client went away"),
                Err(_) => {
                    audit_denied(&client, "get_setup", "setup download took too long");
                    // The channel may be full of unread data; then the stream just ends short,
                    // which the client reports as an incomplete setup.
                    let _ = tx.try_send(Err(Status::deadline_exceeded(
                        "setup download took too long",
                    )));
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type RevealStream = BoxStream<RevealResponse>;

    async fn reveal(
        &self,
        request: Request<Streaming<RevealRequest>>,
    ) -> std::result::Result<Response<Self::RevealStream>, Status> {
        let client = self.authenticate(&request, "reveal")?;
        let slot = self.admit_reveal(&client, false)?;
        Ok(Response::new(self.reveal_stream(
            client,
            slot,
            request.into_inner(),
            false,
        )))
    }

    type RevealShuffledStream = BoxStream<RevealResponse>;

    async fn reveal_shuffled(
        &self,
        request: Request<Streaming<RevealRequest>>,
    ) -> std::result::Result<Response<Self::RevealShuffledStream>, Status> {
        let client = self.authenticate(&request, "reveal_shuffled")?;
        let slot = self.admit_reveal(&client, true)?;
        Ok(Response::new(self.reveal_stream(
            client,
            slot,
            request.into_inner(),
            true,
        )))
    }
}
