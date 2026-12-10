use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use blindmatch::proto::psi_client::PsiClient as RawClient;
use blindmatch::proto::psi_server::{Psi, PsiServer as PsiGrpc};
use blindmatch::proto::{
    GetInfoRequest, GetInfoResponse, GetSetupRequest, GetSetupResponse, RevealRequest,
    RevealResponse,
};
use blindmatch::{
    Authenticator, ClientOptions, ClientSecurity, ClientTls, Error, Padding, PsiClient, PsiServer,
    Quota, Receiver, SecretKey, Security, ServerConfig, ServerTls,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

struct Running {
    addr: SocketAddr,
    server: PsiServer,
    _stop: oneshot::Sender<()>,
}

async fn start(items: &[String], config: ServerConfig) -> Running {
    let server = PsiServer::new(items, config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = oneshot::channel::<()>();
    let s = server.clone();
    tokio::spawn(async move {
        s.serve_listener(listener, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    Running {
        addr,
        server,
        _stop: stop,
    }
}

fn ids(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|i| format!("id-{i}")).collect()
}

fn bytes(v: Vec<String>) -> Vec<Vec<u8>> {
    v.into_iter().map(String::into_bytes).collect()
}

fn insecure() -> ServerConfig {
    ServerConfig::new(Security::Insecure)
}

async fn plain(r: &Running) -> PsiClient {
    connect(r, ClientOptions::default()).await
}

async fn connect(r: &Running, options: ClientOptions) -> PsiClient {
    PsiClient::connect_with(&r.addr.to_string(), ClientSecurity::Insecure, options)
        .await
        .unwrap()
}

fn code(e: Error) -> tonic::Code {
    match e {
        Error::Rpc(s) => s.code(),
        other => panic!("expected an rpc error, got {other}"),
    }
}

// ---- functionality ---------------------------------------------------------------

#[tokio::test]
async fn intersect_and_cardinality() {
    let r = start(&ids(0..300), insecure()).await;
    let mut c = plain(&r).await;
    assert_eq!(
        c.intersect(&ids(250..400)).await.unwrap(),
        bytes(ids(250..300))
    );
    assert_eq!(c.cardinality(&ids(250..400)).await.unwrap(), 50);
}

#[tokio::test]
async fn empty_sets() {
    let r = start(&ids(0..10), insecure()).await;
    let mut c = plain(&r).await;
    let none: [&str; 0] = [];
    assert!(c.intersect(&none).await.unwrap().is_empty());
    assert_eq!(c.cardinality(&none).await.unwrap(), 0);

    let empty = start(&[], insecure()).await;
    let mut c = plain(&empty).await;
    assert!(c.intersect(&ids(0..5)).await.unwrap().is_empty());
    assert_eq!(c.cardinality(&ids(0..5)).await.unwrap(), 0);
}

#[tokio::test]
async fn multi_batch_request_and_setup() {
    // More than one batch (16384 points per message) in both directions.
    let all = ids(0..17000);
    let r = start(&all, insecure()).await;
    let mut c = plain(&r).await;
    let mine: Vec<String> = all.iter().step_by(2).cloned().collect();
    assert_eq!(c.intersect(&mine).await.unwrap().len(), 8500);
    assert_eq!(c.cardinality(&mine).await.unwrap(), 8500);
}

#[tokio::test]
async fn update_items_rotates_key_by_default() {
    let r = start(&["id-1".to_string()], insecure()).await;
    let mut c = plain(&r).await;
    let before = r.server.public_key();
    assert_eq!(c.intersect(&["id-1"]).await.unwrap().len(), 1);
    r.server.update_items(&["other"]).unwrap();
    assert_ne!(before, r.server.public_key());
    assert!(c.intersect(&["id-1"]).await.unwrap().is_empty());
    assert_eq!(c.intersect(&["other"]).await.unwrap().len(), 1);
}

#[tokio::test]
async fn persistent_key_keeps_public_key_and_pin_works_across_updates() {
    let key = SecretKey::generate();
    let mut cfg = insecure();
    cfg.secret_key = Some(key.clone());
    let r = start(&ids(0..5), cfg).await;
    assert_eq!(r.server.public_key(), key.public_key());
    let mut c = connect(
        &r,
        ClientOptions {
            pinned_public_key: Some(key.public_key()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(c.intersect(&ids(3..9)).await.unwrap().len(), 2);
    r.server.update_items(&ids(4..9)).unwrap();
    assert_eq!(r.server.public_key(), key.public_key());
    assert_eq!(c.intersect(&ids(3..9)).await.unwrap().len(), 5);
}

// ---- limits and validation ---------------------------------------------------------

#[tokio::test]
async fn client_enforces_request_limit() {
    let mut cfg = insecure();
    cfg.max_request_size = 10;
    let r = start(&ids(0..3), cfg).await;
    let mut c = plain(&r).await;
    let err = c.intersect(&ids(0..11)).await.unwrap_err();
    assert!(matches!(err, Error::RequestTooLarge { got: 11, max: 10 }));
}

#[tokio::test]
async fn server_validates_input() {
    let mut cfg = insecure();
    cfg.max_request_size = 10;
    let r = start(&ids(0..3), cfg).await;
    let mut raw = RawClient::connect(format!("http://{}", r.addr))
        .await
        .unwrap();
    let pk = raw
        .get_setup(GetSetupRequest {})
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap()
        .public_key;

    async fn code_of(
        raw: &mut RawClient<tonic::transport::Channel>,
        public_key: Vec<u8>,
        points: Vec<Vec<u8>>,
    ) -> tonic::Code {
        code_of_messages(raw, public_key, vec![points]).await
    }

    let valid = Receiver::new(&ids(0..11), Padding::None).unwrap();
    let one: Vec<u8> = valid.request()[0].to_vec();
    // Invalid encodings: identity, high bit set, wrong length.
    for bad in [vec![0u8; 32], vec![0xff; 32], vec![1; 5], vec![]] {
        assert_eq!(
            code_of(&mut raw, pk.clone(), vec![bad]).await,
            tonic::Code::InvalidArgument
        );
    }
    // Stale or wrong key.
    assert_eq!(
        code_of(&mut raw, b"wrong".to_vec(), vec![one.clone()]).await,
        tonic::Code::FailedPrecondition
    );
    // Over the request limit.
    let many: Vec<Vec<u8>> = valid.request().iter().map(|p| p.to_vec()).collect();
    assert_eq!(
        code_of(&mut raw, pk.clone(), many).await,
        tonic::Code::ResourceExhausted
    );
    // More points in one message than one DLEQ proof can cover.
    let huge = vec![one.clone(); blindmatch::group::MAX_BATCH + 1];
    assert_eq!(
        code_of(&mut raw, pk.clone(), huge).await,
        tonic::Code::InvalidArgument
    );
    // Empty messages, and short messages that are not the last one, would make the server
    // build one proof per handful of points.
    assert_eq!(
        code_of(&mut raw, pk.clone(), vec![]).await,
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        code_of_messages(
            &mut raw,
            pk.clone(),
            vec![vec![one.clone()], vec![one.clone()]]
        )
        .await,
        tonic::Code::InvalidArgument
    );
    // A single short message is a valid (last) batch.
    assert_eq!(code_of(&mut raw, pk, vec![one]).await, tonic::Code::Ok);
}

/// Send `messages` as one Reveal call and return how it ended.
async fn code_of_messages(
    raw: &mut RawClient<tonic::transport::Channel>,
    public_key: Vec<u8>,
    messages: Vec<Vec<Vec<u8>>>,
) -> tonic::Code {
    let req = tokio_stream::iter(
        messages
            .into_iter()
            .map(move |points| RevealRequest {
                public_key: public_key.clone(),
                points,
            })
            .collect::<Vec<_>>(),
    );
    let mut s = match raw.reveal(req).await {
        Ok(r) => r.into_inner(),
        Err(e) => return e.code(),
    };
    loop {
        match s.message().await {
            Ok(Some(_)) => continue,
            Ok(None) => return tonic::Code::Ok,
            Err(e) => return e.code(),
        }
    }
}

#[tokio::test]
async fn setup_downloads_are_rate_limited() {
    let mut cfg = insecure();
    cfg.setup_quota = Some(Quota {
        max_items: 2,
        window: Duration::from_secs(3600),
    });
    let r = start(&ids(0..10), cfg).await;
    let mut c = plain(&r).await;
    // Each call downloads the setup once.
    assert_eq!(c.intersect(&ids(0..3)).await.unwrap().len(), 3);
    assert_eq!(c.cardinality(&ids(0..3)).await.unwrap(), 3);
    assert_eq!(
        code(c.intersect(&ids(0..3)).await.unwrap_err()),
        tonic::Code::ResourceExhausted
    );
    // The default is on.
    assert!(ServerConfig::new(Security::Insecure).setup_quota.is_some());
}

#[tokio::test]
async fn client_gives_up_on_a_server_that_never_answers() {
    // Accepts TCP connections and never says anything.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            held.push(sock);
        }
    });
    let opts = ClientOptions {
        connect_timeout: Duration::from_millis(300),
        request_timeout: Duration::from_millis(300),
        ..Default::default()
    };
    let started = std::time::Instant::now();
    let outcome = async {
        let mut c =
            PsiClient::connect_with(&addr.to_string(), ClientSecurity::Insecure, opts).await?;
        c.intersect(&ids(0..3)).await
    }
    .await;
    assert!(matches!(outcome, Err(Error::Timeout(_))), "{outcome:?}");
    assert!(started.elapsed() < Duration::from_secs(3));

    // A TLS client stuck in the handshake is cut off by the connect timeout.
    let opts = ClientOptions {
        connect_timeout: Duration::from_millis(300),
        ..Default::default()
    };
    let tls = ClientSecurity::Tls(ClientTls::default());
    let res = PsiClient::connect_with(&format!("localhost:{}", addr.port()), tls, opts).await;
    assert!(res.is_err());
}

#[tokio::test]
async fn request_timeout_is_enforced() {
    let mut cfg = insecure();
    cfg.request_timeout = Duration::from_millis(1);
    let r = start(&ids(0..10), cfg).await;
    let mut c = plain(&r).await;
    let err = c.intersect(&ids(0..3000)).await.unwrap_err();
    assert_eq!(code(err), tonic::Code::DeadlineExceeded);
}

#[tokio::test]
async fn busy_server_refuses_instead_of_queueing() {
    let mut cfg = insecure();
    cfg.max_concurrent_requests = 0;
    let r = start(&ids(0..3), cfg).await;
    let mut c = plain(&r).await;
    assert_eq!(
        code(c.intersect(&ids(0..3)).await.unwrap_err()),
        tonic::Code::Unavailable
    );
}

/// A raw client with a tiny HTTP/2 window that opens GetSetup and never reads it.
/// The server set must be larger than what the server buffers on its side (HTTP/2 send
/// buffer, encoder, channel), a few MB, or the server finishes before the client stalls.
async fn stalled_setup(r: &Running) -> impl Sized {
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{}", r.addr))
        .unwrap()
        .initial_stream_window_size(Some(1024))
        .initial_connection_window_size(Some(1024))
        .connect()
        .await
        .unwrap();
    let mut raw = RawClient::new(channel);
    let stream = raw
        .get_setup(GetSetupRequest {})
        .await
        .unwrap()
        .into_inner();
    (raw, stream)
}

#[tokio::test]
async fn unread_setup_streams_release_their_slot_after_the_timeout() {
    let mut cfg = insecure();
    cfg.max_concurrent_requests = 1;
    cfg.max_concurrent_per_client = 10;
    // Generous enough that a loaded machine still reaches the first check in time.
    cfg.request_timeout = Duration::from_secs(4);
    let r = start(&ids(0..150_000), cfg).await;
    let _held = stalled_setup(&r).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut c = plain(&r).await;
    assert_eq!(
        code(c.intersect(&ids(0..3)).await.unwrap_err()),
        tonic::Code::Unavailable
    );
    // Past the timeout the stalled download is cut off and others are served again.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    assert_eq!(c.intersect(&ids(0..3)).await.unwrap().len(), 3);
}

#[tokio::test]
async fn one_client_cannot_take_every_slot() {
    let mut cfg = insecure();
    cfg.max_concurrent_per_client = 1;
    let r = start(&ids(0..150_000), cfg).await;
    let held = stalled_setup(&r).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut c = plain(&r).await;
    assert_eq!(
        code(c.intersect(&ids(0..3)).await.unwrap_err()),
        tonic::Code::ResourceExhausted
    );
    drop(held);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(c.intersect(&ids(0..3)).await.unwrap().len(), 3);
}

#[tokio::test]
async fn modes_can_be_disabled() {
    let mut cfg = insecure();
    cfg.allow_intersect = false;
    let r = start(&ids(0..10), cfg).await;
    let mut c = plain(&r).await;
    assert_eq!(
        code(c.intersect(&ids(0..3)).await.unwrap_err()),
        tonic::Code::PermissionDenied
    );
    assert_eq!(c.cardinality(&ids(0..3)).await.unwrap(), 3);

    let mut cfg = insecure();
    cfg.allow_cardinality = false;
    let r = start(&ids(0..10), cfg).await;
    let mut c = plain(&r).await;
    assert_eq!(c.intersect(&ids(0..3)).await.unwrap().len(), 3);
    assert_eq!(
        code(c.cardinality(&ids(0..3)).await.unwrap_err()),
        tonic::Code::PermissionDenied
    );

    let mut cfg = insecure();
    cfg.allow_intersect = false;
    cfg.allow_cardinality = false;
    assert!(PsiServer::new(&ids(0..3), cfg).is_err());
}

#[tokio::test]
async fn reveal_call_budget() {
    let mut cfg = insecure();
    cfg.max_reveal_calls = Some(1);
    let r = start(&ids(0..10), cfg).await;
    let mut c = plain(&r).await;
    assert_eq!(c.intersect(&ids(0..3)).await.unwrap().len(), 3);
    assert_eq!(
        code(c.intersect(&ids(0..3)).await.unwrap_err()),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        code(c.cardinality(&ids(0..3)).await.unwrap_err()),
        tonic::Code::PermissionDenied
    );
}

#[tokio::test]
async fn client_refuses_oversized_server_sets() {
    let r = start(&ids(0..10), insecure()).await;
    let mut c = connect(
        &r,
        ClientOptions {
            max_server_set_size: 5,
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(
        c.intersect(&ids(0..3)).await,
        Err(Error::ServerSetTooLarge { size: 10, max: 5 })
    ));
}

// ---- access control ---------------------------------------------------------------

#[tokio::test]
async fn quota_limits_items_per_client() {
    let mut cfg = insecure();
    cfg.quota = Some(Quota {
        max_items: 10,
        window: Duration::from_secs(3600),
    });
    let r = start(&ids(0..20), cfg).await;
    let mut c = plain(&r).await;
    assert_eq!(c.intersect(&ids(0..6)).await.unwrap().len(), 6);
    let err = c.intersect(&ids(0..6)).await.unwrap_err();
    assert_eq!(code(err), tonic::Code::ResourceExhausted);
    // Within what is left of the quota it still works, and cardinality counts too.
    assert_eq!(c.intersect(&ids(0..4)).await.unwrap().len(), 4);
    assert_eq!(
        code(c.cardinality(&ids(0..1)).await.unwrap_err()),
        tonic::Code::ResourceExhausted
    );
}

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn trusted_proxies_give_each_forwarded_client_its_own_quota() {
    let quota = || {
        Some(Quota {
            max_items: 5,
            window: Duration::from_secs(3600),
        })
    };
    let forwarded = |ip: &str| ClientOptions {
        headers: vec![("x-forwarded-for".into(), ip.into())],
        ..Default::default()
    };

    // The test client connects from 127.0.0.1, which is trusted here.
    let mut cfg = insecure();
    cfg.quota = quota();
    cfg.trusted_proxies = vec!["127.0.0.0/8".parse().unwrap()];
    let r = start(&ids(0..10), cfg).await;
    let mut a = connect(&r, forwarded("203.0.113.1")).await;
    let mut b = connect(&r, forwarded("203.0.113.2")).await;
    assert_eq!(a.intersect(&ids(0..5)).await.unwrap().len(), 5);
    assert_eq!(b.intersect(&ids(0..5)).await.unwrap().len(), 5);
    assert_eq!(
        code(a.intersect(&ids(0..1)).await.unwrap_err()),
        tonic::Code::ResourceExhausted
    );

    // Without trusting the proxy the header is ignored: one shared quota, no spoofing.
    let mut cfg = insecure();
    cfg.quota = quota();
    let r = start(&ids(0..10), cfg).await;
    let mut a = connect(&r, forwarded("203.0.113.1")).await;
    let mut b = connect(&r, forwarded("203.0.113.2")).await;
    assert_eq!(a.intersect(&ids(0..5)).await.unwrap().len(), 5);
    assert_eq!(
        code(b.intersect(&ids(0..1)).await.unwrap_err()),
        tonic::Code::ResourceExhausted
    );
}

#[tokio::test]
async fn bearer_authentication() {
    let mut cfg = insecure();
    cfg.authenticator =
        Some(Authenticator::bearer([("alice".to_string(), TOKEN.to_string())]).unwrap());
    let r = start(&ids(0..5), cfg).await;

    let mut anon = plain(&r).await;
    assert_eq!(
        code(anon.intersect(&ids(0..3)).await.unwrap_err()),
        tonic::Code::Unauthenticated
    );

    let wrong = ClientOptions {
        headers: vec![("authorization".into(), "Bearer nope".into())],
        ..Default::default()
    };
    assert_eq!(
        code(
            connect(&r, wrong)
                .await
                .intersect(&ids(0..3))
                .await
                .unwrap_err()
        ),
        tonic::Code::Unauthenticated
    );

    let right = ClientOptions {
        headers: vec![("Authorization".into(), format!("Bearer {TOKEN}"))],
        ..Default::default()
    };
    assert_eq!(
        connect(&r, right)
            .await
            .intersect(&ids(0..3))
            .await
            .unwrap()
            .len(),
        3
    );

    // Raw calls without credentials are refused for every RPC.
    let mut raw = RawClient::connect(format!("http://{}", r.addr))
        .await
        .unwrap();
    assert_eq!(
        raw.get_info(GetInfoRequest {}).await.unwrap_err().code(),
        tonic::Code::Unauthenticated
    );
    assert_eq!(
        raw.get_setup(GetSetupRequest {}).await.unwrap_err().code(),
        tonic::Code::Unauthenticated
    );
}

#[tokio::test]
async fn invalid_header_names_are_rejected_by_the_client() {
    let r = start(&ids(0..2), insecure()).await;
    let bad = ClientOptions {
        headers: vec![("bad name".into(), "x".into())],
        ..Default::default()
    };
    assert!(
        PsiClient::connect_with(&r.addr.to_string(), ClientSecurity::Insecure, bad)
            .await
            .is_err()
    );
}

// ---- pinning, padding ---------------------------------------------------------------

#[tokio::test]
async fn pinned_public_key() {
    let r = start(&ids(0..5), insecure()).await;
    let good = ClientOptions {
        pinned_public_key: Some(r.server.public_key()),
        ..Default::default()
    };
    assert_eq!(
        connect(&r, good)
            .await
            .intersect(&ids(0..3))
            .await
            .unwrap()
            .len(),
        3
    );

    let bad = ClientOptions {
        pinned_public_key: Some(SecretKey::generate().public_key()),
        ..Default::default()
    };
    assert!(matches!(
        connect(&r, bad).await.intersect(&ids(0..3)).await,
        Err(Error::PublicKeyMismatch)
    ));
}

#[tokio::test]
async fn padding_hides_sizes_without_changing_results() {
    let mut cfg = insecure();
    cfg.padding = Padding::Multiple(16);
    let r = start(&ids(0..3), cfg).await;
    let mut raw = RawClient::connect(format!("http://{}", r.addr))
        .await
        .unwrap();
    assert_eq!(
        raw.get_info(GetInfoRequest {})
            .await
            .unwrap()
            .into_inner()
            .set_size,
        16
    );

    let opts = ClientOptions {
        padding: Padding::Exact(50),
        ..Default::default()
    };
    let mut c = connect(&r, opts).await;
    assert_eq!(c.intersect(&ids(1..8)).await.unwrap(), bytes(ids(1..3)));
    assert_eq!(c.cardinality(&ids(1..8)).await.unwrap(), 2);
    // A target smaller than the set is an error, not silently ignored.
    let opts = ClientOptions {
        padding: Padding::Exact(3),
        ..Default::default()
    };
    assert!(matches!(
        connect(&r, opts).await.intersect(&ids(0..8)).await,
        Err(Error::PaddingTooSmall {
            items: 8,
            target: 3
        })
    ));
}

// ---- a dishonest server -----------------------------------------------------------

#[derive(Clone, Copy)]
enum Cheat {
    FlipEvaluation,
    StripProof,
    WrongSetupKey,
}

struct Cheater {
    real: PsiServer,
    cheat: Cheat,
}

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

#[tonic::async_trait]
impl Psi for Cheater {
    async fn get_info(
        &self,
        r: Request<GetInfoRequest>,
    ) -> Result<Response<GetInfoResponse>, Status> {
        self.real.get_info(r).await
    }

    type GetSetupStream = BoxStream<GetSetupResponse>;
    async fn get_setup(
        &self,
        r: Request<GetSetupRequest>,
    ) -> Result<Response<Self::GetSetupStream>, Status> {
        let cheat = self.cheat;
        let inner = self.real.get_setup(r).await?.into_inner();
        Ok(Response::new(Box::pin(inner.map(move |m| {
            m.map(|mut m| {
                if matches!(cheat, Cheat::WrongSetupKey) {
                    m.public_key = SecretKey::generate().public_key().to_vec();
                }
                m
            })
        }))))
    }

    type RevealStream = BoxStream<RevealResponse>;
    async fn reveal(
        &self,
        r: Request<Streaming<RevealRequest>>,
    ) -> Result<Response<Self::RevealStream>, Status> {
        let cheat = self.cheat;
        let inner = self.real.reveal(r).await?.into_inner();
        Ok(Response::new(Box::pin(inner.map(move |m| {
            m.map(|mut m| {
                match cheat {
                    // Answer one element with another key's evaluation but keep the honest proof.
                    Cheat::FlipEvaluation => {
                        let other = SecretKey::generate();
                        let blinded = blindmatch::group::hash_to_group(b"x").compress().to_bytes();
                        m.points[0] = other.evaluate(&[blinded]).unwrap()[0].to_vec();
                    }
                    Cheat::StripProof => m.proof.clear(),
                    Cheat::WrongSetupKey => {}
                }
                m
            })
        }))))
    }

    type RevealShuffledStream = BoxStream<RevealResponse>;
    async fn reveal_shuffled(
        &self,
        r: Request<Streaming<RevealRequest>>,
    ) -> Result<Response<Self::RevealShuffledStream>, Status> {
        Ok(Response::new(Box::pin(
            self.real.reveal_shuffled(r).await?.into_inner(),
        )))
    }
}

async fn start_cheater(cheat: Cheat) -> SocketAddr {
    let real = PsiServer::new(&ids(0..10), insecure()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(PsiGrpc::new(Cheater { real, cheat }))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    addr
}

#[tokio::test]
async fn dishonest_servers_are_detected() {
    for cheat in [Cheat::FlipEvaluation, Cheat::StripProof] {
        let addr = start_cheater(cheat).await;
        let mut c = PsiClient::connect(&addr.to_string(), ClientSecurity::Insecure)
            .await
            .unwrap();
        let err = c.intersect(&ids(0..5)).await.unwrap_err();
        assert!(matches!(err, Error::Verification), "{err}");
    }
    let addr = start_cheater(Cheat::WrongSetupKey).await;
    let mut c = PsiClient::connect(&addr.to_string(), ClientSecurity::Insecure)
        .await
        .unwrap();
    assert!(matches!(
        c.intersect(&ids(0..5)).await,
        Err(Error::Protocol(_))
    ));
}

// ---- TLS ---------------------------------------------------------------------------

fn certs() -> (Vec<u8>, ServerTls, ClientTls) {
    use rcgen::{CertificateParams, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate().unwrap();
    let srv = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&srv_key, &issuer)
        .unwrap();
    let cli_key = KeyPair::generate().unwrap();
    let cli = CertificateParams::new(vec!["client".into()])
        .unwrap()
        .signed_by(&cli_key, &issuer)
        .unwrap();

    let ca_pem = ca.pem().into_bytes();
    (
        ca_pem.clone(),
        ServerTls {
            cert_pem: srv.pem().into_bytes(),
            key_pem: srv_key.serialize_pem().into_bytes(),
            client_ca_pem: Some(ca_pem.clone()),
        },
        ClientTls {
            ca_pem: Some(ca_pem),
            cert_pem: Some(cli.pem().into_bytes()),
            key_pem: Some(cli_key.serialize_pem().into_bytes()),
            server_cert_sha256: None,
        },
    )
}

/// SHA-256 of the first certificate in a PEM file.
fn fingerprint(pem: &[u8]) -> [u8; 32] {
    use rustls::pki_types::pem::PemObject;
    use sha2::{Digest, Sha256};
    let der = rustls::pki_types::CertificateDer::from_pem_slice(pem).unwrap();
    Sha256::digest(der.as_ref()).into()
}

#[tokio::test]
async fn pinned_server_certificate() {
    let (_, server_tls, client_tls) = certs();
    let expected = fingerprint(&server_tls.cert_pem);
    let r = start(&ids(0..20), ServerConfig::new(Security::Tls(server_tls))).await;
    let target = format!("localhost:{}", r.addr.port());

    let pinned = ClientTls {
        server_cert_sha256: Some(expected),
        ..client_tls.clone()
    };
    let mut ok = PsiClient::connect(&target, ClientSecurity::Tls(pinned))
        .await
        .unwrap();
    assert_eq!(ok.intersect(&ids(10..30)).await.unwrap().len(), 10);

    // A certificate from the same CA, for the same name, but not the pinned one.
    let wrong = ClientTls {
        server_cert_sha256: Some([7; 32]),
        ..client_tls
    };
    let attempt = async {
        let mut c = PsiClient::connect(&target, ClientSecurity::Tls(wrong)).await?;
        c.intersect(&ids(10..30)).await
    };
    assert!(attempt.await.is_err());
}

#[tokio::test]
async fn mutual_tls() {
    let (ca_pem, server_tls, client_tls) = certs();
    let mut cfg = ServerConfig::new(Security::Tls(server_tls));
    cfg.quota = Some(Quota {
        max_items: 25,
        window: Duration::from_secs(3600),
    });
    let r = start(&ids(0..20), cfg).await;
    let target = format!("localhost:{}", r.addr.port());

    let mut ok = PsiClient::connect(&target, ClientSecurity::Tls(client_tls.clone()))
        .await
        .unwrap();
    assert_eq!(ok.intersect(&ids(10..30)).await.unwrap().len(), 10);
    // Under mutual TLS the quota is keyed by the certificate, so a second call (20 more) is over 25.
    assert_eq!(
        code(ok.intersect(&ids(10..30)).await.unwrap_err()),
        tonic::Code::ResourceExhausted
    );

    // No client certificate: the handshake or the first call must fail.
    let no_cert = ClientTls {
        ca_pem: Some(ca_pem),
        ..Default::default()
    };
    let attempt = async {
        let mut c = PsiClient::connect(&target, ClientSecurity::Tls(no_cert)).await?;
        c.intersect(&ids(10..30)).await
    };
    assert!(attempt.await.is_err());

    // Plaintext client against a TLS server must fail too.
    let attempt = async {
        let mut c = PsiClient::connect(&r.addr.to_string(), ClientSecurity::Insecure).await?;
        c.intersect(&ids(10..30)).await
    };
    assert!(attempt.await.is_err());
}
