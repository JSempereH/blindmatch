//! Command line interface: `blindmatch serve`, `blindmatch intersect` and `blindmatch swap`.

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use blindmatch::{
    Authenticator, ClientOptions, ClientSecurity, ClientTls, IpNet, Padding, PsiClient, PsiServer,
    Quota, Result, SecretKey, Security, ServerConfig, ServerTls,
};
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "blindmatch",
    version,
    about = "Private Set Intersection over gRPC"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve a set (sender)
    Serve {
        /// File with one item per line
        set_file: PathBuf,
        /// Default [::]:50051, or 127.0.0.1:50051 with --insecure
        #[arg(long)]
        address: Option<SocketAddr>,
        /// Server certificate (PEM)
        #[arg(long, requires = "key")]
        cert: Option<PathBuf>,
        /// Server private key (PEM)
        #[arg(long, requires = "cert")]
        key: Option<PathBuf>,
        /// Require client certificates signed by this CA (mutual TLS)
        #[arg(long, requires = "cert")]
        client_ca: Option<PathBuf>,
        /// Plaintext, for local testing only
        #[arg(long, conflicts_with_all = ["cert", "key", "client_ca"])]
        insecure: bool,
        /// Keep the secret key in this file (32 raw bytes, created with mode 0600 if missing)
        /// so the public key stays the same across restarts and can be pinned by clients
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// File of `client_id token` lines: require `authorization: Bearer <token>`.
        /// Tokens must have at least 32 characters; `blindmatch token` makes one
        #[arg(long)]
        tokens_file: Option<PathBuf>,
        /// A reverse proxy or load balancer (address or network, e.g. 10.0.0.0/8) whose
        /// x-forwarded-for header gives the client address. Repeat for several
        #[arg(long = "trusted-proxy", value_name = "NET")]
        trusted_proxies: Vec<IpNet>,
        /// Each client may submit at most this many items per window
        #[arg(long, requires = "quota_window_secs")]
        quota_items: Option<u64>,
        #[arg(long, requires = "quota_items")]
        quota_window_secs: Option<u64>,
        /// Each client may start at most this many setup downloads per window (0: no limit)
        #[arg(long, default_value_t = blindmatch::DEFAULT_SETUP_QUOTA.max_items)]
        setup_quota: u64,
        #[arg(long, default_value_t = blindmatch::DEFAULT_SETUP_QUOTA.window.as_secs())]
        setup_quota_window_secs: u64,
        /// Pad the set size up to a multiple of this number
        #[arg(long, conflicts_with = "pad_exact")]
        pad_multiple: Option<usize>,
        /// Pad the set size to exactly this number
        #[arg(long)]
        pad_exact: Option<usize>,
        #[arg(long, default_value_t = blindmatch::DEFAULT_MAX_REQUEST_SIZE)]
        max_request_size: usize,
        /// Longest a single call may run, in seconds
        #[arg(long, default_value_t = 600)]
        request_timeout_secs: u64,
        /// Calls of each kind (setup, reveal) served at the same time
        #[arg(long, default_value_t = 16)]
        max_concurrent: usize,
        /// Calls one client may have open at the same time
        #[arg(long, default_value_t = 2)]
        max_concurrent_per_client: usize,
        /// Refuse verified intersection (Reveal). Only stops clients that follow the protocol:
        /// a malicious client can still tell which items matched from a cardinality answer
        #[arg(long, conflicts_with = "no_cardinality")]
        no_intersect: bool,
        /// Refuse cardinality (RevealShuffled), the mode without proofs
        #[arg(long)]
        no_cardinality: bool,
    },
    /// Intersect a local set with a server (receiver)
    ///
    /// A bearer token for servers started with --tokens-file is read from BLINDMATCH_TOKEN.
    /// It is never sent in plaintext except to a loopback address.
    Intersect {
        /// File with one item per line, or - for stdin
        set_file: PathBuf,
        /// host:port
        #[arg(long)]
        server: String,
        /// CA certificate (PEM) to trust instead of the system store
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Client certificate (PEM) for mutual TLS
        #[arg(long, requires = "key")]
        cert: Option<PathBuf>,
        /// Client private key (PEM) for mutual TLS
        #[arg(long, requires = "cert")]
        key: Option<PathBuf>,
        /// Plaintext, for local testing only
        #[arg(long, conflicts_with_all = ["ca", "cert", "key"])]
        insecure: bool,
        /// Fail unless the server's public key is this one (64 hex characters)
        #[arg(long)]
        pin_public_key: Option<String>,
        /// SHA-256 of the server's TLS certificate (DER), 64 hex characters: accept only that
        /// certificate, on top of the CA and host name checks
        #[arg(long, conflicts_with = "insecure")]
        server_fingerprint: Option<String>,
        /// Pad the size of your set up to a multiple of this number
        #[arg(long, conflicts_with = "pad_exact")]
        pad_multiple: Option<usize>,
        /// Pad the size of your set to exactly this number
        #[arg(long)]
        pad_exact: Option<usize>,
        /// Print only the size of the intersection
        #[arg(long)]
        cardinality: bool,
    },
    /// Two peers each learn the intersection: serve and receive in one command
    ///
    /// Run it on both sides at the same time. Each side serves its set to the other
    /// (one pass only) and intersects with the peer's set. Mutual TLS is required:
    /// the same certificate identifies you as a server and as a client, and --ca must
    /// be the CA that signed the peer's certificate.
    ///
    /// Your server answers exactly one reveal call (no cardinality) and then refuses
    /// more. Pass --peer-fingerprint so that only the peer's certificate is accepted, both
    /// when it connects to you and when you connect to it, not every certificate the CA
    /// signed; each side prints its own fingerprint.
    ///
    /// The two passes are independent, so nothing stops a dishonest peer from using a
    /// different set in each, or from stopping once it has its result so that you get
    /// none. Compare the sizes you both print before trusting the result.
    Swap {
        /// File with one item per line, or - for stdin
        set_file: PathBuf,
        /// Where to accept the peer. Default [::]:50051, or 127.0.0.1:50051 with --insecure
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// host:port of the peer
        #[arg(long)]
        peer: String,
        /// Your certificate (PEM), used as server and as client
        #[arg(long, requires_all = ["key", "ca"])]
        cert: Option<PathBuf>,
        #[arg(long, requires = "cert")]
        key: Option<PathBuf>,
        /// CA (PEM) that signed the peer's certificate
        #[arg(long, requires = "cert")]
        ca: Option<PathBuf>,
        /// SHA-256 of the peer's certificate (DER), 64 hex characters: accept only that one
        #[arg(long, requires = "cert")]
        peer_fingerprint: Option<String>,
        /// Plaintext, for local testing only
        #[arg(long, conflicts_with_all = ["cert", "key", "ca", "peer_fingerprint"])]
        insecure: bool,
        /// Most items the peer may submit in its pass
        #[arg(long, default_value_t = blindmatch::DEFAULT_MAX_REQUEST_SIZE)]
        max_peer_items: usize,
        /// Keep your secret key in this file so the peer can pin your public key
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Fail unless the peer's public key is this one (64 hex characters)
        #[arg(long)]
        pin_public_key: Option<String>,
        #[arg(long, conflicts_with = "pad_exact")]
        pad_multiple: Option<usize>,
        #[arg(long)]
        pad_exact: Option<usize>,
        /// Give up if the peer has not connected and finished after this many seconds
        #[arg(long, default_value_t = 120)]
        wait_secs: u64,
    },
    /// Print a new random bearer token (256 bits, 64 hex characters) for --tokens-file
    Token,
}

/// One item per line. Blank lines are skipped; no other normalization is applied.
fn read_items(path: &Path) -> Result<Vec<Vec<u8>>> {
    let mut data = Vec::new();
    if path.as_os_str() == "-" {
        std::io::stdin().read_to_end(&mut data)?;
    } else {
        data = std::fs::read(path)?;
    }
    Ok(data
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.iter().all(|b| b.is_ascii_whitespace()))
        .map(|l| l.to_vec())
        .collect())
}

fn read_opt(path: &Option<PathBuf>) -> Result<Option<Vec<u8>>> {
    path.as_ref()
        .map(|p| std::fs::read(p).map_err(Into::into))
        .transpose()
}

fn fail(message: &str) -> ! {
    eprintln!("error: {message}");
    std::process::exit(2);
}

/// Read a secret file, refusing it if group or others can read it. The permissions are
/// checked on the opened handle, so the file cannot be swapped between check and read.
fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut file = std::fs::File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            fail(&format!(
                "{} must not be readable by group or others (chmod 600)",
                path.display()
            ));
        }
    }
    let mut data = Zeroizing::new(Vec::new());
    file.read_to_end(&mut data)?;
    Ok(data)
}

/// Load the secret key from `path`, creating it (mode 0600) if it does not exist.
fn load_or_create_key(path: &Path) -> Result<SecretKey> {
    if path.exists() {
        let data = read_private(path)?;
        if data.len() != 32 {
            fail("key file must hold exactly 32 bytes");
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes.copy_from_slice(&data);
        return SecretKey::from_bytes(&bytes);
    }
    let key = SecretKey::generate();
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path)?.write_all(&key.to_bytes()[..])?;
    }
    eprintln!("created key file {}", path.display());
    Ok(key)
}

fn load_tokens(path: &Path) -> Result<Authenticator> {
    let data = read_private(path)?;
    let text = std::str::from_utf8(&data).unwrap_or_else(|_| fail("tokens file must be UTF-8"));
    let mut pairs = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (client, token) = line
            .split_once(char::is_whitespace)
            .unwrap_or_else(|| fail("tokens file lines must be `client_id token`"));
        pairs.push((client.to_string(), token.trim().to_string()));
    }
    if pairs.is_empty() {
        fail("tokens file has no tokens");
    }
    Authenticator::bearer(pairs)
}

fn padding(multiple: Option<usize>, exact: Option<usize>) -> Padding {
    match (multiple, exact) {
        (Some(m), _) => Padding::Multiple(m),
        (_, Some(n)) => Padding::Exact(n),
        _ => Padding::None,
    }
}

/// 64 hex characters (colons allowed, as `openssl x509 -fingerprint` prints) to 32 bytes.
fn parse_hex32(input: &str, flag: &str) -> [u8; 32] {
    let hex: String = input.chars().filter(|c| *c != ':').collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        fail(&format!("{flag} must be 64 hex characters"));
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("checked above");
    }
    out
}

/// True if `target` (`host:port`) names this machine, where plaintext is acceptable.
fn is_loopback_target(target: &str) -> bool {
    let host = match target.rsplit_once(':') {
        Some((h, _)) => h,
        None => target,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The default listen address: everywhere with TLS, loopback only in plaintext.
fn listen_address(given: Option<SocketAddr>, insecure: bool) -> SocketAddr {
    let addr = given.unwrap_or_else(|| {
        if insecure {
            "127.0.0.1:50051".parse().unwrap()
        } else {
            "[::]:50051".parse().unwrap()
        }
    });
    if insecure && !addr.ip().is_loopback() {
        eprintln!("warning: serving plaintext on {addr}, reachable from other machines");
    }
    addr
}

/// DER bytes of the first certificate in a PEM file.
fn pem_cert_der(pem: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(pem).ok()?;
    let start = text.find("-----BEGIN CERTIFICATE-----")? + "-----BEGIN CERTIFICATE-----".len();
    let end = start + text[start..].find("-----END CERTIFICATE-----")?;
    base64_decode(&text[start..end])
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text
        .bytes()
        .filter(|c| !c.is_ascii_whitespace() && *c != b'=')
    {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("blindmatch=info")),
        )
        .with_writer(std::io::stderr)
        .init();
    if let Err(e) = run(Cli::parse()).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Serve {
            set_file,
            address,
            cert,
            key,
            client_ca,
            insecure,
            key_file,
            tokens_file,
            trusted_proxies,
            quota_items,
            quota_window_secs,
            setup_quota,
            setup_quota_window_secs,
            pad_multiple,
            pad_exact,
            max_request_size,
            request_timeout_secs,
            max_concurrent,
            max_concurrent_per_client,
            no_intersect,
            no_cardinality,
        } => {
            let address = listen_address(address, insecure);
            if insecure && tokens_file.is_some() && !address.ip().is_loopback() {
                fail("--tokens-file with --insecure would send tokens in plaintext; use TLS or a loopback --address");
            }
            let security = if insecure {
                Security::Insecure
            } else {
                let (Some(cert), Some(key)) = (cert, key) else {
                    fail("pass --cert and --key, or --insecure");
                };
                Security::Tls(ServerTls {
                    cert_pem: std::fs::read(cert)?,
                    key_pem: read_private(&key)?.to_vec(),
                    client_ca_pem: read_opt(&client_ca)?,
                })
            };
            let items = read_items(&set_file)?;
            let mut config = ServerConfig::new(security);
            config.max_request_size = max_request_size;
            config.padding = padding(pad_multiple, pad_exact);
            config.request_timeout = Duration::from_secs(request_timeout_secs);
            config.max_concurrent_requests = max_concurrent;
            config.max_concurrent_per_client = max_concurrent_per_client;
            config.allow_intersect = !no_intersect;
            config.allow_cardinality = !no_cardinality;
            config.setup_quota = (setup_quota > 0).then(|| Quota {
                max_items: setup_quota,
                window: Duration::from_secs(setup_quota_window_secs.max(1)),
            });
            if let Some(path) = key_file {
                config.secret_key = Some(load_or_create_key(&path)?);
            }
            if let Some(path) = tokens_file {
                config.authenticator = Some(load_tokens(&path)?);
            }
            config.trusted_proxies = trusted_proxies;
            if let (Some(max_items), Some(secs)) = (quota_items, quota_window_secs) {
                config.quota = Some(Quota {
                    max_items,
                    window: Duration::from_secs(secs),
                });
            }
            let server = PsiServer::new(&items, config)?;
            eprintln!(
                "serving {} items on {address}\npublic key {}",
                items.len(),
                to_hex(&server.public_key())
            );
            let listener = tokio::net::TcpListener::bind(address).await?;
            let stop = async {
                let _ = tokio::signal::ctrl_c().await;
            };
            server.serve_listener(listener, stop).await
        }
        Command::Intersect {
            set_file,
            server,
            ca,
            cert,
            key,
            insecure,
            pin_public_key,
            server_fingerprint,
            pad_multiple,
            pad_exact,
            cardinality,
        } => {
            let security = if insecure {
                ClientSecurity::Insecure
            } else {
                ClientSecurity::Tls(ClientTls {
                    ca_pem: read_opt(&ca)?,
                    cert_pem: read_opt(&cert)?,
                    key_pem: key
                        .as_deref()
                        .map(read_private)
                        .transpose()?
                        .map(|k| k.to_vec()),
                    server_cert_sha256: server_fingerprint
                        .as_deref()
                        .map(|h| parse_hex32(h, "--server-fingerprint")),
                })
            };
            let mut options = ClientOptions {
                pinned_public_key: pin_public_key
                    .as_deref()
                    .map(|h| parse_hex32(h, "--pin-public-key")),
                padding: padding(pad_multiple, pad_exact),
                ..Default::default()
            };
            if let Ok(token) = std::env::var("BLINDMATCH_TOKEN") {
                if insecure && !is_loopback_target(&server) {
                    fail("BLINDMATCH_TOKEN is set but --insecure would send it in plaintext; use TLS");
                }
                options
                    .headers
                    .push(("authorization".into(), format!("Bearer {token}")));
            }
            let items = read_items(&set_file)?;
            let mut client = PsiClient::connect_with(&server, security, options).await?;
            if cardinality {
                println!("{}", client.cardinality(&items).await?);
            } else {
                for item in client.intersect(&items).await? {
                    println!("{}", String::from_utf8_lossy(&item));
                }
            }
            Ok(())
        }
        Command::Swap {
            set_file,
            listen,
            peer,
            cert,
            key,
            ca,
            peer_fingerprint,
            insecure,
            max_peer_items,
            key_file,
            pin_public_key,
            pad_multiple,
            pad_exact,
            wait_secs,
        } => {
            let listen = listen_address(listen, insecure);
            let (server_security, client_security) = if insecure {
                (Security::Insecure, ClientSecurity::Insecure)
            } else {
                let (Some(cert), Some(key), Some(ca)) = (cert, key, ca) else {
                    fail("pass --cert, --key and --ca, or --insecure");
                };
                let (cert, key, ca) = (
                    std::fs::read(cert)?,
                    read_private(&key)?,
                    std::fs::read(ca)?,
                );
                let peer_cert_sha256 = peer_fingerprint
                    .as_deref()
                    .map(|fp| parse_hex32(fp, "--peer-fingerprint"));
                match pem_cert_der(&cert) {
                    Some(der) => eprintln!(
                        "your certificate fingerprint {}",
                        to_hex(&Sha256::digest(&der))
                    ),
                    None => fail("--cert does not contain a PEM certificate"),
                }
                (
                    Security::Tls(ServerTls {
                        cert_pem: cert.clone(),
                        key_pem: key.to_vec(),
                        client_ca_pem: Some(ca.clone()),
                    }),
                    // The same fingerprint pins the peer's certificate when we connect to it.
                    ClientSecurity::Tls(ClientTls {
                        ca_pem: Some(ca),
                        cert_pem: Some(cert),
                        key_pem: Some(key.to_vec()),
                        server_cert_sha256: peer_cert_sha256,
                    }),
                )
            };
            let items = read_items(&set_file)?;
            let pad = padding(pad_multiple, pad_exact);
            let mut config = ServerConfig::new(server_security);
            config.padding = pad;
            // One peer, one verified pass: everything else is refused.
            config.max_concurrent_requests = 2;
            config.max_concurrent_per_client = 2;
            config.allow_cardinality = false;
            config.max_reveal_calls = Some(1);
            config.max_request_size = max_peer_items;
            match peer_fingerprint.as_deref() {
                Some(fp) => {
                    let expected = parse_hex32(fp, "--peer-fingerprint");
                    config.authenticator = Some(Authenticator::new(move |ctx| {
                        let ok = ctx
                            .peer_cert
                            .is_some_and(|der| Sha256::digest(der).as_slice() == expected);
                        if ok {
                            Ok("peer".to_string())
                        } else {
                            Err(tonic::Status::permission_denied(
                                "certificate is not the expected peer",
                            ))
                        }
                    }));
                }
                None if !insecure => eprintln!(
                    "warning: without --peer-fingerprint any certificate signed by --ca is accepted"
                ),
                None => {}
            }
            if let Some(path) = key_file {
                config.secret_key = Some(load_or_create_key(&path)?);
            }
            let server = PsiServer::new(&items, config)?;
            eprintln!(
                "listening on {listen} with {} items\npublic key {}",
                items.len(),
                to_hex(&server.public_key())
            );
            let listener = tokio::net::TcpListener::bind(listen).await?;
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let serving = tokio::spawn({
                let server = server.clone();
                async move {
                    server
                        .serve_listener(listener, async {
                            let _ = stop_rx.await;
                        })
                        .await
                }
            });

            let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
            let options = ClientOptions {
                pinned_public_key: pin_public_key
                    .as_deref()
                    .map(|h| parse_hex32(h, "--pin-public-key")),
                padding: pad,
                ..Default::default()
            };
            // The peer may not be up yet: retry until the deadline.
            let mut client = loop {
                match PsiClient::connect_with(&peer, client_security.clone(), options.clone()).await
                {
                    Ok(c) => break c,
                    Err(e) if tokio::time::Instant::now() >= deadline => {
                        let _ = stop_tx.send(());
                        return Err(e);
                    }
                    Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
                }
            };
            let result = client.intersect(&items).await;
            let found = match result {
                Ok(found) => found,
                Err(e) => {
                    let _ = stop_tx.send(());
                    return Err(e);
                }
            };
            eprintln!(
                "intersection: {} of your {} items; waiting for the peer to finish its pass",
                found.len(),
                items.len()
            );
            let peer_done = tokio::time::timeout_at(deadline, server.wait_for_reveals(1)).await;
            let _ = stop_tx.send(());
            let _ = serving.await;
            for item in found {
                println!("{}", String::from_utf8_lossy(&item));
            }
            if peer_done.is_err() {
                eprintln!("warning: the peer did not complete its pass in time");
                std::process::exit(3);
            }
            Ok(())
        }
        Command::Token => {
            use rand::RngCore;
            let mut bytes = Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(&mut bytes[..]);
            println!("{}", to_hex(&bytes[..]));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_targets() {
        for t in [
            "localhost:1",
            "LOCALHOST:1",
            "127.0.0.1:1",
            "127.9.9.9:1",
            "[::1]:1",
        ] {
            assert!(is_loopback_target(t), "{t}");
        }
        for t in [
            "example.com:1",
            "10.0.0.1:1",
            "[2001:db8::1]:1",
            "localhost.evil.com:1",
        ] {
            assert!(!is_loopback_target(t), "{t}");
        }
    }

    #[test]
    fn pem_decoding() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVs\nbG8h").unwrap(), b"hello!");
        assert!(base64_decode("a*b").is_none());
        let pem = b"junk\n-----BEGIN CERTIFICATE-----\nAAEC\n/w==\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_cert_der(pem).unwrap(), [0, 1, 2, 0xff]);
        assert!(pem_cert_der(b"no certificate").is_none());
    }

    #[test]
    fn hex32_accepts_colons() {
        let plain = "00".repeat(31) + "ff";
        let colons = vec!["00"; 31].join(":") + ":FF";
        assert_eq!(parse_hex32(&plain, "x"), parse_hex32(&colons, "x"));
        assert_eq!(parse_hex32(&plain, "x")[31], 0xff);
    }
}
