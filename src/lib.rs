//! blindmatch: Private Set Intersection as a gRPC service and Rust library.
//!
//! Built on the verifiable oblivious PRF of RFC 9497 (ristretto255, SHA-512).
//!
//! ```no_run
//! use blindmatch::{ClientSecurity, PsiClient, PsiServer, Security, ServerConfig};
//!
//! # async fn demo() -> blindmatch::Result<()> {
//! let server = PsiServer::new(&["alice", "bob", "carol"], ServerConfig::new(Security::Insecure))?;
//! // Bind before spawning, so the server is listening when the client connects.
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:50051").await?;
//! tokio::spawn(server.serve_listener(listener, std::future::pending()));
//!
//! let mut client = PsiClient::connect("127.0.0.1:50051", ClientSecurity::Insecure).await?;
//! let common = client.intersect(&["bob", "carol", "dave"]).await?; // bob, carol
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]

pub mod access;
mod client;
mod error;
pub mod group;
pub mod protocol;
mod server;
mod tls;

/// Generated gRPC types.
#[allow(clippy::doc_lazy_continuation)]
pub mod proto {
    tonic::include_proto!("blindmatch.v1");
}

pub use access::{AuthContext, Authenticator, IpNet, Quota, MIN_TOKEN_LEN};
pub use client::{ClientOptions, ClientSecurity, ClientTls, PsiClient};
pub use error::{Error, Result};
pub use group::{Element, Point, Proof, SecretKey, SUITE};
pub use protocol::{Padding, Receiver, Revealed, Sender, BATCH_SIZE};
pub use server::{
    PsiServer, Security, ServerConfig, ServerTls, DEFAULT_MAX_REQUEST_SIZE, DEFAULT_SETUP_QUOTA,
};
pub use tonic::Code as StatusCode;
