use thiserror::Error;

/// Errors returned by blindmatch.
#[derive(Debug, Error)]
pub enum Error {
    /// A peer sent bytes that are not a valid ristretto255 element, or the identity.
    #[error("invalid point: not a canonical non identity group element")]
    InvalidPoint,
    /// The sender's response failed DLEQ verification: it did not use the key behind its public key.
    #[error("verification failed: the sender's response does not match its public key")]
    Verification,
    /// The sender's public key is not the one that was pinned.
    #[error("the sender's public key does not match the pinned key")]
    PublicKeyMismatch,
    /// The peer's messages do not match the protocol.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The request is larger than the server accepts.
    #[error("request has {got} items but the server accepts at most {max}")]
    RequestTooLarge { got: usize, max: usize },
    /// The server advertises a set larger than this client is willing to download.
    #[error("the server set has {size} elements, more than the allowed {max}")]
    ServerSetTooLarge { size: u64, max: usize },
    /// A padding target smaller than the set.
    #[error("cannot pad {items} items to {target}")]
    PaddingTooSmall { items: usize, target: usize },
    /// A gRPC call failed.
    #[error("rpc failed: {0}")]
    Rpc(#[from] tonic::Status),
    /// The connection could not be established or broke.
    #[error("transport error: {}", causes(.0))]
    Transport(#[from] tonic::transport::Error),
    /// A setting is invalid: TLS material, credentials or a combination of options.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// The client gave up: connecting or a whole call took longer than its timeout.
    #[error("timed out after {0:?}")]
    Timeout(std::time::Duration),
    /// Reading a file or binding a socket failed.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// The error and its sources, so that "transport error" says what actually failed
/// (a refused connection, a TLS certificate that does not match the pin, ...).
fn causes(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        let text = s.to_string();
        if !out.ends_with(&text) {
            out = format!("{out}: {text}");
        }
        source = s.source();
    }
    out
}

pub type Result<T> = std::result::Result<T, Error>;
