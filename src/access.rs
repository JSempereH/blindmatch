//! Who may query, and how much: client identity, authentication hooks and quotas.
//!
//! PSI reveals the intersection, so anyone who may query can probe the sender
//! set one guess at a time. These tools bound that: authenticate the caller,
//! then cap how many items each identity may submit per time window.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tonic::metadata::MetadataMap;
use tonic::Status;

use crate::error::Error;

/// Shortest bearer token accepted, in bytes. 32 random hex characters carry 128 bits;
/// `blindmatch token` prints 64.
pub const MIN_TOKEN_LEN: usize = 32;

/// At most `max_items` blinded items per client identity in each `window`.
#[derive(Clone, Copy, Debug)]
pub struct Quota {
    pub max_items: u64,
    pub window: Duration,
}

/// Quotas are fixed windows per identity, kept in memory.
pub(crate) struct QuotaTracker {
    quota: Quota,
    capacity: usize,
    state: Mutex<QuotaState>,
}

struct QuotaState {
    map: HashMap<String, (Instant, u64)>,
    last_purge: Instant,
}

/// Identities tracked at once. When the table is full, expired windows are purged (at most
/// once per `PURGE_INTERVAL`) and, if it is still full, an arbitrary entry is evicted. New
/// clients are never locked out; the price is that an evicted client starts a new window.
const MAX_TRACKED_CLIENTS: usize = 100_000;
const PURGE_INTERVAL: Duration = Duration::from_secs(1);

impl QuotaTracker {
    pub(crate) fn new(quota: Quota) -> Self {
        Self::with_capacity(quota, MAX_TRACKED_CLIENTS)
    }

    fn with_capacity(quota: Quota, capacity: usize) -> Self {
        QuotaTracker {
            quota,
            capacity: capacity.max(1),
            state: Mutex::new(QuotaState {
                map: HashMap::new(),
                last_purge: Instant::now(),
            }),
        }
    }

    /// Charge `n` items to `client`. On refusal returns the time until the window resets.
    pub(crate) fn charge(&self, client: &str, n: u64) -> Result<(), Duration> {
        let now = Instant::now();
        let window = self.quota.window;
        let mut st = self.state.lock().unwrap();
        if st.map.len() >= self.capacity && !st.map.contains_key(client) {
            if now.duration_since(st.last_purge) >= PURGE_INTERVAL.min(window) {
                st.map
                    .retain(|_, (start, _)| now.duration_since(*start) < window);
                st.last_purge = now;
            }
            if st.map.len() >= self.capacity {
                if let Some(victim) = st.map.keys().next().cloned() {
                    st.map.remove(&victim);
                }
            }
        }
        let entry = st.map.entry(client.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        if entry.1.saturating_add(n) > self.quota.max_items {
            return Err(window.saturating_sub(now.duration_since(entry.0)));
        }
        entry.1 += n;
        Ok(())
    }
}

/// What the server knows about the caller of an RPC.
pub struct AuthContext<'a> {
    pub metadata: &'a MetadataMap,
    /// DER bytes of the client's leaf certificate (mutual TLS only).
    pub peer_cert: Option<&'a [u8]>,
    /// The address of the TCP peer, which is the proxy when there is one.
    pub remote_addr: Option<SocketAddr>,
    /// The caller's IP address: `remote_addr`, or when that is one of
    /// `ServerConfig::trusted_proxies`, the address they forwarded in `x-forwarded-for`.
    pub client_ip: Option<IpAddr>,
}

/// An IP network such as `10.0.0.0/8` or `2001:db8::/32`. A bare address is a single host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// True if `ip` is in this network. IPv4-mapped IPv6 addresses count as IPv4.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - self.prefix as u32).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - self.prefix as u32).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for IpNet {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let bad = || Error::Config(format!("{s:?} is not an IP address or network"));
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr = addr
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| bad())?
            .to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(bad)?,
            None => max,
        };
        Ok(IpNet { addr, prefix })
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

fn parse_forwarded(entry: &str) -> Option<IpAddr> {
    let entry = entry.trim();
    entry
        .parse::<IpAddr>()
        .or_else(|_| entry.parse::<SocketAddr>().map(|a| a.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

/// The caller's IP. A connection from a trusted proxy is attributed to the address that
/// proxy forwarded: `x-forwarded-for` is read from the right (each proxy appends the address
/// it received from) and the first address that is not itself a trusted proxy is the client.
/// Entries further left were written by the client and are never used.
pub(crate) fn client_ip(
    remote: Option<SocketAddr>,
    metadata: &MetadataMap,
    trusted: &[IpNet],
) -> Option<IpAddr> {
    let mut ip = remote?.ip().to_canonical();
    let is_trusted = |ip: IpAddr| trusted.iter().any(|n| n.contains(ip));
    if !is_trusted(ip) {
        return Some(ip);
    }
    let headers: Vec<&str> = metadata
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    for entry in headers.iter().rev().flat_map(|h| h.rsplit(',')) {
        // Stop at anything unparsable: the last good address is a trusted proxy, so all of
        // its clients share one identity rather than letting anyone pick theirs.
        let Some(hop) = parse_forwarded(entry) else {
            break;
        };
        ip = hop;
        if !is_trusted(hop) {
            break;
        }
    }
    Some(ip)
}

type AuthFn = dyn Fn(&AuthContext<'_>) -> Result<String, Status> + Send + Sync;

/// Decides who a caller is, or refuses it. The returned string is the client
/// identity used for quotas and the audit log.
#[derive(Clone)]
pub struct Authenticator(Arc<AuthFn>);

impl Authenticator {
    pub fn new(
        f: impl Fn(&AuthContext<'_>) -> Result<String, Status> + Send + Sync + 'static,
    ) -> Self {
        Authenticator(Arc::new(f))
    }

    /// Accept requests with `authorization: Bearer <token>` for one of the given
    /// `(client_id, token)` pairs. Tokens are compared in constant time.
    ///
    /// Fails with `Error::Config` if there are no tokens, a client id is empty, a token is
    /// shorter than `MIN_TOKEN_LEN` bytes or is not printable ASCII without spaces, or two
    /// entries share a token (it would be ambiguous which client is calling).
    pub fn bearer(tokens: impl IntoIterator<Item = (String, String)>) -> crate::Result<Self> {
        let mut table: Vec<(String, [u8; 32])> = Vec::new();
        let mut seen = HashSet::new();
        for (client, token) in tokens {
            if client.trim().is_empty() {
                return Err(Error::Config(
                    "a bearer token has an empty client id".into(),
                ));
            }
            if token.len() < MIN_TOKEN_LEN {
                return Err(Error::Config(format!(
                    "the token of {client:?} is shorter than {MIN_TOKEN_LEN} characters; \
                     generate one with `blindmatch token`"
                )));
            }
            if !token.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(Error::Config(format!(
                    "the token of {client:?} must be printable ASCII without spaces"
                )));
            }
            let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
            if !seen.insert(digest) {
                return Err(Error::Config(format!(
                    "the token of {client:?} is also used by another client"
                )));
            }
            table.push((client, digest));
        }
        if table.is_empty() {
            return Err(Error::Config("no bearer tokens".into()));
        }
        Ok(Authenticator::new(move |ctx| {
            let presented = ctx
                .metadata
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .ok_or_else(|| Status::unauthenticated("missing bearer token"))?;
            let digest: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
            // Visit every entry so the time does not depend on which one matched.
            let mut found: Option<&String> = None;
            for (client, expected) in &table {
                let mut diff = 0u8;
                for (a, b) in digest.iter().zip(expected) {
                    diff |= a ^ b;
                }
                if diff == 0 {
                    found = Some(client);
                }
            }
            found
                .cloned()
                .ok_or_else(|| Status::unauthenticated("invalid bearer token"))
        }))
    }

    pub(crate) fn authenticate(&self, ctx: &AuthContext<'_>) -> Result<String, Status> {
        (self.0)(ctx)
    }
}

/// Identity used when no authenticator is configured: the client certificate
/// fingerprint under mutual TLS, otherwise the peer IP address. IPv6 addresses are
/// grouped by /64, the block a single host or site usually gets, so that one attacker
/// cannot multiply its quota by rotating addresses inside it.
pub(crate) fn default_client_id(ctx: &AuthContext<'_>) -> String {
    if let Some(cert) = ctx.peer_cert {
        let d = Sha256::digest(cert);
        return format!("cert:{}", hex_prefix(&d));
    }
    match ctx.client_ip.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(ip)) => format!("ip:{ip}"),
        Some(IpAddr::V6(ip)) => {
            let s = ip.segments();
            let net = Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
            format!("ip:{net}/64")
        }
        None => "unknown".to_string(),
    }
}

fn hex_prefix(bytes: &[u8]) -> String {
    bytes.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_window() {
        let q = QuotaTracker::new(Quota {
            max_items: 10,
            window: Duration::from_millis(150),
        });
        assert!(q.charge("a", 6).is_ok());
        assert!(q.charge("a", 4).is_ok());
        assert!(q.charge("a", 1).is_err());
        assert!(q.charge("b", 10).is_ok(), "quotas are per client");
        assert!(q.charge("b", 11).is_err());
        std::thread::sleep(Duration::from_millis(200));
        assert!(q.charge("a", 10).is_ok(), "window reset");
        assert!(q.charge("a", u64::MAX).is_err(), "no overflow");
    }

    #[test]
    fn full_table_evicts_instead_of_locking_out() {
        let q = QuotaTracker::with_capacity(
            Quota {
                max_items: 5,
                window: Duration::from_secs(3600),
            },
            3,
        );
        for c in ["a", "b", "c"] {
            assert!(q.charge(c, 5).is_ok());
        }
        // The table is full of live windows, yet a new client is served.
        assert!(q.charge("d", 5).is_ok());
        assert_eq!(q.state.lock().unwrap().map.len(), 3);
    }

    #[test]
    fn client_ids() {
        let md = MetadataMap::new();
        let id = |addr: &str| {
            let remote: SocketAddr = addr.parse().unwrap();
            default_client_id(&AuthContext {
                metadata: &md,
                peer_cert: None,
                remote_addr: Some(remote),
                client_ip: Some(remote.ip()),
            })
        };
        assert_eq!(id("192.0.2.7:1"), "ip:192.0.2.7");
        assert_eq!(id("[::ffff:192.0.2.7]:1"), "ip:192.0.2.7");
        assert_eq!(id("[2001:db8:1:2:aaaa::1]:1"), "ip:2001:db8:1:2::/64");
        assert_eq!(id("[2001:db8:1:2:bbbb::9]:1"), id("[2001:db8:1:2::1]:1"));
        assert_ne!(id("[2001:db8:1:3::1]:1"), id("[2001:db8:1:2::1]:1"));
    }

    #[test]
    fn ip_networks() {
        let net: IpNet = "10.0.0.0/8".parse().unwrap();
        assert!(net.contains("10.9.8.7".parse().unwrap()));
        assert!(net.contains("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!net.contains("11.0.0.1".parse().unwrap()));
        let host: IpNet = "2001:db8::1".parse().unwrap();
        assert!(host.contains("2001:db8::1".parse().unwrap()));
        assert!(!host.contains("2001:db8::2".parse().unwrap()));
        let all: IpNet = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("192.0.2.1".parse().unwrap()));
        for bad in ["10.0.0.0/33", "nope", "10.0.0.0/x", "::/129"] {
            assert!(bad.parse::<IpNet>().is_err(), "{bad}");
        }
    }

    #[test]
    fn forwarded_client_ip() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let proxy: SocketAddr = "10.0.0.5:4000".parse().unwrap();
        let direct: SocketAddr = "198.51.100.9:4000".parse().unwrap();
        let with = |xff: &[&str]| {
            let mut md = MetadataMap::new();
            for v in xff {
                md.append("x-forwarded-for", v.parse().unwrap());
            }
            md
        };
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());

        // Not through a trusted proxy: the header is ignored, whatever it says.
        assert_eq!(
            client_ip(Some(direct), &with(&["1.2.3.4"]), &trusted),
            ip("198.51.100.9")
        );
        // Through a proxy: the address it appended (rightmost) wins over what the client wrote.
        assert_eq!(
            client_ip(Some(proxy), &with(&["6.6.6.6, 203.0.113.7"]), &trusted),
            ip("203.0.113.7")
        );
        // Chains of trusted proxies are skipped, also across repeated headers.
        assert_eq!(
            client_ip(
                Some(proxy),
                &with(&["6.6.6.6, 203.0.113.7", "10.1.1.1"]),
                &trusted
            ),
            ip("203.0.113.7")
        );
        assert_eq!(
            client_ip(Some(proxy), &with(&["[2001:db8::7]:443"]), &trusted),
            ip("2001:db8::7")
        );
        // No header, or garbage: the proxy itself.
        assert_eq!(client_ip(Some(proxy), &with(&[]), &trusted), ip("10.0.0.5"));
        assert_eq!(
            client_ip(Some(proxy), &with(&["junk"]), &trusted),
            ip("10.0.0.5")
        );
        assert_eq!(client_ip(None, &with(&[]), &trusted), None);
    }

    #[test]
    fn bearer_token_rules() {
        let long = "x".repeat(MIN_TOKEN_LEN);
        let ok = |pairs: Vec<(&str, &str)>| {
            Authenticator::bearer(pairs.into_iter().map(|(c, t)| (c.into(), t.into()))).is_ok()
        };
        assert!(ok(vec![("a", &long)]));
        assert!(!ok(vec![]));
        assert!(!ok(vec![("a", "short")]));
        assert!(!ok(vec![("", &long)]));
        assert!(!ok(vec![("a", &format!("{long} x"))]));
        assert!(!ok(vec![("a", &long), ("b", &long)]));
    }

    #[test]
    fn bearer_tokens() {
        let tok_a = format!("a{}", "0".repeat(MIN_TOKEN_LEN));
        let tok_b = format!("b{}", "0".repeat(MIN_TOKEN_LEN));
        let auth = Authenticator::bearer([
            ("alice".to_string(), tok_a.clone()),
            ("bob".to_string(), tok_b.clone()),
        ])
        .unwrap();
        let try_with = |header: Option<&str>| {
            let mut md = MetadataMap::new();
            if let Some(h) = header {
                md.insert("authorization", h.parse().unwrap());
            }
            auth.authenticate(&AuthContext {
                metadata: &md,
                peer_cert: None,
                remote_addr: None,
                client_ip: None,
            })
        };
        assert_eq!(try_with(Some(&format!("Bearer {tok_b}"))).unwrap(), "bob");
        assert_eq!(try_with(Some(&format!("Bearer {tok_a}"))).unwrap(), "alice");
        assert!(try_with(Some("Bearer nope")).is_err());
        assert!(try_with(Some(&tok_a)).is_err());
        assert!(try_with(None).is_err());
    }
}
