//! DNS target resolution with IP address family filtering.
//!
//! Resolving the target hostname once before running a probe matrix ensures
//! every handshake in the matrix hits the exact same backend IP address
//! rather than drifting across round-robin DNS records, and allows callers
//! to force IPv4 (`-4`) or IPv6 (`-6`) paths explicitly (IPv6 paths carry a
//! smaller TCP MSS and often traverse different middleboxes), or audit
//! every resolved `A`/`AAAA` record via [`resolve_all_targets`].

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use serde::Serialize;
use tokio::net::lookup_host;

use crate::MlmtuError;

/// IP address family filter applied when resolving a target hostname.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
pub enum IpFamily {
    /// Accept addresses returned by the OS resolver (IPv4 and IPv6).
    #[default]
    Any,
    /// Restrict resolution to IPv4 addresses only (`A` records / IPv4 literals).
    V4,
    /// Restrict resolution to IPv6 addresses only (`AAAA` records / IPv6 literals).
    V6,
}

impl IpFamily {
    /// Returns `true` if `addr` matches this address family filter.
    pub fn matches(self, addr: &SocketAddr) -> bool {
        match self {
            Self::Any => true,
            Self::V4 => addr.is_ipv4(),
            Self::V6 => addr.is_ipv6(),
        }
    }
}

impl fmt::Display for IpFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("any"),
            Self::V4 => f.write_str("IPv4"),
            Self::V6 => f.write_str("IPv6"),
        }
    }
}

/// Resolves `host:port` within `timeout`, returning every unique
/// [`SocketAddr`] matching `family` in resolver order.
///
/// # Errors
///
/// Returns [`MlmtuError::DnsResolution`] if the lookup times out, fails at
/// the OS resolver, or yields no address matching `family`.
pub async fn resolve_all_targets(
    host: &str,
    port: u16,
    family: IpFamily,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, MlmtuError> {
    let addrs = tokio::time::timeout(timeout, lookup_host((host, port)))
        .await
        .map_err(|_| {
            MlmtuError::DnsResolution(format!(
                "DNS lookup for {host}:{port} timed out after {} ms",
                timeout.as_millis()
            ))
        })?
        .map_err(|e| MlmtuError::DnsResolution(format!("failed to resolve {host}:{port}: {e}")))?;

    let mut unique = Vec::new();
    for addr in addrs {
        if family.matches(&addr) && !unique.contains(&addr) {
            unique.push(addr);
        }
    }
    if unique.is_empty() {
        return Err(MlmtuError::DnsResolution(format!(
            "DNS lookup returned no {family} addresses for {host}:{port}"
        )));
    }
    Ok(unique)
}

/// Resolves `host:port` within `timeout`, returning the first [`SocketAddr`]
/// matching `family`.
///
/// # Errors
///
/// Returns [`MlmtuError::DnsResolution`] if the lookup times out, fails at
/// the OS resolver, or yields no address matching `family`.
pub async fn resolve_target(
    host: &str,
    port: u16,
    family: IpFamily,
    timeout: Duration,
) -> Result<SocketAddr, MlmtuError> {
    let addrs = resolve_all_targets(host, port, family, timeout).await?;
    addrs.into_iter().next().ok_or_else(|| {
        MlmtuError::DnsResolution(format!(
            "DNS lookup returned no {family} addresses for {host}:{port}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_ipv4_literal_and_rejects_mismatched_family() -> anyhow::Result<()> {
        let addr = resolve_target("127.0.0.1", 443, IpFamily::V4, Duration::from_secs(2)).await?;
        assert!(addr.is_ipv4());
        assert_eq!(addr.port(), 443);

        let all =
            resolve_all_targets("127.0.0.1", 443, IpFamily::V4, Duration::from_secs(2)).await?;
        assert_eq!(all, vec![addr]);

        let err = resolve_target("127.0.0.1", 443, IpFamily::V6, Duration::from_secs(2)).await;
        assert!(matches!(err, Err(MlmtuError::DnsResolution(_))));
        Ok(())
    }

    #[tokio::test]
    async fn resolves_ipv6_literal_and_rejects_mismatched_family() -> anyhow::Result<()> {
        let addr = resolve_target("::1", 8443, IpFamily::V6, Duration::from_secs(2)).await?;
        assert!(addr.is_ipv6());
        assert_eq!(addr.port(), 8443);

        let all = resolve_all_targets("::1", 8443, IpFamily::V6, Duration::from_secs(2)).await?;
        assert_eq!(all, vec![addr]);

        let err = resolve_target("::1", 8443, IpFamily::V4, Duration::from_secs(2)).await;
        assert!(matches!(err, Err(MlmtuError::DnsResolution(_))));
        Ok(())
    }
}
