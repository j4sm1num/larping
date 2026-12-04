//! Hostname resolution.

use std::net::{IpAddr, SocketAddr};

use crate::error::Error;
use crate::icmp::Family;

/// Resolves `host` to one address, of the given `family` if there is one.
///
/// Returns a `SocketAddr` (port 0) and not just an IP, so link-local
/// addresses keep their scope (`fe80::1%eth0`). IP literals, `[::1]`
/// included, skip DNS. For names we go with the system resolver's order
/// (RFC 6724).
pub async fn resolve(host: &str, family: Option<Family>) -> Result<SocketAddr, Error> {
    let name = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let wanted = |addr: &SocketAddr| family.is_none_or(|f| Family::of(addr.ip()) == f);

    let found = if let Ok(ip) = name.parse::<IpAddr>() {
        Some(canonical(SocketAddr::new(ip, 0))).filter(wanted)
    } else {
        // `fe80::1%en0` doesn't parse as an `IpAddr`, but getaddrinfo knows
        // what to do with the `%scope` part.
        tokio::net::lookup_host((name, 0))
            .await
            .map_err(|source| Error::Resolve {
                host: host.to_owned(),
                source,
            })?
            .map(canonical)
            .find(wanted)
    };

    found.ok_or_else(|| {
        let host = host.to_owned();
        match family {
            Some(family) => Error::NoAddress { host, family },
            None => Error::NoAddresses { host },
        }
    })
}

/// `::ffff:1.2.3.4` is really an IPv4 address; ping it as one.
fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), 0),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn literals() {
        assert_eq!(
            resolve("127.0.0.1", None).await.unwrap().ip(),
            IpAddr::from([127, 0, 0, 1])
        );
        assert!(resolve("[::1]", Some(Family::V6)).await.unwrap().is_ipv6());
        assert!(resolve("::ffff:10.0.0.1", None).await.unwrap().is_ipv4());
        assert!(matches!(
            resolve("::1", Some(Family::V4)).await,
            Err(Error::NoAddress {
                family: Family::V4,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn link_local_keeps_its_scope() {
        let loopback = if cfg!(target_os = "linux") {
            "lo"
        } else {
            "lo0"
        };
        for host in [
            format!("fe80::1%{loopback}"),
            format!("[fe80::1%{loopback}]"),
        ] {
            match resolve(&host, None).await.unwrap() {
                SocketAddr::V6(addr) => assert_ne!(addr.scope_id(), 0, "{host}"),
                other => panic!("unexpected {other}"),
            }
        }
    }
}
