//! Hostname resolution.

use std::net::IpAddr;

use crate::error::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyPref {
    Any,
    V4,
    V6,
}

impl FamilyPref {
    fn accepts(self, ip: &IpAddr) -> bool {
        match self {
            FamilyPref::Any => true,
            FamilyPref::V4 => ip.is_ipv4(),
            FamilyPref::V6 => ip.is_ipv6(),
        }
    }

    fn name(self) -> &'static str {
        match self {
            FamilyPref::V6 => "IPv6",
            _ => "IPv4",
        }
    }
}

/// Resolves `host` to a single address, honouring the family preference.
///
/// IP literals (including bracketed IPv6 like `[::1]`) skip DNS entirely.
/// For names, the system resolver's ordering (RFC 6724) is respected.
pub async fn resolve(host: &str, pref: FamilyPref) -> Result<IpAddr, Error> {
    let literal = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);

    if let Ok(ip) = literal.parse::<IpAddr>() {
        let ip = canonical(ip);
        return if pref.accepts(&ip) {
            Ok(ip)
        } else {
            Err(Error::NoAddress {
                host: host.to_owned(),
                family: pref.name(),
            })
        };
    }

    let addrs = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|source| Error::Resolve {
            host: host.to_owned(),
            source,
        })?;

    addrs
        .map(|sa| canonical(sa.ip()))
        .find(|ip| pref.accepts(ip))
        .ok_or_else(|| Error::NoAddress {
            host: host.to_owned(),
            family: pref.name(),
        })
}

/// `::ffff:1.2.3.4` is really an IPv4 address; ping it as one.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn literals() {
        assert_eq!(
            resolve("127.0.0.1", FamilyPref::Any).await.unwrap(),
            IpAddr::from([127, 0, 0, 1])
        );
        assert!(resolve("[::1]", FamilyPref::V6).await.unwrap().is_ipv6());
        assert!(
            resolve("::ffff:10.0.0.1", FamilyPref::Any)
                .await
                .unwrap()
                .is_ipv4()
        );
        assert!(matches!(
            resolve("::1", FamilyPref::V4).await,
            Err(Error::NoAddress { .. })
        ));
    }
}
