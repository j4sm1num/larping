//! ICMP wire format and sockets.

pub mod packet;
pub mod socket;

use std::fmt;
use std::net::IpAddr;

pub use packet::{EchoRequest, IcmpError, Reply, TOKEN_LEN};
pub use socket::{IcmpSocket, Received, RecvBuf, SocketKind, SocketOptions};

/// IPv4 or IPv6. Decides between ICMP and ICMPv6 everywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(ip: IpAddr) -> Self {
        if ip.is_ipv4() { Family::V4 } else { Family::V6 }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Family::V4 => "IPv4",
            Family::V6 => "IPv6",
        })
    }
}
