//! Error type with human-friendly hints.

use std::io;
use std::net::IpAddr;

use crate::icmp::Family;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot resolve `{host}`: {source}")]
    Resolve { host: String, source: io::Error },

    #[error("`{host}` has no {family} address")]
    NoAddress { host: String, family: Family },

    #[error("`{host}` did not resolve to any address")]
    NoAddresses { host: String },

    #[error("permission denied while opening an ICMP socket")]
    Permission,

    #[error("ICMP over {family} is not supported on this system: {source}")]
    Unsupported { family: Family, source: io::Error },

    #[error("failed to open ICMP socket: {0}")]
    Socket(#[source] io::Error),

    #[error("failed to set {option}: {source}")]
    SocketOption {
        option: &'static str,
        source: io::Error,
    },

    #[error("cannot bind to source address {addr}: {source}")]
    Bind { addr: IpAddr, source: io::Error },

    #[error("no such network interface `{0}`")]
    Interface(String),

    #[error("failed to receive replies: {0}")]
    Recv(#[source] io::Error),

    #[error("cannot write output: {0}")]
    Output(#[source] io::Error),

    #[error("cannot start the async runtime: {0}")]
    Runtime(#[source] io::Error),
}

impl Error {
    /// An optional, actionable hint printed below the error message.
    pub fn hint(&self) -> Option<String> {
        match self {
            Error::Permission => Some(permission_hint().into()),
            Error::Bind { .. } => {
                Some("the source address must be assigned to a local interface".into())
            }
            Error::Interface(_) => {
                Some("list interfaces with `ip link` (Linux) or `ifconfig -l` (macOS)".into())
            }
            Error::Resolve { .. } | Error::NoAddresses { .. } => {
                Some("check the hostname and your DNS settings".into())
            }
            Error::NoAddress { family, .. } => {
                let flag = match family {
                    Family::V4 => '4',
                    Family::V6 => '6',
                };
                Some(format!(
                    "{family} was requested with -{flag} or an {family} --source; \
                     drop that or pick a host that has an {family} address"
                ))
            }
            _ => None,
        }
    }
}

fn permission_hint() -> &'static str {
    if cfg!(target_os = "linux") {
        "larping first tries an unprivileged ICMP socket, then a raw one. Fix either:\n  \
         • allow unprivileged ping:  sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"\n  \
         • or grant the capability:  sudo setcap cap_net_raw+ep \"$(command -v larping)\"\n\
         Running as root works too, but is never required."
    } else {
        "your system refused both unprivileged and raw ICMP sockets; \
         try running with elevated privileges"
    }
}
