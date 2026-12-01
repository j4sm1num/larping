//! Error type with human-friendly hints.

use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot resolve `{host}`: {source}")]
    Resolve { host: String, source: io::Error },

    #[error("`{host}` has no {family} address")]
    NoAddress { host: String, family: &'static str },

    #[error("permission denied while opening an ICMP socket")]
    Permission,

    #[error("ICMP{family} is not supported on this system: {source}")]
    Unsupported {
        family: &'static str,
        source: io::Error,
    },

    #[error("failed to open ICMP socket: {0}")]
    Socket(#[source] io::Error),

    #[error("failed to set {option}: {source}")]
    SocketOption {
        option: &'static str,
        source: io::Error,
    },

    #[error("cannot bind to source address {addr}: {source}")]
    Bind {
        addr: std::net::IpAddr,
        source: io::Error,
    },

    #[error("no such network interface `{0}`")]
    Interface(String),

    #[error("{0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl Error {
    /// An optional, actionable hint printed below the error message.
    pub fn hint(&self) -> Option<String> {
        match self {
            Error::Permission => Some(permission_hint()),
            Error::Bind { .. } => {
                Some("the source address must be assigned to a local interface".into())
            }
            Error::Interface(_) => {
                Some("list interfaces with `ip link` (Linux) or `ifconfig -l` (macOS)".into())
            }
            Error::Resolve { .. } => Some("check the hostname and your DNS settings".into()),
            Error::NoAddress { family, .. } => Some(format!(
                "drop -{} or pick a host that has an {family} address",
                if *family == "IPv4" { '4' } else { '6' }
            )),
            _ => None,
        }
    }
}

fn permission_hint() -> String {
    if cfg!(target_os = "linux") {
        "larping first tries an unprivileged ICMP socket, then a raw one. Fix either:\n  \
         • allow unprivileged ping:  sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"\n  \
         • or grant the capability:  sudo setcap cap_net_raw+ep \"$(command -v larping)\"\n\
         Running as root works too, but is never required."
            .into()
    } else {
        "your system refused both unprivileged and raw ICMP sockets; \
         try running with elevated privileges"
            .into()
    }
}
