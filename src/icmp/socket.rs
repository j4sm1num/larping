//! Opening ICMP sockets with the least privilege that works.
//!
//! Strategy:
//! 1. `SOCK_DGRAM` + `IPPROTO_ICMP[V6]` — "ping sockets". No privileges on
//!    macOS; on Linux allowed when the user's group is in
//!    `net.ipv4.ping_group_range`.
//! 2. `SOCK_RAW` — needs `CAP_NET_RAW` (or root).
//!
//! The resulting fd is wrapped as a [`tokio::net::UdpSocket`]: `sendto` /
//! `recvfrom` work on any datagram-style socket, which gives us async I/O and
//! address decoding from the standard library with zero `unsafe`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;

use super::packet::Family;
use crate::error::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketKind {
    /// Unprivileged ICMP datagram socket.
    Dgram,
    /// Raw socket (CAP_NET_RAW / root).
    Raw,
}

impl SocketKind {
    pub fn describe(self) -> &'static str {
        match self {
            SocketKind::Dgram => "unprivileged ICMP datagram socket",
            SocketKind::Raw => "raw ICMP socket",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SocketOptions {
    pub ttl: Option<u8>,
    pub tos: Option<u8>,
    pub source: Option<IpAddr>,
    pub interface: Option<String>,
}

pub struct IcmpSocket {
    inner: UdpSocket,
    family: Family,
    kind: SocketKind,
}

impl IcmpSocket {
    pub fn open(family: Family, opts: &SocketOptions) -> Result<Self, Error> {
        let (socket, kind) = create(family)?;
        configure(&socket, family, opts)?;

        socket.set_nonblocking(true).map_err(Error::Socket)?;
        let std_socket: std::net::UdpSocket = socket.into();
        let inner = UdpSocket::from_std(std_socket).map_err(Error::Socket)?;

        Ok(Self {
            inner,
            family,
            kind,
        })
    }

    pub fn kind(&self) -> SocketKind {
        self.kind
    }

    pub fn family(&self) -> Family {
        self.family
    }

    /// On Linux ping sockets the kernel owns the echo identifier: it rewrites
    /// outgoing ids and only delivers replies that match. Userspace id
    /// matching must be skipped there.
    pub fn kernel_owns_id(&self) -> bool {
        cfg!(any(target_os = "linux", target_os = "android")) && self.kind == SocketKind::Dgram
    }

    pub async fn send_to(&self, packet: &[u8], dst: IpAddr) -> io::Result<usize> {
        self.inner.send_to(packet, SocketAddr::new(dst, 0)).await
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, IpAddr)> {
        let (n, addr) = self.inner.recv_from(buf).await?;
        Ok((n, addr.ip()))
    }
}

fn create(family: Family) -> Result<(Socket, SocketKind), Error> {
    let (domain, proto, name) = match family {
        Family::V4 => (Domain::IPV4, Protocol::ICMPV4, "v4"),
        Family::V6 => (Domain::IPV6, Protocol::ICMPV6, "v6"),
    };

    let dgram_err = match Socket::new(domain, Type::DGRAM, Some(proto)) {
        Ok(s) => return Ok((s, SocketKind::Dgram)),
        Err(e) => e,
    };

    match Socket::new(domain, Type::RAW, Some(proto)) {
        Ok(s) => Ok((s, SocketKind::Raw)),
        Err(raw_err) => Err(classify(name, dgram_err, raw_err)),
    }
}

fn classify(family: &'static str, dgram: io::Error, raw: io::Error) -> Error {
    let denied = |e: &io::Error| {
        e.kind() == io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(nix::libc::EPERM)
    };
    let unsupported = |e: &io::Error| {
        matches!(
            e.raw_os_error(),
            Some(nix::libc::EAFNOSUPPORT | nix::libc::EPROTONOSUPPORT)
        )
    };

    if unsupported(&raw) && unsupported(&dgram) {
        Error::Unsupported {
            family,
            source: raw,
        }
    } else if denied(&raw) || denied(&dgram) {
        Error::Permission
    } else {
        Error::Socket(raw)
    }
}

fn configure(socket: &Socket, family: Family, opts: &SocketOptions) -> Result<(), Error> {
    let opt = |option: &'static str| move |source| Error::SocketOption { option, source };

    if let Some(ttl) = opts.ttl {
        match family {
            Family::V4 => socket.set_ttl_v4(ttl.into()).map_err(opt("TTL"))?,
            Family::V6 => socket
                .set_unicast_hops_v6(ttl.into())
                .map_err(opt("hop limit"))?,
        }
    }

    if let Some(tos) = opts.tos {
        match family {
            Family::V4 => socket.set_tos_v4(tos.into()).map_err(opt("TOS"))?,
            Family::V6 => socket
                .set_tclass_v6(tos.into())
                .map_err(opt("traffic class"))?,
        }
    }

    if let Some(name) = &opts.interface {
        let index = nix::net::if_::if_nametoindex(name.as_str())
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or_else(|| Error::Interface(name.clone()))?;
        match family {
            Family::V4 => socket.bind_device_by_index_v4(Some(index)),
            Family::V6 => socket.bind_device_by_index_v6(Some(index)),
        }
        .map_err(opt("interface"))?;
    }

    if let Some(addr) = opts.source {
        socket
            .bind(&SockAddr::from(SocketAddr::new(addr, 0)))
            .map_err(|source| Error::Bind { addr, source })?;
    }

    Ok(())
}
