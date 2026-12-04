//! Opening ICMP sockets with the least privilege that works.
//!
//! Strategy:
//! 1. `SOCK_DGRAM` + `IPPROTO_ICMP[V6]` — "ping sockets". No privileges on
//!    macOS; on Linux allowed when the user's group is in
//!    `net.ipv4.ping_group_range`.
//! 2. `SOCK_RAW` — needs `CAP_NET_RAW` (or root).
//!
//! The fd then goes into a [`tokio::net::UdpSocket`]. `sendto` and `recvmsg`
//! work on any datagram socket, so we get async I/O without any `unsafe`.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt, sockopt,
};
use nix::sys::time::TimeVal;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::Family;
use crate::error::Error;

/// Big enough for any IP packet (64 KiB).
const RECV_BUF_LEN: usize = 65_536;

/// Kernel timestamps older than this get ignored. Most likely the clock was
/// changed while the packet was waiting in the queue.
const MAX_TIMESTAMP_AGE: Duration = Duration::from_secs(1);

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

#[derive(Debug)]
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

/// Receive buffers, allocated once and reused by every [`IcmpSocket::recv`].
pub struct RecvBuf {
    data: Box<[u8]>,
    cmsg: Vec<u8>,
}

impl RecvBuf {
    pub fn new() -> Self {
        Self {
            data: vec![0; RECV_BUF_LEN].into_boxed_slice(),
            cmsg: nix::cmsg_space!(TimeVal, nix::libc::c_int),
        }
    }
}

/// A datagram we read from the socket.
#[derive(Debug)]
pub struct Received<'a> {
    pub datagram: &'a [u8],
    pub from: IpAddr,
    /// TTL / hop limit from the kernel, for sockets that don't hand us the
    /// IP header.
    pub ttl: Option<u8>,
    /// When the packet arrived. We use the kernel's timestamp when there is
    /// one, so the RTT doesn't include the time it took us to wake up.
    pub at: Instant,
}

impl IcmpSocket {
    pub fn open(family: Family, opts: &SocketOptions) -> Result<Self, Error> {
        let (socket, kind) = create(family)?;
        configure(&socket, family, opts)?;
        request_metadata(&socket, family);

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

    /// Takes a full `SocketAddr` so a link-local IPv6 address keeps its scope
    /// (the `%eth0` part).
    pub async fn send_to(&self, packet: &[u8], dst: SocketAddr) -> io::Result<usize> {
        self.inner.send_to(packet, dst).await
    }

    pub async fn recv<'b>(&self, buf: &'b mut RecvBuf) -> io::Result<Received<'b>> {
        let fd = self.inner.as_raw_fd();
        let RecvBuf { data, cmsg } = buf;
        let (len, from, ttl, stamp) = self
            .inner
            .async_io(Interest::READABLE, || {
                let mut iov = [IoSliceMut::new(&mut data[..])];
                let msg =
                    recvmsg::<SockaddrStorage>(fd, &mut iov, Some(&mut *cmsg), MsgFlags::empty())?;
                let from = msg.address.as_ref().and_then(ip_of).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "datagram without a sender")
                })?;
                let (ttl, stamp) = read_cmsgs(&msg);
                Ok((msg.bytes, from, ttl, stamp))
            })
            .await?;

        let data: &'b [u8] = data;
        Ok(Received {
            datagram: &data[..len],
            from,
            ttl,
            at: stamp.and_then(kernel_instant).unwrap_or_else(Instant::now),
        })
    }
}

fn ip_of(addr: &SockaddrStorage) -> Option<IpAddr> {
    addr.as_sockaddr_in()
        .map(|a| IpAddr::V4(a.ip()))
        .or_else(|| addr.as_sockaddr_in6().map(|a| IpAddr::V6(a.ip())))
}

fn read_cmsgs<S>(msg: &nix::sys::socket::RecvMsg<'_, '_, S>) -> (Option<u8>, Option<SystemTime>) {
    let (mut ttl, mut stamp) = (None, None);
    let Ok(cmsgs) = msg.cmsgs() else {
        return (ttl, stamp);
    };
    for cmsg in cmsgs {
        match cmsg {
            ControlMessageOwned::ScmTimestamp(tv) => stamp = system_time(tv),
            other => ttl = ttl.or_else(|| ttl_of(other)),
        }
    }
    (ttl, stamp)
}

/// TTL / hop limit from a control message. Only Linux sends these for ICMP
/// sockets.
fn ttl_of(cmsg: ControlMessageOwned) -> Option<u8> {
    match cmsg {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        ControlMessageOwned::Ipv4Ttl(v) | ControlMessageOwned::Ipv6HopLimit(v) => {
            u8::try_from(v).ok()
        }
        _ => None,
    }
}

fn system_time(tv: TimeVal) -> Option<SystemTime> {
    let secs = u64::try_from(tv.tv_sec()).ok()?;
    let micros = u32::try_from(tv.tv_usec()).ok()?;
    UNIX_EPOCH.checked_add(Duration::new(secs, micros.checked_mul(1_000)?))
}

/// The kernel stamps packets with wall-clock time, but send times are an
/// `Instant`. So we work out how long ago the packet arrived and step back
/// that far from now.
fn kernel_instant(stamp: SystemTime) -> Option<Instant> {
    let age = SystemTime::now().duration_since(stamp).ok()?;
    if age > MAX_TIMESTAMP_AGE {
        return None;
    }
    Instant::now().checked_sub(age)
}

fn create(family: Family) -> Result<(Socket, SocketKind), Error> {
    let (domain, proto) = match family {
        Family::V4 => (Domain::IPV4, Protocol::ICMPV4),
        Family::V6 => (Domain::IPV6, Protocol::ICMPV6),
    };

    let dgram_err = match Socket::new(domain, Type::DGRAM, Some(proto)) {
        Ok(s) => return Ok((s, SocketKind::Dgram)),
        Err(e) => e,
    };

    match Socket::new(domain, Type::RAW, Some(proto)) {
        Ok(s) => Ok((s, SocketKind::Raw)),
        Err(raw_err) => Err(classify(family, &dgram_err, raw_err)),
    }
}

fn classify(family: Family, dgram: &io::Error, raw: io::Error) -> Error {
    // EPERM and EACCES both show up as `PermissionDenied`.
    let denied = |e: &io::Error| e.kind() == io::ErrorKind::PermissionDenied;
    let unsupported = |e: &io::Error| {
        matches!(
            e.raw_os_error(),
            Some(nix::libc::EAFNOSUPPORT | nix::libc::EPROTONOSUPPORT)
        )
    };

    if unsupported(&raw) && unsupported(dgram) {
        Error::Unsupported {
            family,
            source: raw,
        }
    } else if denied(&raw) || denied(dgram) {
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

/// Asks the kernel for receive timestamps, and on Linux for the TTL / hop
/// limit as well. If that doesn't work it's not a big deal: we time packets
/// ourselves and just don't print `ttl=`.
fn request_metadata(socket: &Socket, family: Family) {
    let _ = setsockopt(socket, sockopt::ReceiveTimestamp, &true);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = match family {
        Family::V4 => setsockopt(socket, sockopt::Ipv4RecvTtl, &true),
        Family::V6 => setsockopt(socket, sockopt::Ipv6RecvHopLimit, &true),
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = family;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeval_conversion() {
        let t = system_time(TimeVal::new(1, 500_000)).unwrap();
        assert_eq!(
            t.duration_since(UNIX_EPOCH).unwrap(),
            Duration::from_millis(1500)
        );
        assert_eq!(system_time(TimeVal::new(-1, 0)), None);
    }

    #[test]
    fn stale_or_future_timestamps_are_ignored() {
        assert!(kernel_instant(SystemTime::now()).is_some());
        assert!(kernel_instant(SystemTime::now() - Duration::from_secs(5)).is_none());
        assert!(kernel_instant(SystemTime::now() + Duration::from_secs(5)).is_none());
    }
}
