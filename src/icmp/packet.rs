//! ICMP / ICMPv6 echo packet construction and parsing.
//!
//! Everything here is pure, allocation-free (after [`EchoRequest::new`]) and
//! bounds-checked: malformed input yields `None`, never a panic.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const ICMP_HEADER_LEN: usize = 8;
/// Every probe payload starts with this many bytes of per-process token.
pub const TOKEN_LEN: usize = 8;

const V4_ECHO_REPLY: u8 = 0;
const V4_DEST_UNREACH: u8 = 3;
const V4_ECHO_REQUEST: u8 = 8;
const V4_TIME_EXCEEDED: u8 = 11;
const V4_PARAM_PROBLEM: u8 = 12;

const V6_DEST_UNREACH: u8 = 1;
const V6_PACKET_TOO_BIG: u8 = 2;
const V6_TIME_EXCEEDED: u8 = 3;
const V6_PARAM_PROBLEM: u8 = 4;
const V6_ECHO_REQUEST: u8 = 128;
const V6_ECHO_REPLY: u8 = 129;

const IPV6_HEADER_LEN: usize = 40;
const NEXT_HEADER_ICMPV6: u8 = 58;
const PROTO_ICMP: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(ip: &IpAddr) -> Self {
        if ip.is_ipv4() { Family::V4 } else { Family::V6 }
    }
}

/// A reusable echo-request buffer. Only the sequence number and checksum
/// change between probes, so the payload's checksum contribution is computed
/// once up front and each [`build`](Self::build) is O(1).
pub struct EchoRequest {
    buf: Box<[u8]>,
    family: Family,
    payload_sum: u32,
}

impl EchoRequest {
    pub fn new(family: Family, id: u16, token: [u8; TOKEN_LEN], payload_len: usize) -> Self {
        let payload_len = payload_len.max(TOKEN_LEN);
        let mut buf = vec![0u8; ICMP_HEADER_LEN + payload_len].into_boxed_slice();

        buf[0] = match family {
            Family::V4 => V4_ECHO_REQUEST,
            Family::V6 => V6_ECHO_REQUEST,
        };
        buf[4..6].copy_from_slice(&id.to_be_bytes());

        let payload = &mut buf[ICMP_HEADER_LEN..];
        payload[..TOKEN_LEN].copy_from_slice(&token);
        for (i, b) in payload[TOKEN_LEN..].iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        let payload_sum = sum_words(payload);

        Self {
            buf,
            family,
            payload_sum,
        }
    }

    /// Stamps `seq` (and, for IPv4, the checksum) and returns the wire bytes.
    pub fn build(&mut self, seq: u16) -> &[u8] {
        self.buf[6..8].copy_from_slice(&seq.to_be_bytes());
        let checksum = match self.family {
            // The kernel always computes ICMPv6 checksums (they cover a
            // pseudo-header with addresses we may not know yet).
            Family::V6 => 0,
            Family::V4 => {
                let id = u16::from_be_bytes([self.buf[4], self.buf[5]]);
                let header = u32::from(u16::from_be_bytes([self.buf[0], self.buf[1]]))
                    + u32::from(id)
                    + u32::from(seq);
                !fold(header + self.payload_sum)
            }
        };
        self.buf[2..4].copy_from_slice(&checksum.to_be_bytes());
        &self.buf
    }
}

/// Something we received that concerns one of our probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply<'a> {
    Echo {
        id: u16,
        seq: u16,
        /// TTL / hop limit of the reply, when the IP header was available.
        ttl: Option<u8>,
        /// Size of the ICMP message (header + payload), as classic ping reports.
        icmp_len: usize,
        payload: &'a [u8],
    },
    /// An ICMP error generated in response to one of our echo requests.
    Error {
        id: u16,
        seq: u16,
        /// Destination of the original probe that triggered the error.
        original_dst: IpAddr,
        kind: IcmpError,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpError {
    pub family: Family,
    pub icmp_type: u8,
    pub code: u8,
}

impl IcmpError {
    pub fn describe(&self) -> &'static str {
        match (self.family, self.icmp_type, self.code) {
            (Family::V4, V4_DEST_UNREACH, 0) => "Destination Net Unreachable",
            (Family::V4, V4_DEST_UNREACH, 1) => "Destination Host Unreachable",
            (Family::V4, V4_DEST_UNREACH, 2) => "Destination Protocol Unreachable",
            (Family::V4, V4_DEST_UNREACH, 3) => "Destination Port Unreachable",
            (Family::V4, V4_DEST_UNREACH, 4) => "Fragmentation needed and DF set",
            (Family::V4, V4_DEST_UNREACH, 5) => "Source Route Failed",
            (Family::V4, V4_DEST_UNREACH, 9 | 10 | 13) => {
                "Communication Administratively Prohibited"
            }
            (Family::V4, V4_DEST_UNREACH, _) => "Destination Unreachable",
            (Family::V4, V4_TIME_EXCEEDED, 0) => "Time to live exceeded",
            (Family::V4, V4_TIME_EXCEEDED, _) => "Fragment reassembly time exceeded",
            (Family::V4, V4_PARAM_PROBLEM, _) => "Parameter problem",
            (Family::V6, V6_DEST_UNREACH, 0) => "Destination unreachable: No route",
            (Family::V6, V6_DEST_UNREACH, 1) => {
                "Destination unreachable: Administratively prohibited"
            }
            (Family::V6, V6_DEST_UNREACH, 3) => "Destination unreachable: Address unreachable",
            (Family::V6, V6_DEST_UNREACH, 4) => "Destination unreachable: Port unreachable",
            (Family::V6, V6_DEST_UNREACH, _) => "Destination unreachable",
            (Family::V6, V6_PACKET_TOO_BIG, _) => "Packet too big",
            (Family::V6, V6_TIME_EXCEEDED, 0) => "Time exceeded: Hop limit",
            (Family::V6, V6_TIME_EXCEEDED, _) => "Time exceeded: Fragment reassembly",
            (Family::V6, V6_PARAM_PROBLEM, _) => "Parameter problem",
            _ => "ICMP error",
        }
    }
}

/// Parses a datagram read from an ICMP socket.
///
/// Handles both socket flavours transparently: IPv4 raw sockets (and macOS
/// datagram sockets) deliver the IP header, Linux datagram sockets and all
/// IPv6 sockets deliver bare ICMP.
pub fn parse(family: Family, datagram: &[u8]) -> Option<Reply<'_>> {
    match family {
        Family::V4 => parse_v4(datagram),
        Family::V6 => parse_v6(datagram),
    }
}

fn parse_v4(datagram: &[u8]) -> Option<Reply<'_>> {
    // An ICMP message never starts with 0x4_ for the types we care about,
    // so a version nibble of 4 reliably means "IP header present".
    let (ttl, icmp) = match strip_ipv4_header(datagram) {
        Some((hdr, rest)) => (Some(hdr[8]), rest),
        None => (None, datagram),
    };
    let header = icmp.get(..ICMP_HEADER_LEN)?;
    let (ty, code) = (header[0], header[1]);

    match ty {
        V4_ECHO_REPLY if code == 0 => Some(Reply::Echo {
            id: be16(header, 4),
            seq: be16(header, 6),
            ttl,
            icmp_len: icmp.len(),
            payload: &icmp[ICMP_HEADER_LEN..],
        }),
        V4_DEST_UNREACH | V4_TIME_EXCEEDED | V4_PARAM_PROBLEM => {
            // Body: original IP header + at least the first 8 bytes of our probe.
            let (orig_ip, orig_icmp) = strip_ipv4_header(&icmp[ICMP_HEADER_LEN..])?;
            if orig_ip[9] != PROTO_ICMP {
                return None;
            }
            let orig = orig_icmp.get(..ICMP_HEADER_LEN)?;
            if orig[0] != V4_ECHO_REQUEST {
                return None;
            }
            let dst: [u8; 4] = orig_ip[16..20].try_into().ok()?;
            Some(Reply::Error {
                id: be16(orig, 4),
                seq: be16(orig, 6),
                original_dst: IpAddr::V4(Ipv4Addr::from(dst)),
                kind: IcmpError {
                    family: Family::V4,
                    icmp_type: ty,
                    code,
                },
            })
        }
        _ => None,
    }
}

fn parse_v6(icmp: &[u8]) -> Option<Reply<'_>> {
    let header = icmp.get(..ICMP_HEADER_LEN)?;
    let (ty, code) = (header[0], header[1]);

    match ty {
        V6_ECHO_REPLY if code == 0 => Some(Reply::Echo {
            id: be16(header, 4),
            seq: be16(header, 6),
            ttl: None,
            icmp_len: icmp.len(),
            payload: &icmp[ICMP_HEADER_LEN..],
        }),
        V6_DEST_UNREACH | V6_PACKET_TOO_BIG | V6_TIME_EXCEEDED | V6_PARAM_PROBLEM => {
            let orig_ip = icmp.get(ICMP_HEADER_LEN..ICMP_HEADER_LEN + IPV6_HEADER_LEN)?;
            if orig_ip[0] >> 4 != 6 || orig_ip[6] != NEXT_HEADER_ICMPV6 {
                return None; // extension headers: not worth chasing for diagnostics
            }
            let orig = icmp
                .get(ICMP_HEADER_LEN + IPV6_HEADER_LEN..)?
                .get(..ICMP_HEADER_LEN)?;
            if orig[0] != V6_ECHO_REQUEST {
                return None;
            }
            let dst: [u8; 16] = orig_ip[24..40].try_into().ok()?;
            Some(Reply::Error {
                id: be16(orig, 4),
                seq: be16(orig, 6),
                original_dst: IpAddr::V6(Ipv6Addr::from(dst)),
                kind: IcmpError {
                    family: Family::V6,
                    icmp_type: ty,
                    code,
                },
            })
        }
        _ => None,
    }
}

/// Splits an IPv4 datagram into (header, payload) if it looks like one.
fn strip_ipv4_header(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let first = *buf.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f) * 4;
    if ihl < 20 || buf.len() < ihl {
        return None;
    }
    Some(buf.split_at(ihl))
}

#[inline]
fn be16(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}

/// One's-complement sum of big-endian 16-bit words (odd tail zero-padded).
fn sum_words(data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    let mut sum: u32 = 0;
    for w in &mut chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([w[0], w[1]])));
        // Fold eagerly so even 64 KiB payloads can't overflow.
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: [u8; 8] = *b"larping!";

    /// Reference RFC 1071 checksum over a whole buffer.
    fn rfc1071(data: &[u8]) -> u16 {
        !fold(sum_words(data))
    }

    #[test]
    fn checksum_validates_for_any_seq_and_size() {
        for size in [8, 9, 56, 57, 1400, 65507] {
            let mut req = EchoRequest::new(Family::V4, 0xbeef, TOKEN, size);
            for seq in [0, 1, 0x1234, u16::MAX] {
                let pkt = req.build(seq);
                assert_eq!(rfc1071(pkt), 0, "size={size} seq={seq}");
                assert_eq!(be16(pkt, 6), seq);
            }
        }
    }

    #[test]
    fn known_checksum() {
        // type 8, id 1, seq 1, payload "abcdefgh"
        let mut req = EchoRequest::new(Family::V4, 1, *b"abcdefgh", 8);
        let pkt = req.build(1);
        let mut manual = pkt.to_vec();
        manual[2] = 0;
        manual[3] = 0;
        assert_eq!(be16(pkt, 2), rfc1071(&manual));
    }

    fn reply_for(req: &[u8]) -> Vec<u8> {
        let mut r = req.to_vec();
        r[0] = V4_ECHO_REPLY;
        r
    }

    fn ipv4_header(ttl: u8, proto: u8, dst: [u8; 4]) -> Vec<u8> {
        let mut h = vec![0u8; 20];
        h[0] = 0x45;
        h[8] = ttl;
        h[9] = proto;
        h[16..20].copy_from_slice(&dst);
        h
    }

    #[test]
    fn parses_bare_v4_reply() {
        let mut req = EchoRequest::new(Family::V4, 7, TOKEN, 56);
        let r = reply_for(req.build(42));
        match parse(Family::V4, &r) {
            Some(Reply::Echo {
                id: 7,
                seq: 42,
                ttl: None,
                icmp_len: 64,
                payload,
            }) => {
                assert_eq!(&payload[..8], &TOKEN)
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn parses_v4_reply_with_ip_header() {
        let mut req = EchoRequest::new(Family::V4, 7, TOKEN, 56);
        let mut dgram = ipv4_header(57, PROTO_ICMP, [1, 1, 1, 1]);
        dgram.extend(reply_for(req.build(3)));
        assert!(matches!(
            parse(Family::V4, &dgram),
            Some(Reply::Echo {
                seq: 3,
                ttl: Some(57),
                icmp_len: 64,
                ..
            })
        ));
    }

    #[test]
    fn ignores_our_own_request_on_loopback() {
        let mut req = EchoRequest::new(Family::V4, 7, TOKEN, 56);
        assert_eq!(parse(Family::V4, req.build(1)), None);
    }

    #[test]
    fn parses_v4_time_exceeded() {
        let mut req = EchoRequest::new(Family::V4, 9, TOKEN, 56);
        let mut err = ipv4_header(250, PROTO_ICMP, [192, 168, 0, 2]);
        err.extend([V4_TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0]);
        err.extend(ipv4_header(1, PROTO_ICMP, [8, 8, 8, 8]));
        err.extend(&req.build(5)[..8]);
        match parse(Family::V4, &err) {
            Some(Reply::Error {
                id: 9,
                seq: 5,
                original_dst,
                kind,
            }) => {
                assert_eq!(original_dst, IpAddr::from([8, 8, 8, 8]));
                assert_eq!(kind.describe(), "Time to live exceeded");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn parses_v6_reply_and_error() {
        let mut req = EchoRequest::new(Family::V6, 3, TOKEN, 16);
        let pkt = req.build(11).to_vec();
        assert_eq!(be16(&pkt, 2), 0, "kernel fills ICMPv6 checksum");

        let mut reply = pkt.clone();
        reply[0] = V6_ECHO_REPLY;
        assert!(matches!(
            parse(Family::V6, &reply),
            Some(Reply::Echo { id: 3, seq: 11, .. })
        ));

        let mut err = vec![V6_DEST_UNREACH, 3, 0, 0, 0, 0, 0, 0];
        let mut ip6 = vec![0u8; 40];
        ip6[0] = 0x60;
        ip6[6] = NEXT_HEADER_ICMPV6;
        ip6[39] = 1; // ::1
        err.extend(ip6);
        err.extend(&pkt);
        match parse(Family::V6, &err) {
            Some(Reply::Error {
                seq: 11,
                original_dst,
                kind,
                ..
            }) => {
                assert_eq!(original_dst, "::1".parse::<IpAddr>().unwrap());
                assert_eq!(
                    kind.describe(),
                    "Destination unreachable: Address unreachable"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn never_panics_on_garbage() {
        let mut seed: u32 = 0x1234_5678;
        let mut buf = [0u8; 96];
        for len in 0..buf.len() {
            for _ in 0..200 {
                for b in buf.iter_mut() {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    *b = seed as u8;
                }
                buf[0] = [0x45, 0x4f, 0x41, 0, 3, 11, 129, 1][seed as usize % 8];
                let _ = parse(Family::V4, &buf[..len]);
                let _ = parse(Family::V6, &buf[..len]);
            }
        }
    }
}
