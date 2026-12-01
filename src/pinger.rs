//! The ping loop: one task multiplexes sending, receiving, timeouts and signals.
//!
//! All state lives in fixed-size buffers sized once at start-up, so the hot
//! path (send → recv → match → stats → print) performs no heap allocation.

use std::collections::VecDeque;
use std::future::pending;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};

use crate::error::Error;
use crate::icmp::{EchoRequest, IcmpError, IcmpSocket, Reply, TOKEN_LEN, packet};
use crate::stats::Stats;

/// Largest datagram we may receive: 64 KiB IP packet.
const RECV_BUF_LEN: usize = 65_536;

#[derive(Debug, Clone)]
pub struct PingConfig {
    pub target: IpAddr,
    pub count: Option<u64>,
    pub interval: Duration,
    pub timeout: Duration,
    pub deadline: Option<Duration>,
    pub payload_len: usize,
}

impl PingConfig {
    /// Number of sequence slots needed to track every probe that can be in
    /// flight at once (rounded to a power of two that divides 2^16).
    fn ring_size(&self) -> Result<usize, Error> {
        let in_flight = self.timeout.as_secs_f64() / self.interval.as_secs_f64();
        let needed = in_flight.ceil() as usize + 2;
        if needed > 32_768 {
            return Err(Error::Config(format!(
                "--timeout {:?} with --interval {:?} would put {needed} probes in flight; \
                 the 16-bit sequence space can't tell them apart",
                self.timeout, self.interval
            )));
        }
        Ok(needed.next_power_of_two().max(64))
    }
}

/// Something the user may want to see.
#[derive(Debug)]
pub enum Event<'a> {
    Reply {
        seq: u16,
        from: IpAddr,
        bytes: usize,
        ttl: Option<u8>,
        rtt: Duration,
        duplicate: bool,
    },
    /// A reply that arrived after we had already declared the probe lost.
    Late {
        seq: u16,
        from: IpAddr,
        rtt: Duration,
    },
    Timeout {
        seq: u16,
    },
    IcmpError {
        seq: u16,
        from: IpAddr,
        error: IcmpError,
    },
    SendError {
        seq: u16,
        error: &'a io::Error,
    },
}

pub trait Observer {
    fn on_event(&mut self, event: &Event<'_>, stats: &Stats);
    /// Called on SIGQUIT (Ctrl-\): show progress without stopping.
    fn on_progress(&mut self, stats: &Stats);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Completed,
    Deadline,
    Interrupted,
}

#[derive(Debug)]
pub struct Outcome {
    pub stats: Stats,
    /// Probes still awaiting an answer when we stopped (Ctrl-C / deadline).
    /// They are neither received nor lost.
    pub in_flight: u64,
    pub elapsed: Duration,
    pub reason: StopReason,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SlotState {
    #[default]
    Empty,
    Pending,
    Answered,
    Expired,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    seq: u16,
    sent_at: Instant,
    state: SlotState,
}

/// Probes in flight, indexed by `seq & mask`.
struct Ring {
    slots: Box<[Slot]>,
    mask: usize,
}

impl Ring {
    fn new(size: usize, now: Instant) -> Self {
        debug_assert!(size.is_power_of_two() && size <= 65_536);
        let empty = Slot {
            seq: 0,
            sent_at: now,
            state: SlotState::Empty,
        };
        Self {
            slots: vec![empty; size].into_boxed_slice(),
            mask: size - 1,
        }
    }

    fn get_mut(&mut self, seq: u16) -> Option<&mut Slot> {
        let slot = &mut self.slots[usize::from(seq) & self.mask];
        (slot.state != SlotState::Empty && slot.seq == seq).then_some(slot)
    }

    fn insert(&mut self, seq: u16, sent_at: Instant) {
        self.slots[usize::from(seq) & self.mask] = Slot {
            seq,
            sent_at,
            state: SlotState::Pending,
        };
    }
}

pub async fn run<O: Observer>(
    sock: &IcmpSocket,
    cfg: &PingConfig,
    observer: &mut O,
) -> Result<Outcome, Error> {
    let start = Instant::now();
    let ring_size = cfg.ring_size()?;
    let mut ring = Ring::new(ring_size, start);
    let mut expiries: VecDeque<(u16, Instant)> = VecDeque::with_capacity(ring_size);
    let mut stats = Stats::default();
    let mut recv_buf = vec![0u8; RECV_BUF_LEN].into_boxed_slice();

    let (id, token) = identity();
    let check_id = !sock.kernel_owns_id();
    let family = sock.family();
    let mut request = EchoRequest::new(family, id, token, cfg.payload_len);

    let mut ticker = interval(cfg.interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let deadline = cfg.deadline.map(|d| start + d);
    let mut sent: u64 = 0;
    // Probes still waiting for a reply / error / timeout.
    let mut outstanding: usize = 0;

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut sigquit = signal(SignalKind::quit()).ok();

    let reason = loop {
        let done_sending = cfg.count.is_some_and(|c| sent >= c);
        if done_sending && outstanding == 0 {
            break StopReason::Completed;
        }
        let next_expiry = expiries.front().map(|&(_, at)| at);

        tokio::select! {
            biased;

            _ = &mut ctrl_c => break StopReason::Interrupted,

            _ = recv_signal(&mut sigquit) => observer.on_progress(&stats),

            _ = sleep_until(deadline.unwrap_or(start)), if deadline.is_some() => {
                break StopReason::Deadline;
            }

            res = sock.recv_from(&mut recv_buf) => {
                let (n, from) = res?;
                let now = Instant::now();
                let Some(reply) = packet::parse(family, &recv_buf[..n]) else { continue };

                match reply {
                    Reply::Echo { id: rid, seq, ttl, icmp_len, payload } => {
                        if from != cfg.target
                            || (check_id && rid != id)
                            || payload.get(..TOKEN_LEN) != Some(&token[..])
                        {
                            continue; // someone else's ping
                        }
                        let Some(slot) = ring.get_mut(seq) else { continue };
                        let rtt = now.saturating_duration_since(slot.sent_at);
                        let event = match slot.state {
                            SlotState::Pending => {
                                slot.state = SlotState::Answered;
                                outstanding -= 1;
                                stats.on_reply(rtt);
                                Event::Reply { seq, from, bytes: icmp_len, ttl, rtt, duplicate: false }
                            }
                            SlotState::Answered => {
                                stats.on_duplicate();
                                Event::Reply { seq, from, bytes: icmp_len, ttl, rtt, duplicate: true }
                            }
                            SlotState::Expired => Event::Late { seq, from, rtt },
                            SlotState::Empty => continue,
                        };
                        observer.on_event(&event, &stats);
                    }
                    Reply::Error { id: rid, seq, original_dst, kind } => {
                        if original_dst != cfg.target || (check_id && rid != id) {
                            continue;
                        }
                        let Some(slot) = ring.get_mut(seq) else { continue };
                        if slot.state != SlotState::Pending {
                            continue;
                        }
                        // The probe is definitively dead; don't also report a timeout.
                        slot.state = SlotState::Expired;
                        outstanding -= 1;
                        stats.on_error();
                        observer.on_event(&Event::IcmpError { seq, from, error: kind }, &stats);
                    }
                }
            }

            _ = sleep_until(next_expiry.unwrap_or(start)), if next_expiry.is_some() => {
                let now = Instant::now();
                while let Some(&(seq, at)) = expiries.front() {
                    if at > now {
                        break;
                    }
                    expiries.pop_front();
                    if let Some(slot) = ring.get_mut(seq) {
                        if slot.state == SlotState::Pending {
                            slot.state = SlotState::Expired;
                            outstanding -= 1;
                            observer.on_event(&Event::Timeout { seq }, &stats);
                        }
                    }
                }
            }

            _ = ticker.tick(), if !done_sending => {
                let seq = sent as u16; // wraps, like every ping
                sent += 1;
                stats.on_sent();
                let packet = request.build(seq);
                let sent_at = Instant::now();
                match sock.send_to(packet, cfg.target).await {
                    Ok(_) => {
                        ring.insert(seq, sent_at);
                        outstanding += 1;
                        expiries.push_back((seq, sent_at + cfg.timeout));
                    }
                    Err(error) => {
                        stats.on_error();
                        observer.on_event(&Event::SendError { seq, error: &error }, &stats);
                    }
                }
            }
        }
    };

    Ok(Outcome {
        stats,
        in_flight: outstanding as u64,
        elapsed: start.elapsed(),
        reason,
    })
}

async fn recv_signal(sig: &mut Option<Signal>) {
    match sig {
        Some(s) => {
            s.recv().await;
        }
        None => pending().await,
    }
}

/// A per-run echo identifier and payload token. Not cryptographic; it only
/// needs to keep concurrent pings (ours and other programs') apart.
fn identity() -> (u16, [u8; TOKEN_LEN]) {
    let seed = RandomState::new().hash_one((std::process::id(), SystemTime::now()));
    let id = (seed >> 48) as u16 ^ std::process::id() as u16;
    (id, seed.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(interval_ms: u64, timeout_ms: u64) -> PingConfig {
        PingConfig {
            target: IpAddr::from([127, 0, 0, 1]),
            count: None,
            interval: Duration::from_millis(interval_ms),
            timeout: Duration::from_millis(timeout_ms),
            deadline: None,
            payload_len: 56,
        }
    }

    #[test]
    fn ring_size_is_bounded_power_of_two() {
        assert_eq!(cfg(1000, 2000).ring_size().unwrap(), 64);
        assert_eq!(cfg(10, 10_000).ring_size().unwrap(), 1024);
        assert!(cfg(10, 400_000).ring_size().is_err());
    }

    #[test]
    fn ring_rejects_stale_sequence() {
        let now = Instant::now();
        let mut ring = Ring::new(64, now);
        ring.insert(5, now);
        assert!(ring.get_mut(5).is_some());
        assert!(ring.get_mut(69).is_none(), "same slot, different seq");
        assert!(ring.get_mut(6).is_none(), "never sent");
    }
}
