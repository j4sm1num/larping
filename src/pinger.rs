//! The main loop. One task sends probes, reads replies and handles timeouts
//! and signals.
//!
//! The bookkeeping is in [`Tracker`], this file is just the I/O around it.
//! Buffers are allocated up front, so nothing gets allocated per packet.

use std::future::pending;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};

use crate::error::Error;
use crate::icmp::{
    EchoRequest, Family, IcmpError, IcmpSocket, Received, RecvBuf, Reply, TOKEN_LEN, packet,
};
use crate::stats::Stats;
use crate::tracker::{self, Echo, Tracker};

#[derive(Debug)]
pub struct PingConfig {
    pub target: SocketAddr,
    pub count: Option<u64>,
    pub interval: Duration,
    pub timeout: Duration,
    pub deadline: Option<Duration>,
    pub payload_len: usize,
}

/// Something worth showing to the user.
#[derive(Debug)]
pub enum Event {
    Reply {
        seq: u16,
        from: IpAddr,
        bytes: usize,
        ttl: Option<u8>,
        rtt: Duration,
        duplicate: bool,
    },
    /// A reply that came after we'd given up on the probe.
    Late {
        seq: u16,
        from: IpAddr,
        rtt: Duration,
        /// We gave up because of an ICMP error, not a timeout.
        after_error: bool,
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
        error: io::Error,
    },
    /// A receive error we can live with. Pinging goes on.
    RecvError {
        error: io::Error,
    },
}

/// Gets told what happens during a run. Returning an error stops the run:
/// `BrokenPipe` means the reader is gone (`larping host | head`) and we stop
/// quietly, anything else turns into [`Error::Output`].
pub trait Observer {
    fn on_event(&mut self, event: &Event) -> io::Result<()>;
    /// Called on SIGQUIT (Ctrl-\): show progress without stopping.
    fn on_progress(&mut self, stats: &Stats, in_flight: usize) -> io::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Completed,
    Deadline,
    Interrupted,
    /// Nobody is reading our output any more.
    OutputClosed,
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

pub async fn run<O: Observer>(
    sock: &IcmpSocket,
    cfg: &PingConfig,
    observer: &mut O,
) -> Result<Outcome, Error> {
    let start = Instant::now();
    let ring_size = tracker::ring_size(cfg.interval, cfg.timeout)
        .expect("Cli::validate rejects configurations with too many probes in flight");
    let mut tracker = Tracker::new(ring_size, cfg.timeout, start);
    let mut buf = RecvBuf::new();

    let (id, token) = identity();
    let filter = Filter {
        family: sock.family(),
        target: cfg.target.ip(),
        id: (!sock.kernel_owns_id()).then_some(id),
        token,
    };
    let mut request = EchoRequest::new(sock.family(), id, token, cfg.payload_len);

    let mut ticker = interval(cfg.interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Timers are created once here and only moved around inside the loop.
    let deadline = sleep_until(cfg.deadline.map_or(start, |d| start + d));
    let expiry = sleep_until(start);
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(deadline, expiry, ctrl_c);
    let mut sigquit = signal(SignalKind::quit()).ok();

    let reason = loop {
        let done_sending = cfg.count.is_some_and(|c| tracker.started() >= c);
        if done_sending && tracker.outstanding() == 0 {
            break StopReason::Completed;
        }
        let next_expiry = tracker.next_expiry();
        if let Some(at) = next_expiry {
            if expiry.deadline() != at {
                expiry.as_mut().reset(at);
            }
        }

        // `biased` polls the branches in order. Stop signals go first, then
        // timeouts and sending, so a burst of incoming ICMP can't hold up the
        // next probe.
        let shown = tokio::select! {
            biased;

            _ = &mut ctrl_c => break StopReason::Interrupted,

            () = &mut deadline, if cfg.deadline.is_some() => break StopReason::Deadline,

            () = &mut expiry, if next_expiry.is_some() => report_timeouts(&mut tracker, observer),

            _ = ticker.tick(), if !done_sending => {
                send_probe(sock, cfg.target, &mut request, &mut tracker, observer).await
            }

            () = recv_signal(&mut sigquit) => {
                observer.on_progress(tracker.stats(), tracker.outstanding())
            }

            res = sock.recv(&mut buf) => match res {
                Ok(rx) => match filter.accept(&rx) {
                    Some(reply) => handle_reply(reply, &rx, &mut tracker, observer),
                    None => Ok(()), // someone else's ping, or our own request on loopback
                },
                Err(error) if is_transient(&error) => observer.on_event(&Event::RecvError { error }),
                Err(error) => return Err(Error::Recv(error)),
            },
        };

        match shown {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => break StopReason::OutputClosed,
            Err(e) => return Err(Error::Output(e)),
        }
    };

    Ok(Outcome {
        in_flight: tracker.outstanding() as u64,
        stats: tracker.into_stats(),
        elapsed: start.elapsed(),
        reason,
    })
}

async fn send_probe<O: Observer>(
    sock: &IcmpSocket,
    target: SocketAddr,
    request: &mut EchoRequest,
    tracker: &mut Tracker,
    observer: &mut O,
) -> io::Result<()> {
    let seq = tracker.start_probe();
    let packet = request.build(seq);
    let sent_at = Instant::now();
    match sock.send_to(packet, target).await {
        Ok(_) => {
            tracker.sent(seq, sent_at);
            Ok(())
        }
        Err(error) => {
            tracker.send_failed(seq);
            observer.on_event(&Event::SendError { seq, error })
        }
    }
}

fn report_timeouts<O: Observer>(tracker: &mut Tracker, observer: &mut O) -> io::Result<()> {
    let now = Instant::now();
    while let Some(seq) = tracker.pop_expired(now) {
        observer.on_event(&Event::Timeout { seq })?;
    }
    Ok(())
}

fn handle_reply<O: Observer>(
    reply: Reply<'_>,
    rx: &Received<'_>,
    tracker: &mut Tracker,
    observer: &mut O,
) -> io::Result<()> {
    let from = rx.from;
    let event = match reply {
        Reply::Echo {
            seq, ttl, icmp_len, ..
        } => {
            let Some((echo, rtt)) = tracker.on_echo(seq, rx.at) else {
                return Ok(());
            };
            match echo {
                Echo::Reply | Echo::Duplicate => Event::Reply {
                    seq,
                    from,
                    bytes: icmp_len,
                    // From the IP header if we got one, otherwise from the kernel.
                    ttl: ttl.or(rx.ttl),
                    rtt,
                    duplicate: echo == Echo::Duplicate,
                },
                Echo::Late { after_error } => Event::Late {
                    seq,
                    from,
                    rtt,
                    after_error,
                },
            }
        }
        Reply::Error { seq, kind, .. } => {
            if !tracker.on_error(seq) {
                return Ok(());
            }
            Event::IcmpError {
                seq,
                from,
                error: kind,
            }
        }
    };
    observer.on_event(&event)
}

/// Picks out replies to our own probes from everything the socket receives.
struct Filter {
    family: Family,
    target: IpAddr,
    /// Echo id to check. `None` when the kernel already filters by id, as
    /// Linux ping sockets do.
    id: Option<u16>,
    /// Random bytes at the start of every payload we send.
    token: [u8; TOKEN_LEN],
}

impl Filter {
    fn accept<'a>(&self, rx: &Received<'a>) -> Option<Reply<'a>> {
        let reply = packet::parse(self.family, rx.datagram)?;
        let id_ok = |id: u16| self.id.is_none_or(|ours| ours == id);
        let ours = match &reply {
            Reply::Echo { id, payload, .. } => {
                rx.from == self.target && id_ok(*id) && payload.starts_with(&self.token)
            }
            Reply::Error {
                id, original_dst, ..
            } => *original_dst == self.target && id_ok(*id),
        };
        ours.then_some(reply)
    }
}

/// Receive errors that are about one packet or the network, not the socket.
/// We print them and keep going.
fn is_transient(e: &io::Error) -> bool {
    use io::ErrorKind as K;
    matches!(
        e.kind(),
        K::Interrupted
            | K::ConnectionRefused
            | K::ConnectionReset
            | K::HostUnreachable
            | K::NetworkUnreachable
            | K::NetworkDown
            | K::TimedOut
    ) || e.raw_os_error() == Some(nix::libc::ENOBUFS)
}

async fn recv_signal(sig: &mut Option<Signal>) {
    match sig {
        Some(s) => {
            s.recv().await;
        }
        None => pending().await,
    }
}

/// Random echo id and payload token for this run. Nothing cryptographic, it
/// only has to keep several pings running at once apart. Every `RandomState`
/// comes with its own random keys.
fn identity() -> (u16, [u8; TOKEN_LEN]) {
    let random = || RandomState::new().hash_one(std::process::id());
    let id = random() as u16;
    (id, random().to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rx(datagram: &[u8], from: [u8; 4]) -> Received<'_> {
        Received {
            datagram,
            from: IpAddr::from(from),
            ttl: Some(64),
            at: Instant::now(),
        }
    }

    #[test]
    fn filter_accepts_only_our_replies() {
        let token = *b"larping!";
        let filter = Filter {
            family: Family::V4,
            target: IpAddr::from([10, 0, 0, 1]),
            id: Some(7),
            token,
        };
        let reply = |id: u16, token: [u8; 8]| {
            let mut req = EchoRequest::new(Family::V4, id, token, 56);
            let mut bytes = req.build(1).to_vec();
            bytes[0] = 0; // echo reply
            bytes
        };

        let ours = reply(7, token);
        assert!(filter.accept(&rx(&ours, [10, 0, 0, 1])).is_some());
        assert!(
            filter.accept(&rx(&ours, [10, 0, 0, 2])).is_none(),
            "wrong host"
        );
        let other_id = reply(8, token);
        assert!(
            filter.accept(&rx(&other_id, [10, 0, 0, 1])).is_none(),
            "wrong id"
        );
        let other_token = reply(7, *b"someone!");
        assert!(
            filter.accept(&rx(&other_token, [10, 0, 0, 1])).is_none(),
            "wrong token"
        );

        let kernel_filtered = Filter { id: None, ..filter };
        assert!(
            kernel_filtered
                .accept(&rx(&other_id, [10, 0, 0, 1]))
                .is_some()
        );
    }

    #[test]
    fn identities_differ() {
        assert_ne!(identity().1, identity().1);
    }
}
