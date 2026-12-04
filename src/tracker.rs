//! Keeps track of probes in flight: which ones are still waiting, which got
//! an answer, and which we gave up on.
//!
//! There's no I/O in here, so all of it is easy to test.

use std::time::Duration;

use tokio::time::Instant;

use crate::stats::Stats;

/// How many probes can be in flight at once. Slots are looked up by seq, so
/// past half of the 16-bit space old and new probes would clash.
pub const MAX_IN_FLIGHT: usize = 32_768;

/// Enough slots for every probe that can be in flight, rounded up to a power
/// of two. `None` if that's more than [`MAX_IN_FLIGHT`].
pub fn ring_size(interval: Duration, timeout: Duration) -> Option<usize> {
    let in_flight = (timeout.as_secs_f64() / interval.as_secs_f64()).ceil();
    // +2 for the probe going out right now and one that has already timed
    // out but hasn't been handled yet.
    if !in_flight.is_finite() || in_flight + 2.0 > MAX_IN_FLIGHT as f64 {
        return None;
    }
    Some((in_flight as usize + 2).next_power_of_two().max(64))
}

/// What kind of echo reply we got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    /// First answer to a probe.
    Reply,
    /// The same probe answered again.
    Duplicate,
    /// Answer to a probe we'd already given up on: it timed out, or a router
    /// sent an error for it (`after_error`).
    Late { after_error: bool },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    /// Unused, or the send failed.
    #[default]
    Empty,
    Pending,
    Answered,
    TimedOut,
    Failed,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    seq: u16,
    sent_at: Instant,
    state: State,
}

pub struct Tracker {
    /// Indexed by `probe number & mask`. The length divides 2^16, so that's
    /// the same as `seq & mask`.
    slots: Box<[Slot]>,
    mask: usize,
    timeout: Duration,
    /// How many probes we've started, which is also the next one's number.
    started: u64,
    /// Oldest probe that might still be pending. Every probe has the same
    /// timeout, so this is the one that expires next.
    oldest: u64,
    outstanding: usize,
    stats: Stats,
}

impl Tracker {
    pub fn new(ring_size: usize, timeout: Duration, now: Instant) -> Self {
        assert!(ring_size.is_power_of_two() && ring_size <= 65_536);
        let empty = Slot {
            seq: 0,
            sent_at: now,
            state: State::Empty,
        };
        Self {
            slots: vec![empty; ring_size].into_boxed_slice(),
            mask: ring_size - 1,
            timeout,
            started: 0,
            oldest: 0,
            outstanding: 0,
            stats: Stats::default(),
        }
    }

    /// Probes started so far (sent or failed to send).
    pub fn started(&self) -> u64 {
        self.started
    }

    /// Probes still waiting for a reply, an error or a timeout.
    pub fn outstanding(&self) -> usize {
        self.outstanding
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn into_stats(self) -> Stats {
        self.stats
    }

    /// Takes the next sequence number (it wraps at 65535, like in every ping).
    /// Call [`sent`](Self::sent) or [`send_failed`](Self::send_failed) after.
    pub fn start_probe(&mut self) -> u16 {
        let seq = self.started as u16;
        self.started += 1;
        self.stats.on_sent();
        seq
    }

    pub fn sent(&mut self, seq: u16, at: Instant) {
        let slot = &mut self.slots[usize::from(seq) & self.mask];
        debug_assert!(
            slot.state != State::Pending,
            "ring too small for the probes in flight"
        );
        *slot = Slot {
            seq,
            sent_at: at,
            state: State::Pending,
        };
        self.outstanding += 1;
    }

    pub fn send_failed(&mut self, seq: u16) {
        let slot = &mut self.slots[usize::from(seq) & self.mask];
        slot.seq = seq;
        slot.state = State::Empty;
        self.stats.on_error();
    }

    /// Handles an echo reply that arrived at `now`. `None` means we aren't
    /// tracking this seq.
    pub fn on_echo(&mut self, seq: u16, now: Instant) -> Option<(Echo, Duration)> {
        let index = self.find(seq)?;
        let slot = &mut self.slots[index];
        let rtt = now.saturating_duration_since(slot.sent_at);
        let echo = match slot.state {
            State::Pending => {
                slot.state = State::Answered;
                self.outstanding -= 1;
                self.stats.on_reply(rtt);
                Echo::Reply
            }
            State::Answered => {
                self.stats.on_duplicate();
                Echo::Duplicate
            }
            State::TimedOut => Echo::Late { after_error: false },
            State::Failed => Echo::Late { after_error: true },
            State::Empty => return None,
        };
        Some((echo, rtt))
    }

    /// Handles an ICMP error (unreachable, TTL exceeded, ...). Returns `true`
    /// if it's news, i.e. worth printing.
    pub fn on_error(&mut self, seq: u16) -> bool {
        let Some(index) = self.find(seq) else {
            return false;
        };
        let slot = &mut self.slots[index];
        if slot.state != State::Pending {
            return false;
        }
        // It's dead, so it shouldn't time out later as well.
        slot.state = State::Failed;
        self.outstanding -= 1;
        self.stats.on_error();
        true
    }

    /// When the oldest pending probe times out. `None` if nothing is pending.
    pub fn next_expiry(&mut self) -> Option<Instant> {
        self.skip_settled();
        self.pending_slot(self.oldest)
            .map(|slot| slot.sent_at + self.timeout)
    }

    /// Times out the oldest pending probe if it's due by `now` and returns its
    /// seq. Call it in a loop until it returns `None`.
    pub fn pop_expired(&mut self, now: Instant) -> Option<u16> {
        if self.next_expiry()? > now {
            return None;
        }
        let index = self.index(self.oldest);
        let slot = &mut self.slots[index];
        slot.state = State::TimedOut;
        self.outstanding -= 1;
        self.oldest += 1;
        Some(slot.seq)
    }

    /// Moves `oldest` past probes that got answered, failed or never went out.
    fn skip_settled(&mut self) {
        while self.oldest < self.started && self.pending_slot(self.oldest).is_none() {
            self.oldest += 1;
        }
    }

    fn pending_slot(&self, probe: u64) -> Option<&Slot> {
        let slot = &self.slots[self.index(probe)];
        (probe < self.started && slot.state == State::Pending && slot.seq == probe as u16)
            .then_some(slot)
    }

    /// Slot index for `seq`, if we're tracking it.
    fn find(&self, seq: u16) -> Option<usize> {
        let index = usize::from(seq) & self.mask;
        let slot = &self.slots[index];
        (slot.state != State::Empty && slot.seq == seq).then_some(index)
    }

    fn index(&self, probe: u64) -> usize {
        // Truncating is fine, the ring wraps anyway.
        probe as usize & self.mask
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(2);

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    fn send(t: &mut Tracker, at: Instant) -> u16 {
        let seq = t.start_probe();
        t.sent(seq, at);
        seq
    }

    #[test]
    fn ring_size_is_bounded_power_of_two() {
        assert_eq!(ring_size(ms(1000), ms(2000)), Some(64));
        assert_eq!(ring_size(ms(10), ms(10_000)), Some(1024));
        assert_eq!(ring_size(ms(10), ms(400_000)), None);
        assert_eq!(ring_size(Duration::ZERO, ms(1)), None);
    }

    #[test]
    fn reply_then_duplicate() {
        let t0 = Instant::now();
        let mut t = Tracker::new(64, TIMEOUT, t0);
        let seq = send(&mut t, t0);
        assert_eq!(t.outstanding(), 1);

        assert_eq!(t.on_echo(seq, t0 + ms(30)), Some((Echo::Reply, ms(30))));
        assert_eq!(t.outstanding(), 0);
        assert_eq!(t.on_echo(seq, t0 + ms(40)), Some((Echo::Duplicate, ms(40))));
        assert_eq!(t.stats().received, 1);
        assert_eq!(t.stats().duplicates, 1);
    }

    #[test]
    fn unknown_and_stale_sequences_are_ignored() {
        let t0 = Instant::now();
        let mut t = Tracker::new(64, TIMEOUT, t0);
        let seq = send(&mut t, t0);
        assert_eq!(t.on_echo(seq + 1, t0), None, "never sent");
        assert_eq!(t.on_echo(seq + 64, t0), None, "same slot, different seq");
        assert!(!t.on_error(seq + 64));
    }

    #[test]
    fn timeout_then_late_reply() {
        let t0 = Instant::now();
        let mut t = Tracker::new(64, TIMEOUT, t0);
        let seq = send(&mut t, t0);

        assert_eq!(t.next_expiry(), Some(t0 + TIMEOUT));
        assert_eq!(t.pop_expired(t0 + TIMEOUT - ms(1)), None, "not due yet");
        assert_eq!(t.pop_expired(t0 + TIMEOUT), Some(seq));
        assert_eq!(t.pop_expired(t0 + TIMEOUT), None);
        assert_eq!(t.outstanding(), 0);
        assert_eq!(t.next_expiry(), None);

        let late = t.on_echo(seq, t0 + ms(2500));
        assert_eq!(late, Some((Echo::Late { after_error: false }, ms(2500))));
        assert_eq!(t.stats().received, 0, "a late reply is still a loss");
    }

    #[test]
    fn icmp_error_settles_probe_once() {
        let t0 = Instant::now();
        let mut t = Tracker::new(64, TIMEOUT, t0);
        let seq = send(&mut t, t0);

        assert!(t.on_error(seq));
        assert!(!t.on_error(seq), "reported once");
        assert_eq!(t.outstanding(), 0);
        assert_eq!(t.next_expiry(), None, "no timeout after an error");
        assert_eq!(
            t.on_echo(seq, t0 + ms(5)).map(|(e, _)| e),
            Some(Echo::Late { after_error: true })
        );
        assert_eq!(t.stats().errors, 1);
    }

    #[test]
    fn expiries_skip_settled_probes_in_order() {
        let t0 = Instant::now();
        let mut t = Tracker::new(64, TIMEOUT, t0);
        let a = send(&mut t, t0);
        let b = send(&mut t, t0 + ms(100));
        let c = t.start_probe();
        t.send_failed(c);
        let d = send(&mut t, t0 + ms(300));

        t.on_echo(a, t0 + ms(10));
        assert_eq!(
            t.next_expiry(),
            Some(t0 + ms(100) + TIMEOUT),
            "`a` was answered"
        );

        let late = t0 + ms(10_000);
        assert_eq!(t.pop_expired(late), Some(b));
        assert_eq!(t.pop_expired(late), Some(d), "c was never sent");
        assert_eq!(t.pop_expired(late), None);
        assert_eq!(t.stats().transmitted, 4);
        assert_eq!(t.stats().errors, 1);
    }

    #[test]
    fn sequence_numbers_wrap() {
        let t0 = Instant::now();
        let mut t = Tracker::new(64, TIMEOUT, t0);
        for _ in 0..70_000 {
            let seq = send(&mut t, t0);
            assert_eq!(
                t.on_echo(seq, t0 + ms(1)).map(|(e, _)| e),
                Some(Echo::Reply)
            );
        }
        assert_eq!(t.started(), 70_000);
        assert_eq!(t.outstanding(), 0);
        assert_eq!(t.stats().received, 70_000);
    }
}
