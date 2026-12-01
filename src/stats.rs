//! Streaming round-trip statistics: O(1) memory, no allocations.

use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub transmitted: u64,
    pub received: u64,
    pub duplicates: u64,
    pub errors: u64,
    min: Option<Duration>,
    max: Duration,
    // Welford's online algorithm, in milliseconds.
    mean: f64,
    m2: f64,
    // Mean absolute difference between consecutive RTTs (RFC 3550-ish jitter).
    last_ms: Option<f64>,
    jitter_sum: f64,
}

impl Stats {
    pub fn on_sent(&mut self) {
        self.transmitted += 1;
    }

    pub fn on_error(&mut self) {
        self.errors += 1;
    }

    pub fn on_duplicate(&mut self) {
        self.duplicates += 1;
    }

    pub fn on_reply(&mut self, rtt: Duration) {
        self.received += 1;
        self.min = Some(self.min.map_or(rtt, |m| m.min(rtt)));
        self.max = self.max.max(rtt);

        let ms = rtt.as_secs_f64() * 1e3;
        let delta = ms - self.mean;
        self.mean += delta / self.received as f64;
        self.m2 += delta * (ms - self.mean);

        if let Some(prev) = self.last_ms {
            self.jitter_sum += (ms - prev).abs();
        }
        self.last_ms = Some(ms);
    }

    /// Loss among settled probes: `in_flight` ones (sent, not yet answered
    /// nor timed out) are excluded rather than counted as lost.
    pub fn loss_percent(&self, in_flight: u64) -> f64 {
        let settled = self.transmitted.saturating_sub(in_flight);
        if settled == 0 {
            return 0.0;
        }
        let lost = settled.saturating_sub(self.received);
        lost as f64 * 100.0 / settled as f64
    }

    pub fn rtt(&self) -> Option<RttSummary> {
        let min = self.min?;
        Some(RttSummary {
            min_ms: min.as_secs_f64() * 1e3,
            avg_ms: self.mean,
            max_ms: self.max.as_secs_f64() * 1e3,
            // Population standard deviation, matching iputils' `mdev`.
            mdev_ms: (self.m2 / self.received as f64).max(0.0).sqrt(),
            jitter_ms: (self.received > 1).then(|| self.jitter_sum / (self.received - 1) as f64),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RttSummary {
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
    pub mdev_ms: f64,
    pub jitter_ms: Option<f64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    #[test]
    fn empty() {
        let s = Stats::default();
        assert_eq!(s.loss_percent(0), 0.0);
        assert!(s.rtt().is_none());
    }

    #[test]
    fn summary_matches_naive_computation() {
        let samples = [10u64, 20, 30, 40, 50];
        let mut s = Stats::default();
        for &v in &samples {
            s.on_sent();
            s.on_reply(ms(v));
        }
        s.on_sent(); // one lost

        let r = s.rtt().unwrap();
        assert_eq!(r.min_ms, 10.0);
        assert_eq!(r.max_ms, 50.0);
        assert!((r.avg_ms - 30.0).abs() < 1e-9);
        // population stddev of 10..50 step 10 = sqrt(200)
        assert!((r.mdev_ms - 200f64.sqrt()).abs() < 1e-9);
        assert!((r.jitter_ms.unwrap() - 10.0).abs() < 1e-9);
        assert!((s.loss_percent(0) - 100.0 / 6.0).abs() < 1e-9);
        assert_eq!(
            s.loss_percent(1),
            0.0,
            "the unanswered probe is still in flight"
        );
    }

    #[test]
    fn single_sample_has_no_jitter() {
        let mut s = Stats::default();
        s.on_sent();
        s.on_reply(ms(5));
        let r = s.rtt().unwrap();
        assert_eq!(r.mdev_ms, 0.0);
        assert_eq!(r.jitter_ms, None);
    }
}
