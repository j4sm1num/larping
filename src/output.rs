//! Coloured output that looks like the ping you know.
//!
//! Everything here returns `io::Result`, so when stdout gets closed
//! (`larping host | head`) we notice and stop.

use std::fmt;
use std::io::{self, Write};
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_colors::{OwoColorize, Stream::Stderr, Stream::Stdout, Style};

use crate::error::Error;
use crate::icmp::{Family, SocketKind};
use crate::pinger::{Event, Observer, Outcome, StopReason};
use crate::stats::Stats;

/// RTT colour thresholds, in milliseconds.
const RTT_GOOD_MS: f64 = 50.0;
const RTT_OK_MS: f64 = 150.0;

#[derive(Debug, Clone, Copy, Default)]
pub struct PrintOptions {
    /// Only print the header and the final summary.
    pub quiet: bool,
    /// Prefix every line with a UNIX timestamp.
    pub timestamps: bool,
    /// Explain what larping is doing.
    pub verbose: bool,
}

pub struct Printer {
    host: String,
    target: IpAddr,
    opts: PrintOptions,
}

impl Printer {
    pub fn new(host: &str, target: IpAddr, opts: PrintOptions) -> Self {
        Self {
            host: host.to_owned(),
            target,
            opts,
        }
    }

    pub fn header(&self, family: Family, kind: SocketKind, payload_len: usize) -> io::Result<()> {
        let mut out = io::stdout().lock();
        let literal = self.host.trim_start_matches('[').trim_end_matches(']');
        let name = if literal.parse::<IpAddr>().ok() == Some(self.target) {
            self.target.to_string()
        } else {
            format!("{} ({})", self.host, self.target)
        };
        writeln!(
            out,
            "{} {}: {payload_len} data bytes",
            "LARPING".if_supports_color(Stdout, |t| t.bold()),
            name.if_supports_color(Stdout, |t| t.cyan()),
        )?;
        if self.opts.verbose {
            let line = format!("  playing ping over an {} ({family})", kind.describe());
            writeln!(out, "{}", line.if_supports_color(Stdout, |t| t.dimmed()))?;
        }
        Ok(())
    }

    pub fn summary(&self, outcome: &Outcome) -> io::Result<()> {
        let mut out = io::stdout().lock();
        let s = &outcome.stats;

        // Ctrl-C usually leaves "^C" on the line; start a fresh one.
        if outcome.reason == StopReason::Interrupted {
            writeln!(out)?;
        }
        let title = format!("--- {} larping statistics ---", self.host);
        writeln!(out, "{}", title.if_supports_color(Stdout, |t| t.bold()))?;

        write!(
            out,
            "{} packets transmitted, {} received, ",
            s.transmitted, s.received
        )?;
        if s.duplicates > 0 {
            write!(out, "+{} duplicates, ", s.duplicates)?;
        }
        if s.errors > 0 {
            write!(out, "+{} errors, ", s.errors)?;
        }
        if outcome.in_flight > 0 {
            write!(out, "{} in flight, ", outcome.in_flight)?;
        }
        let loss = s.loss_percent(outcome.in_flight);
        let loss_text = format!("{}% packet loss", Pct(loss));
        writeln!(
            out,
            "{}, time {}ms",
            loss_text.if_supports_color(Stdout, |t| t.style(loss_style(loss))),
            outcome.elapsed.as_millis(),
        )?;

        if let Some(r) = s.rtt() {
            write!(
                out,
                "rtt min/avg/max/mdev = {}/{}/{}/{} ms",
                Fixed(r.min_ms),
                Fixed(r.avg_ms).if_supports_color(Stdout, |t| t.style(rtt_style(r.avg_ms))),
                Fixed(r.max_ms),
                Fixed(r.mdev_ms),
            )?;
            if let Some(j) = r.jitter_ms {
                write!(out, ", jitter {} ms", Fixed(j))?;
            }
            writeln!(out)?;
        }
        Ok(())
    }

    fn prefix(&self, out: &mut impl Write) -> io::Result<()> {
        if self.opts.timestamps {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            write!(out, "[{}.{:06}] ", now.as_secs(), now.subsec_micros())?;
        }
        Ok(())
    }
}

impl Observer for Printer {
    fn on_event(&mut self, event: &Event) -> io::Result<()> {
        if self.opts.quiet {
            return Ok(());
        }
        let mut out = io::stdout().lock();
        self.prefix(&mut out)?;
        write_event(&mut out, event)
    }

    fn on_progress(&mut self, stats: &Stats, in_flight: usize) -> io::Result<()> {
        let mut err = io::stderr().lock();
        write!(
            err,
            "\r{}/{} packets, {}% loss",
            stats.received,
            stats.transmitted,
            Pct(stats.loss_percent(in_flight as u64))
        )?;
        if let Some(r) = stats.rtt() {
            write!(
                err,
                ", min/avg/max = {}/{}/{} ms",
                Fixed(r.min_ms),
                Fixed(r.avg_ms),
                Fixed(r.max_ms)
            )?;
        }
        writeln!(err)
    }
}

fn write_event(out: &mut impl Write, event: &Event) -> io::Result<()> {
    match event {
        Event::Reply {
            seq,
            from,
            bytes,
            ttl,
            rtt,
            duplicate,
        } => {
            let ms = millis(*rtt);
            write!(out, "{bytes} bytes from {from}: icmp_seq={seq}")?;
            if let Some(ttl) = ttl {
                write!(out, " ttl={ttl}")?;
            }
            let time = format_args!("time={} ms", Ms(ms));
            write!(
                out,
                " {}",
                time.if_supports_color(Stdout, |t| t.style(rtt_style(ms)))
            )?;
            if *duplicate {
                write!(
                    out,
                    " {}",
                    "(DUP!)".if_supports_color(Stdout, |t| t.yellow())
                )?;
            }
            writeln!(out)
        }
        Event::Late {
            seq,
            from,
            rtt,
            after_error,
        } => {
            let counted_as = if *after_error { "an error" } else { "lost" };
            let line = format_args!(
                "late reply from {from}: icmp_seq={seq} time={} ms (already counted as {counted_as})",
                Ms(millis(*rtt))
            );
            writeln!(out, "{}", line.if_supports_color(Stdout, |t| t.dimmed()))
        }
        Event::Timeout { seq } => {
            let line = format_args!("Request timeout for icmp_seq={seq}");
            writeln!(out, "{}", line.if_supports_color(Stdout, |t| t.red()))
        }
        Event::IcmpError { seq, from, error } => {
            let line = format_args!("From {from} icmp_seq={seq} {}", error.describe());
            writeln!(out, "{}", line.if_supports_color(Stdout, |t| t.red()))
        }
        Event::SendError { seq, error } => {
            let line = format_args!("sendto failed for icmp_seq={seq}: {error}");
            writeln!(out, "{}", line.if_supports_color(Stdout, |t| t.red()))
        }
        Event::RecvError { error } => {
            let line = format_args!("recvmsg failed: {error}");
            writeln!(out, "{}", line.if_supports_color(Stdout, |t| t.red()))
        }
    }
}

/// Prints a fatal error (and optional hint) to stderr.
pub fn report_error(err: &Error) {
    let mut e = io::stderr().lock();
    let label = Style::new().red().bold();
    // If stderr is gone too, there's nowhere left to complain.
    let _ = writeln!(
        e,
        "{} {err}",
        "larping: error:".if_supports_color(Stderr, |t| t.style(label))
    );
    if let Some(hint) = err.hint() {
        let _ = writeln!(
            e,
            "{} {hint}",
            "hint:".if_supports_color(Stderr, |t| t.yellow())
        );
    }
}

fn millis(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn rtt_style(ms: f64) -> Style {
    let s = Style::new();
    if ms < RTT_GOOD_MS {
        s.green()
    } else if ms < RTT_OK_MS {
        s.yellow()
    } else {
        s.red()
    }
}

fn loss_style(pct: f64) -> Style {
    let s = Style::new();
    if pct == 0.0 {
        s.green()
    } else if pct < 100.0 {
        s.yellow()
    } else {
        s.red().bold()
    }
}

/// RTT with iputils-style precision: 0.043, 1.23, 12.3, 123.
struct Ms(f64);

impl fmt::Display for Ms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let p = match self.0 {
            v if v >= 100.0 => 0,
            v if v >= 10.0 => 1,
            v if v >= 1.0 => 2,
            _ => 3,
        };
        write!(f, "{:.*}", p, self.0)
    }
}

/// Fixed three decimals, as in the summary line.
struct Fixed(f64);

impl fmt::Display for Fixed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.3}", self.0)
    }
}

/// Loss percentage with up to three decimals and no trailing zeros: `0`,
/// `12.5`, `33.333`.
struct Pct(f64);

impl fmt::Display for Pct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = format!("{:.3}", self.0);
        // Drop trailing zeros and then a dangling dot. This works on the
        // rounded string, so 99.9999 prints as "100".
        f.write_str(s.trim_end_matches('0').trim_end_matches('.'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtt_precision() {
        assert_eq!(Ms(0.0432).to_string(), "0.043");
        assert_eq!(Ms(1.234).to_string(), "1.23");
        assert_eq!(Ms(12.34).to_string(), "12.3");
        assert_eq!(Ms(123.4).to_string(), "123");
    }

    #[test]
    fn percentages() {
        assert_eq!(Pct(0.0).to_string(), "0");
        assert_eq!(Pct(100.0).to_string(), "100");
        assert_eq!(Pct(100.0 / 3.0).to_string(), "33.333");
        assert_eq!(Pct(12.5).to_string(), "12.5");
        assert_eq!(Pct(10.0).to_string(), "10", "zeros before the dot stay");
    }

    #[test]
    fn percentages_that_round_to_whole_numbers() {
        assert_eq!(Pct(0.0001).to_string(), "0");
        assert_eq!(Pct(99.9999).to_string(), "100");
    }

    #[test]
    fn events_render_like_ping() {
        let mut buf = Vec::new();
        let reply = Event::Reply {
            seq: 3,
            from: IpAddr::from([1, 1, 1, 1]),
            bytes: 64,
            ttl: Some(57),
            rtt: Duration::from_micros(12_340),
            duplicate: false,
        };
        write_event(&mut buf, &reply).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(
            text.starts_with("64 bytes from 1.1.1.1: icmp_seq=3 ttl=57 "),
            "{text}"
        );
        assert!(text.contains("time=12.3 ms"), "{text}");
    }
}
