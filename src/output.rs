//! Human-readable, coloured output in the familiar ping style.

use std::fmt;
use std::io::{self, Write};
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_colors::{OwoColorize, Stream::Stderr, Stream::Stdout};

use crate::icmp::{Family, IcmpSocket};
use crate::pinger::{Event, Observer, Outcome, StopReason};
use crate::stats::Stats;

/// RTT colour thresholds, in milliseconds.
const RTT_GOOD_MS: f64 = 50.0;
const RTT_OK_MS: f64 = 150.0;

pub struct Printer {
    host: String,
    target: IpAddr,
    quiet: bool,
    timestamps: bool,
    verbose: bool,
}

impl Printer {
    pub fn new(host: &str, target: IpAddr, quiet: bool, timestamps: bool, verbose: bool) -> Self {
        Self {
            host: host.to_owned(),
            target,
            quiet,
            timestamps,
            verbose,
        }
    }

    pub fn header(&self, sock: &IcmpSocket, payload_len: usize) {
        let mut out = io::stdout().lock();
        let name = if self.host == self.target.to_string() {
            format!("{}", self.target)
        } else {
            format!("{} ({})", self.host, self.target)
        };
        let _ = writeln!(
            out,
            "{} {}: {} data bytes",
            "LARPING".if_supports_color(Stdout, |t| t.bold()),
            name.if_supports_color(Stdout, |t| t.cyan()),
            payload_len,
        );
        if self.verbose {
            let family = match sock.family() {
                Family::V4 => "IPv4",
                Family::V6 => "IPv6",
            };
            let line = format!(
                "  playing ping over an {} ({family})",
                sock.kind().describe()
            );
            let _ = writeln!(out, "{}", line.if_supports_color(Stdout, |t| t.dimmed()));
        }
    }

    pub fn summary(&self, outcome: &Outcome) {
        let mut out = io::stdout().lock();
        let s = &outcome.stats;

        // Ctrl-C usually leaves "^C" on the line; start a fresh one.
        if outcome.reason == StopReason::Interrupted {
            let _ = writeln!(out);
        }
        let title = format!("--- {} larping statistics ---", self.host);
        let _ = writeln!(out, "{}", title.if_supports_color(Stdout, |t| t.bold()));

        let loss = s.loss_percent(outcome.in_flight);
        let loss_text = format!("{}% packet loss", Pct(loss));
        let _ = write!(
            out,
            "{} packets transmitted, {} received, ",
            s.transmitted, s.received
        );
        if s.duplicates > 0 {
            let _ = write!(out, "+{} duplicates, ", s.duplicates);
        }
        if s.errors > 0 {
            let _ = write!(out, "+{} errors, ", s.errors);
        }
        if outcome.in_flight > 0 {
            let _ = write!(out, "{} in flight, ", outcome.in_flight);
        }
        let _ = writeln!(
            out,
            "{}, time {}ms",
            loss_text.if_supports_color(Stdout, |t| t.style(loss_style(loss))),
            outcome.elapsed.as_millis(),
        );

        if let Some(r) = s.rtt() {
            let _ = write!(
                out,
                "rtt min/avg/max/mdev = {}/{}/{}/{} ms",
                Fixed(r.min_ms),
                Fixed(r.avg_ms).if_supports_color(Stdout, |t| t.style(rtt_style(r.avg_ms))),
                Fixed(r.max_ms),
                Fixed(r.mdev_ms),
            );
            if let Some(j) = r.jitter_ms {
                let _ = write!(out, ", jitter {} ms", Fixed(j));
            }
            let _ = writeln!(out);
        }
    }

    fn prefix(&self, out: &mut impl Write) {
        if self.timestamps {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let _ = write!(out, "[{}.{:06}] ", now.as_secs(), now.subsec_micros());
        }
    }
}

impl Observer for Printer {
    fn on_event(&mut self, event: &Event<'_>, _stats: &Stats) {
        if self.quiet {
            return;
        }
        let mut out = io::stdout().lock();
        self.prefix(&mut out);

        let _ = match event {
            Event::Reply {
                seq,
                from,
                bytes,
                ttl,
                rtt,
                duplicate,
            } => {
                let ms = millis(*rtt);
                let _ = write!(out, "{bytes} bytes from {from}: icmp_seq={seq}");
                if let Some(ttl) = ttl {
                    let _ = write!(out, " ttl={ttl}");
                }
                let time = format_args!("time={} ms", Ms(ms));
                let _ = write!(
                    out,
                    " {}",
                    time.if_supports_color(Stdout, |t| t.style(rtt_style(ms)))
                );
                if *duplicate {
                    let _ = write!(
                        out,
                        " {}",
                        "(DUP!)".if_supports_color(Stdout, |t| t.yellow())
                    );
                }
                writeln!(out)
            }
            Event::Late { seq, from, rtt } => {
                let line = format_args!(
                    "late reply from {from}: icmp_seq={seq} time={} ms (already counted as lost)",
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
        };
    }

    fn on_progress(&mut self, stats: &Stats) {
        let mut err = io::stderr().lock();
        let _ = write!(
            err,
            "\r{}/{} packets, {}% loss",
            stats.received,
            stats.transmitted,
            Pct(stats.loss_percent(0))
        );
        if let Some(r) = stats.rtt() {
            let _ = write!(
                err,
                ", min/avg/max = {}/{}/{} ms",
                Fixed(r.min_ms),
                Fixed(r.avg_ms),
                Fixed(r.max_ms)
            );
        }
        let _ = writeln!(err);
    }
}

/// Prints a fatal error (and optional hint) to stderr.
pub fn report_error(err: &crate::error::Error) {
    let mut e = io::stderr().lock();
    let _ = writeln!(
        e,
        "{} {err}",
        "larping: error:".if_supports_color(Stderr, |t| t.red().bold().to_string())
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

fn rtt_style(ms: f64) -> owo_colors::Style {
    let s = owo_colors::Style::new();
    if ms < RTT_GOOD_MS {
        s.green()
    } else if ms < RTT_OK_MS {
        s.yellow()
    } else {
        s.red()
    }
}

fn loss_style(pct: f64) -> owo_colors::Style {
    let s = owo_colors::Style::new();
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

/// Loss percentage: integers stay integers, fractions get up to 3 digits.
struct Pct(f64);

impl fmt::Display for Pct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.fract() == 0.0 {
            write!(f, "{}", self.0 as u64)
        } else {
            let s = format!("{:.3}", self.0);
            f.write_str(s.trim_end_matches('0'))
        }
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
    }
}
