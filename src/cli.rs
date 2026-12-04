//! Command-line interface.

use std::net::IpAddr;
use std::time::Duration;

use clap::{Parser, ValueEnum};

use crate::icmp::Family;
use crate::tracker;

/// larping plays ping, not a flood tool.
const MIN_INTERVAL: Duration = Duration::from_millis(10);

const ABOUT: &str =
    "Send ICMP ECHO_REQUEST to network hosts. Or at least, convincingly pretend to.";

const LONG_ABOUT: &str = "\
larping is a ping that's only *playing* ping: it wears the costume (same flags, \
same output you already know), but underneath it's async Rust with no unsafe code, \
no root requirement and a lot more colour.

On Linux it uses an unprivileged ICMP socket when net.ipv4.ping_group_range allows \
it, and falls back to a raw socket when the binary has CAP_NET_RAW. On macOS it \
works out of the box.";

const EXAMPLES: &str = "\
Examples:
  larping example.com               ping until Ctrl-C
  larping -c 5 1.1.1.1              send 5 probes and print a summary
  larping -6 -i 200ms google.com    IPv6, five probes per second
  larping -s 1400 -t 8 10.0.0.1     big packets, TTL 8
  larping -I eth0 --dscp 46 host    bind to an interface, mark as EF

While running: Ctrl-C stops and prints statistics, Ctrl-\\ prints them without stopping.";

#[derive(Debug, Parser)]
#[command(
    name = "larping",
    version,
    about = ABOUT,
    long_about = LONG_ABOUT,
    after_help = EXAMPLES,
    max_term_width = 100
)]
pub struct Cli {
    /// Host to ping: a hostname, an IPv4 address or an IPv6 address
    #[arg(value_name = "HOST")]
    pub host: String,

    /// Stop after sending COUNT probes
    #[arg(short = 'c', long, value_name = "COUNT", value_parser = clap::value_parser!(u64).range(1..))]
    pub count: Option<u64>,

    /// Time between probes, e.g. `1`, `0.2`, `200ms` (minimum 10ms)
    #[arg(short = 'i', long, value_name = "DURATION", default_value = "1", value_parser = parse_interval)]
    pub interval: Duration,

    /// How long to wait for each reply before calling it lost
    #[arg(short = 'W', long, value_name = "DURATION", default_value = "2", value_parser = parse_timeout)]
    pub timeout: Duration,

    /// Stop after DURATION regardless of how many probes were sent
    #[arg(short = 'w', long, value_name = "DURATION", value_parser = parse_duration)]
    pub deadline: Option<Duration>,

    /// Payload size in bytes (the ICMP header adds 8 more)
    #[arg(short = 's', long = "size", value_name = "BYTES", default_value_t = 56,
          value_parser = clap::value_parser!(u16).range(8..=65507))]
    pub size: u16,

    /// Outgoing TTL (IPv4) or hop limit (IPv6)
    #[arg(short = 't', long, value_name = "TTL", value_parser = clap::value_parser!(u8).range(1..))]
    pub ttl: Option<u8>,

    /// Raw TOS byte (IPv4) or traffic class (IPv6), decimal or 0x-hex
    #[arg(short = 'Q', long, value_name = "TOS", value_parser = parse_u8_any_radix)]
    pub tos: Option<u8>,

    /// DSCP code point (0-63); shorthand for --tos (DSCP << 2)
    #[arg(long, value_name = "DSCP", conflicts_with = "tos",
          value_parser = clap::value_parser!(u8).range(0..=63))]
    pub dscp: Option<u8>,

    /// Use IPv4 only
    #[arg(short = '4', conflicts_with = "ipv6")]
    pub ipv4: bool,

    /// Use IPv6 only
    #[arg(short = '6')]
    pub ipv6: bool,

    /// Send probes from this source address
    #[arg(short = 'S', long = "source", value_name = "ADDR")]
    pub source: Option<IpAddr>,

    /// Send probes through this network interface (e.g. eth0, en0)
    #[arg(short = 'I', long = "interface", value_name = "IFACE")]
    pub interface: Option<String>,

    /// Only print the header and the final summary
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Prefix every line with a UNIX timestamp
    #[arg(short = 'D', long = "timestamps")]
    pub timestamps: bool,

    /// Explain what larping is doing (socket type, resolved address, ...)
    #[arg(short = 'v', long)]
    pub verbose: bool,

    /// When to use colours
    #[arg(long, value_name = "WHEN", value_enum, default_value_t = ColorWhen::Auto)]
    pub color: ColorWhen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorWhen {
    Auto,
    Always,
    Never,
}

impl Cli {
    /// Effective TOS / traffic-class byte, from either --tos or --dscp.
    pub fn tos_byte(&self) -> Option<u8> {
        self.tos.or(self.dscp.map(|d| d << 2))
    }

    /// The address family the user asked for: -4 / -6, or whatever family
    /// the --source address is.
    pub fn family(&self) -> Option<Family> {
        if self.ipv4 {
            Some(Family::V4)
        } else if self.ipv6 {
            Some(Family::V6)
        } else {
            self.source.map(Family::of)
        }
    }

    /// Checks that involve several flags at once, which clap can't do for us.
    /// Runs before we touch the network.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(src) = self.source {
            if self.family() != Some(Family::of(src)) {
                return Err(format!(
                    "--source {src} doesn't match the requested address family"
                ));
            }
        }
        if tracker::ring_size(self.interval, self.timeout).is_none() {
            return Err(format!(
                "--timeout {:?} with --interval {:?} would keep more than {} probes in flight; \
                 the 16-bit sequence space can't tell them apart",
                self.timeout,
                self.interval,
                tracker::MAX_IN_FLIGHT
            ));
        }
        Ok(())
    }
}

fn parse_interval(s: &str) -> Result<Duration, String> {
    let d = parse_duration(s)?;
    if d < MIN_INTERVAL {
        return Err(format!(
            "must be at least {MIN_INTERVAL:?} (larping plays ping, not a flood tool)"
        ));
    }
    Ok(d)
}

fn parse_timeout(s: &str) -> Result<Duration, String> {
    let d = parse_duration(s)?;
    if d.is_zero() {
        return Err("must be greater than zero".into());
    }
    Ok(d)
}

/// Parses `1`, `0.5`, `1.5s`, `200ms`, `2m`.
fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let (num, mult) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1e-3)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1.0)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60.0)
    } else {
        (s, 1.0)
    };
    let value: f64 = num
        .trim()
        .parse()
        .map_err(|_| format!("`{s}` is not a duration (try `1`, `0.2`, `200ms`)"))?;
    if !value.is_finite() || value < 0.0 {
        return Err(format!("`{s}` must be a non-negative, finite duration"));
    }
    Duration::try_from_secs_f64(value * mult).map_err(|e| e.to_string())
}

fn parse_u8_any_radix(s: &str) -> Result<u8, String> {
    let parsed = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u8::from_str_radix(hex, 16),
        None => s.parse(),
    };
    parsed.map_err(|_| format!("`{s}` is not a byte value (0-255 or 0x00-0xff)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("1").unwrap(), Duration::from_secs(1));
        assert_eq!(parse_duration("0.2").unwrap(), Duration::from_millis(200));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("1.5s").unwrap(), Duration::from_millis(1500));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert!(parse_duration("-1").is_err());
        assert!(parse_duration("abc").is_err());
        assert!(parse_duration("inf").is_err());
    }

    #[test]
    fn interval_and_timeout_bounds() {
        assert!(parse_interval("10ms").is_ok());
        assert!(parse_interval("9ms").is_err());
        assert!(parse_timeout("0").is_err());
        assert!(parse_timeout("1ms").is_ok());
    }

    fn cli(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("larping").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn family_follows_flags_then_source() {
        assert_eq!(cli(&["h"]).family(), None);
        assert_eq!(cli(&["-6", "h"]).family(), Some(Family::V6));
        assert_eq!(cli(&["-S", "10.0.0.1", "h"]).family(), Some(Family::V4));
        assert_eq!(cli(&["-S", "::1", "h"]).family(), Some(Family::V6));
    }

    #[test]
    fn cross_field_validation() {
        assert!(cli(&["h"]).validate().is_ok());
        assert!(cli(&["-4", "-S", "::1", "h"]).validate().is_err());
        assert!(cli(&["-6", "-S", "::1", "h"]).validate().is_ok());
        assert!(cli(&["-i", "10ms", "-W", "400s", "h"]).validate().is_err());
    }

    #[test]
    fn tos() {
        assert_eq!(parse_u8_any_radix("0xb8").unwrap(), 0xb8);
        assert_eq!(parse_u8_any_radix("184").unwrap(), 184);
        assert!(parse_u8_any_radix("256").is_err());
    }

    #[test]
    fn clap_definition_is_valid() {
        <Cli as clap::CommandFactory>::command().debug_assert();
    }
}
