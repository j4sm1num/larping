//! larping — a ping that's only pretending to be ping.

#![forbid(unsafe_code)]

#[cfg(not(unix))]
compile_error!("larping currently supports Unix-like systems only (Linux, macOS, *BSD)");

mod cli;
mod error;
mod icmp;
mod output;
mod pinger;
mod resolve;
mod stats;

use std::process::ExitCode;

use clap::{CommandFactory, Parser};

use crate::cli::{Cli, ColorWhen};
use crate::error::Error;
use crate::icmp::{Family, IcmpSocket, SocketOptions};
use crate::output::Printer;
use crate::pinger::PingConfig;
use crate::resolve::FamilyPref;

/// Exit codes follow iputils: 0 = got replies, 1 = no replies, 2 = error.
const EXIT_NO_REPLY: u8 = 1;
const EXIT_ERROR: u8 = 2;

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.color {
        ColorWhen::Always => owo_colors::set_override(true),
        ColorWhen::Never => owo_colors::set_override(false),
        ColorWhen::Auto => {}
    }

    if let Err(msg) = cli.validate() {
        Cli::command()
            .error(clap::error::ErrorKind::ValueValidation, msg)
            .exit();
    }

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            output::report_error(&Error::Io(e));
            return ExitCode::from(EXIT_ERROR);
        }
    };

    match runtime.block_on(run(cli)) {
        Ok(code) => code,
        Err(e) => {
            output::report_error(&e);
            ExitCode::from(EXIT_ERROR)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode, Error> {
    let pref = match (cli.ipv4, cli.ipv6, cli.source) {
        (true, _, _) => FamilyPref::V4,
        (_, true, _) => FamilyPref::V6,
        // A source address implies the family to use.
        (_, _, Some(src)) if src.is_ipv4() => FamilyPref::V4,
        (_, _, Some(_)) => FamilyPref::V6,
        _ => FamilyPref::Any,
    };
    let target = resolve::resolve(&cli.host, pref).await?;

    let socket = IcmpSocket::open(
        Family::of(&target),
        &SocketOptions {
            ttl: cli.ttl,
            tos: cli.tos_byte(),
            source: cli.source,
            interface: cli.interface.clone(),
        },
    )?;

    let config = PingConfig {
        target,
        count: cli.count,
        interval: cli.interval,
        timeout: cli.timeout,
        deadline: cli.deadline,
        payload_len: usize::from(cli.size),
    };

    let mut printer = Printer::new(&cli.host, target, cli.quiet, cli.timestamps, cli.verbose);
    printer.header(&socket, config.payload_len);

    let outcome = pinger::run(&socket, &config, &mut printer).await?;
    printer.summary(&outcome);

    Ok(if outcome.stats.received > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_NO_REPLY)
    })
}
