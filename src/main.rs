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
mod tracker;

use std::io;
use std::process::ExitCode;

use clap::{CommandFactory, Parser};

use crate::cli::{Cli, ColorWhen};
use crate::error::Error;
use crate::icmp::{Family, IcmpSocket, SocketOptions};
use crate::output::{PrintOptions, Printer};
use crate::pinger::{PingConfig, StopReason};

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

    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(Error::Runtime)
        .and_then(|runtime| runtime.block_on(run(cli)));

    result.unwrap_or_else(|e| {
        output::report_error(&e);
        ExitCode::from(EXIT_ERROR)
    })
}

async fn run(cli: Cli) -> Result<ExitCode, Error> {
    let target = resolve::resolve(&cli.host, cli.family()).await?;

    let socket = IcmpSocket::open(
        Family::of(target.ip()),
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

    let mut printer = Printer::new(
        &cli.host,
        target.ip(),
        PrintOptions {
            quiet: cli.quiet,
            timestamps: cli.timestamps,
            verbose: cli.verbose,
        },
    );
    if !still_open(printer.header(socket.family(), socket.kind(), config.payload_len))? {
        return Ok(ExitCode::from(EXIT_NO_REPLY));
    }

    let outcome = pinger::run(&socket, &config, &mut printer).await?;
    if outcome.reason != StopReason::OutputClosed {
        still_open(printer.summary(&outcome))?;
    }

    Ok(if outcome.stats.received > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_NO_REPLY)
    })
}

/// `false` if nobody reads stdout any more (`larping host | head`). That's
/// fine. Any other write error is a real error.
fn still_open(written: io::Result<()>) -> Result<bool, Error> {
    match written {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(Error::Output(e)),
    }
}
