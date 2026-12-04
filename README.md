# larping

> *It's not really ping. It just plays one on your terminal.*

**larping** is a `ping` that's only *live-action role-playing* as `ping`.
It wears the costume (the flags and output you already know), but underneath
it's async Rust with **zero `unsafe`**, **no root requirement** and honest statistics.

```
$ larping -c 4 1.1.1.1
LARPING 1.1.1.1: 56 data bytes
64 bytes from 1.1.1.1: icmp_seq=0 ttl=59 time=45.0 ms
64 bytes from 1.1.1.1: icmp_seq=1 ttl=59 time=49.5 ms
64 bytes from 1.1.1.1: icmp_seq=2 ttl=59 time=54.6 ms
64 bytes from 1.1.1.1: icmp_seq=3 ttl=59 time=60.7 ms
--- 1.1.1.1 larping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 2903ms
rtt min/avg/max/mdev = 45.024/52.487/60.728/5.851 ms, jitter 5.235 ms
```

## Features

- IPv4 and IPv6 (`-4` / `-6`), hostnames or literals (`[::1]` and link-local `fe80::1%eth0` work too)
- Count, interval, per-reply timeout, overall deadline, payload size, TTL / hop limit, TOS / DSCP
- Source address (`-S`) and interface binding (`-I`)
- Colour-coded RTTs, loss and errors (respects `NO_COLOR`, `--color`)
- Reports ICMP errors from routers: *Time to live exceeded*, *Host Unreachable*, …
- Detects duplicate (`DUP!`) and late replies
- `Ctrl-\` prints running statistics without stopping
- Final stats: min / avg / max / mdev **and jitter**
- Probes still in flight when you hit Ctrl-C aren't counted as lost
- RTT is measured with kernel receive timestamps when the system provides them
- Works in pipes: `larping host | head -n 5` exits when `head` does

## Install

You need a Rust toolchain ([rustup.rs](https://rustup.rs)).

**macOS / Linux**

```sh
./install.sh                      # builds and installs to ~/.local/bin
./install.sh --prefix /usr/local  # system-wide (asks for sudo if needed)
./install.sh --uninstall
```

On Linux the script checks whether your user may open unprivileged ICMP
sockets. If not, it grants `CAP_NET_RAW` to the binary (use `--no-setcap` to skip that).

**Windows**

larping runs on Windows through WSL. From PowerShell in the source folder:

```powershell
.\install.ps1                         # default WSL distribution
.\install.ps1 -Distro Ubuntu-24.04    # a specific one
.\install.ps1 -Uninstall
```

The script builds larping inside WSL and adds a `larping` command to your
Windows `PATH`, so it works from PowerShell and cmd. Rust must be installed
inside WSL. If scripts are blocked, run
`powershell -ExecutionPolicy Bypass -File .\install.ps1`.

**Manually:** `cargo install --path .`

### Permissions

larping tries the least-privileged option first:

1. **Unprivileged ICMP socket** (`SOCK_DGRAM`). Works out of the box on macOS.
   On Linux it works when your group is inside `net.ipv4.ping_group_range`
   (the default on most modern distros):
   ```sh
   sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
   ```
2. **Raw socket**, which needs `CAP_NET_RAW`. Grant the capability once instead of running as root:
   ```sh
   sudo setcap cap_net_raw+ep "$(command -v larping)"
   ```

Run `larping -v host` to see which one was picked.

## Usage

```sh
larping example.com                 # until Ctrl-C
larping -c 5 1.1.1.1                # 5 probes, then a summary
larping -i 200ms -W 500ms host      # 5 probes/s, 500 ms reply timeout
larping -w 10s host                 # stop after 10 seconds no matter what
larping -6 ipv6.google.com          # force IPv6
larping -s 1400 -t 8 10.0.0.1       # big packets, TTL 8
larping -I eth0 --dscp 46 host      # bind to eth0, mark as Expedited Forwarding
larping -S 192.168.1.10 host        # pick the source address
larping -q -c 100 -i 10ms host      # quiet: only the summary
larping -D host | tee log.txt       # UNIX timestamps on every line
```

Exit codes follow iputils: `0` means at least one reply came back, `1` means none did, `2` means an error.

## Design

```
src/
├── main.rs        entry point, exit codes
├── cli.rs         clap definitions, duration parsing, validation
├── error.rs       typed errors with actionable hints
├── resolve.rs     DNS / literals, address-family selection
├── icmp/
│   ├── packet.rs  echo request builder and reply/error parser (pure, fuzz-tested)
│   └── socket.rs  DGRAM → RAW fallback, socket options
├── pinger.rs      async send/recv/timeout loop (I/O only)
├── tracker.rs     probes in flight: replies, duplicates, timeouts (pure, unit-tested)
├── stats.rs       streaming statistics (Welford)
└── output.rs      coloured ping-style output
```

- `#![forbid(unsafe_code)]`. The socket comes from `socket2` and is driven as a
  `tokio::net::UdpSocket`; `sendto` and `recvmsg` (through `nix`) work on any
  datagram fd. `recvmsg` also gives us kernel timestamps and, on Linux, the
  reply TTL on unprivileged sockets.
- The hot path doesn't allocate. The receive buffers, the in-flight ring and the
  message checksum are set up once, so each probe only stamps two fields and an
  O(1) checksum.
- Replies are matched by source address, echo id, sequence slot **and** a random
  per-process payload token, so several concurrent pings never mix up their replies.

Unix only (Linux, macOS, BSDs).
