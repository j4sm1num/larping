#!/bin/sh
# Install larping from source on macOS or Linux.
#
#   ./install.sh                     build and install to ~/.local/bin
#   ./install.sh --prefix /usr/local install to /usr/local/bin (uses sudo if needed)
#   ./install.sh --no-setcap         never touch file capabilities (Linux)
#   ./install.sh --uninstall         remove larping
#
# PREFIX can also be set through the environment.

set -eu

PREFIX="${PREFIX:-$HOME/.local}"
SETCAP=auto
UNINSTALL=0

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    BOLD=$(printf '\033[1m') RED=$(printf '\033[31m') GREEN=$(printf '\033[32m')
    YELLOW=$(printf '\033[33m') RESET=$(printf '\033[0m')
else
    BOLD='' RED='' GREEN='' YELLOW='' RESET=''
fi

info() { printf '%s==>%s %s\n' "$BOLD" "$RESET" "$*"; }
ok()   { printf '%s ok%s %s\n' "$GREEN" "$RESET" "$*"; }
warn() { printf '%swarning:%s %s\n' "$YELLOW" "$RESET" "$*" >&2; }
die()  { printf '%serror:%s %s\n' "$RED" "$RESET" "$*" >&2; exit 1; }

usage() {
    sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix)      [ $# -ge 2 ] || die "--prefix needs a directory"; PREFIX=$2; shift 2 ;;
        --prefix=*)    PREFIX=${1#--prefix=}; shift ;;
        --no-setcap)   SETCAP=never; shift ;;
        --setcap)      SETCAP=always; shift ;;
        --uninstall)   UNINSTALL=1; shift ;;
        -h|--help)     usage 0 ;;
        *)             warn "unknown option: $1"; usage 1 ;;
    esac
done

OS=$(uname -s)
case "$OS" in
    Linux|Darwin|FreeBSD|OpenBSD|NetBSD) ;;
    *) die "unsupported system: $OS (on Windows use install.ps1)" ;;
esac

BIN_DIR="$PREFIX/bin"
TARGET="$BIN_DIR/larping"

# Nearest existing ancestor of a path (the directory mkdir -p would write into).
existing_ancestor() {
    dir=$1
    while [ ! -e "$dir" ]; do
        dir=$(dirname "$dir")
    done
    printf '%s' "$dir"
}

# Run a command with sudo only when the destination isn't writable by us.
as_needed() {
    if [ -w "$(existing_ancestor "$BIN_DIR")" ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        die "$BIN_DIR is not writable and sudo is not available"
    fi
}

if [ "$UNINSTALL" = 1 ]; then
    if [ -e "$TARGET" ]; then
        as_needed rm -f "$TARGET"
        ok "removed $TARGET"
    else
        info "nothing to remove at $TARGET"
    fi
    exit 0
fi

# --- build -------------------------------------------------------------------

command -v cargo >/dev/null 2>&1 || die "cargo not found. Install Rust first: https://rustup.rs"

SRC_DIR=$(cd "$(dirname "$0")" && pwd)
[ -f "$SRC_DIR/Cargo.toml" ] || die "run this script from the larping source tree"

info "building larping (release)"
cargo build --release --locked --manifest-path "$SRC_DIR/Cargo.toml"
BUILT="$SRC_DIR/target/release/larping"
[ -x "$BUILT" ] || die "build finished but $BUILT is missing"

# --- install -----------------------------------------------------------------

info "installing to $TARGET"
as_needed mkdir -p "$BIN_DIR"
as_needed install -m 0755 "$BUILT" "$TARGET"
ok "installed $TARGET"

# --- privileges (Linux) ------------------------------------------------------

# True when one of our groups may open unprivileged ICMP sockets.
ping_sockets_allowed() {
    range_file=/proc/sys/net/ipv4/ping_group_range
    [ -r "$range_file" ] || return 1
    read -r lo hi < "$range_file"
    for gid in $(id -G); do
        if [ "$gid" -ge "$lo" ] && [ "$gid" -le "$hi" ]; then
            return 0
        fi
    done
    return 1
}

if [ "$OS" = Linux ] && [ "$SETCAP" != never ]; then
    if [ "$SETCAP" = auto ] && ping_sockets_allowed; then
        ok "unprivileged ICMP sockets are allowed for your user, no capability needed"
    elif ! command -v setcap >/dev/null 2>&1; then
        warn "setcap not found (package libcap2-bin / libcap). larping may need root."
        warn "alternatively: sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\""
    else
        info "granting CAP_NET_RAW so larping can run without root"
        if command -v sudo >/dev/null 2>&1 && sudo setcap cap_net_raw+ep "$TARGET"; then
            ok "cap_net_raw set on $TARGET"
        else
            warn "could not set the capability; run: sudo setcap cap_net_raw+ep \"$TARGET\""
        fi
    fi
fi

# --- check -------------------------------------------------------------------

if "$TARGET" -q -c 1 -W 1 127.0.0.1 >/dev/null 2>&1; then
    ok "self-test passed: $("$TARGET" --version)"
else
    warn "self-test failed; try: $TARGET -v 127.0.0.1"
fi

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *)
        warn "$BIN_DIR is not in your PATH. Add this to your shell profile:"
        printf '    export PATH="%s:$PATH"\n' "$BIN_DIR" >&2
        ;;
esac

info "done. Try: larping -c 3 example.com"
