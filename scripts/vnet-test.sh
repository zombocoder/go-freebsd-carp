#!/bin/sh
# Runs the live tests inside a disposable VNET jail with one end of a new
# epair(4), then removes both. Nothing outside the jail is configured;
# carp(4) is loaded if needed and unloaded again if this script loaded it.
#
# usage (as root): [CARP_TEST_BIN=carp.test] scripts/vnet-test.sh [evidence.json]
set -eu

[ "$(id -u)" = 0 ] || { echo "vnet-test: run as root" >&2; exit 1; }
[ "$(sysctl -n kern.features.vimage 2>/dev/null)" = 1 ] || { echo "vnet-test: kernel without VIMAGE" >&2; exit 1; }

here=$(cd "$(dirname "$0")/.." && pwd)
evidence=${1:-}
name=gocarp$$
work=$(mktemp -d /tmp/gocarp.XXXXXX)
loaded=
ep=

cleanup() {
	jail -r "$name" >/dev/null 2>&1 || true
	[ -n "$ep" ] && ifconfig "$ep" destroy >/dev/null 2>&1 || true
	[ -n "$loaded" ] && kldunload carp >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

if ! kldstat -q -m carp; then
	kldload carp
	loaded=1
fi

# CARP_TEST_BIN: a test binary built beforehand (go test -c), so the
# build need not run as root.
if [ -n "${CARP_TEST_BIN:-}" ]; then
	cp "$CARP_TEST_BIN" "$work/carp.test"
else
	(cd "$here" && go test -c -o "$work/carp.test" .)
fi
chmod 755 "$work" "$work/carp.test"

ep=$(ifconfig epair create)
jail -c name="$name" vnet persist path=/ host.hostname="$name"
ifconfig "$ep" vnet "$name"
jexec "$name" ifconfig lo0 up
jexec "$name" ifconfig "$ep" up

env_vars="CARP_LIVE_VNET=1 CARP_TEST_IF=$ep"
jexec "$name" env $env_vars CARP_EVIDENCE="$work/evidence.json" \
	"$work/carp.test" -test.run '^TestNative' -test.v -test.count=1
jexec -U nobody "$name" env $env_vars \
	"$work/carp.test" -test.run '^TestNativeUnprivileged$' -test.v -test.count=1
if [ -n "$evidence" ]; then
	cp "$work/evidence.json" "$evidence"
fi
