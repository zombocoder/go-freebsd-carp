#!/bin/sh
# Runs the live tests in disposable VNET jails, then removes them:
#  - one jail holding one end of a new epair(4) (single-node tests);
#  - two jails joined by another epair (pair tests: failover,
#    maintenance, events), driven from the host through jexec(8).
# Nothing outside the jails is configured; carp(4) is loaded if needed and
# unloaded again if this script loaded it.
#
# usage (as root): [CARP_TEST_BIN=carp.test CARPCTL_BIN=carpctl] \
#     scripts/vnet-test.sh [evidence-dir]
set -eu

[ "$(id -u)" = 0 ] || { echo "vnet-test: run as root" >&2; exit 1; }
[ "$(sysctl -n kern.features.vimage 2>/dev/null)" = 1 ] || { echo "vnet-test: kernel without VIMAGE" >&2; exit 1; }

here=$(cd "$(dirname "$0")/.." && pwd)
evidence=${1:-}
id=$$
work=$(mktemp -d /tmp/gocarp.XXXXXX)
loaded=
eps=
jails=

cleanup() {
	for j in $jails; do jail -r "$j" >/dev/null 2>&1 || true; done
	for e in $eps; do ifconfig "$e" destroy >/dev/null 2>&1 || true; done
	[ -n "$loaded" ] && kldunload carp >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

if ! kldstat -q -m carp; then
	kldload carp
	loaded=1
fi

# Events must be devd-triggered where devd runs, unless the caller says
# otherwise (CARP_EXPECT_DEVD=0|1).
if [ -z "${CARP_EXPECT_DEVD:-}" ]; then
	if service devd onestatus >/dev/null 2>&1; then CARP_EXPECT_DEVD=1; else CARP_EXPECT_DEVD=0; fi
fi
export CARP_EXPECT_DEVD
echo "vnet-test: expecting devd notifications: $CARP_EXPECT_DEVD"

# Prebuilt binaries (CARP_TEST_BIN, CARPCTL_BIN) avoid building as root.
if [ -n "${CARP_TEST_BIN:-}" ]; then cp "$CARP_TEST_BIN" "$work/carp.test"; else (cd "$here" && go test -c -o "$work/carp.test" .); fi
if [ -n "${CARPCTL_BIN:-}" ]; then cp "$CARPCTL_BIN" "$work/carpctl"; else (cd "$here" && CGO_ENABLED=0 go build -o "$work/carpctl" ./cmd/carpctl); fi
chmod 755 "$work" "$work/carp.test" "$work/carpctl"

newjail() { # name
	jail -c name="$1" vnet persist path=/ host.hostname="$1"
	jails="$jails $1"
	jexec "$1" ifconfig lo0 up
}

# Single node.
ep=$(ifconfig epair create); eps="$eps $ep"
newjail gocarp$id
ifconfig "$ep" vnet gocarp$id
jexec gocarp$id ifconfig "$ep" up
vars="CARP_LIVE_VNET=1 CARP_TEST_IF=$ep CARP_EXPECT_DEVD=$CARP_EXPECT_DEVD"
jexec gocarp$id env $vars CARP_EVIDENCE="$work/live.json" \
	"$work/carp.test" -test.run '^TestNative' -test.v -test.count=1
jexec -U nobody gocarp$id env $vars \
	"$work/carp.test" -test.run '^TestNativeUnprivileged$' -test.v -test.count=1

# Pair.
pa=$(ifconfig epair create); eps="$eps $pa"
pb=${pa%a}b
newjail gocarpa$id
newjail gocarpb$id
ifconfig "$pa" vnet gocarpa$id
ifconfig "$pb" vnet gocarpb$id
jexec gocarpa$id ifconfig "$pa" up
jexec gocarpb$id ifconfig "$pb" up
env CARP_LIVE_PAIR=1 CARPCTL="$work/carpctl" \
	CARP_PAIR_A=gocarpa$id CARP_PAIR_IF_A="$pa" CARP_PAIR_B=gocarpb$id CARP_PAIR_IF_B="$pb" \
	CARP_PAIR_EVIDENCE="$work/pair.json" TMPDIR="$work" \
	"$work/carp.test" -test.run '^TestNativePair$' -test.v -test.count=1

if [ -n "$evidence" ]; then
	mkdir -p "$evidence"
	cp "$work/live.json" "$work/pair.json" "$evidence/"
fi
