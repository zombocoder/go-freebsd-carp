# Contributing

Thanks for your interest in improving go-freebsd-carp.

## Ground rules

- **No guessed kernel facts.** Every netlink attribute, size and rule
  this package relies on cites the kernel source (`sys/netinet/ip_carp.c`,
  `ip_carp_nl.h`, `sys/netlink/route/iface.c`) for each supported release,
  and is checked live (`scripts/vnet-test.sh`).
- **Change only what was asked.** Never take over an address, replace a
  key, force a state or remove an address that was not named.
- **Secrets never leave.** No secret in output, errors, logs, test
  fixtures or evidence; secrets are read from files or standard input,
  never from arguments.
- **Bounded parsing.** Every length read from the kernel is checked
  before use; parsers are fuzzed.
- **No cgo, no shell, no `os/exec`** in library code (`TestNoExecNoCgo`);
  every exported identifier has a doc comment (`TestAllExportedHaveDocs`).

## Running the tests

```sh
make fmt-check vet test-unit test-race    # test-race: Linux/macOS only
make test-fuzz FUZZTIME=30s
make remote T=test-unit TEST_HOST=<host>  # FreeBSD: adds the read-only netlink test
doas make test-live                       # FreeBSD as root: a disposable VNET jail
```

`test-live` loads carp(4) if needed (and unloads it again), creates a VNET
jail with one end of a new epair(4) and runs the single-node tests inside
it (every value compared with ifconfig(8)), then two VNET jails joined by
another epair for the pair tests (failover, maintenance, events), and
removes the jails and the epairs.
It configures nothing outside the jails. Use test machines only. Where
devd(8) runs, events must be devd-triggered (`CARP_EXPECT_DEVD=1`, the
default then); CI VMs test the poll fallback (`CARP_EXPECT_DEVD=0`).

## Pull requests

Keep changes focused. Update `CHANGELOG.md` and, when you change what is
covered, `FEATURES.md`. CI must be green.
