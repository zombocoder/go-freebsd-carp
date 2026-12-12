# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-12

First release. Supports FreeBSD 14.5 and 15.1 (carp(4) over netlink).

### Added

- Netlink transport in pure Go (`internal/netlink`): bounded message and
  attribute codecs, generic family lookup, request/ack and dump exchanges
  with extended-ack errors.
- carp(4) and interface-address codecs (`internal/abi`) for FreeBSD 14.5
  and 15.1.
- `Client`: `Available`, `List`, `Get`, `Ensure`, `Remove`, with
  read-back of every change, compensation of added or removed addresses,
  and per-step results.
- `Secret`: redacted in every output; read from a 0600 file or a reader.
- `carpctl`: `probe`, `list`, `status`, `configure`, `remove` (dry run by
  default).
- Live tests in a disposable VNET jail (`scripts/vnet-test.sh`), compared
  with ifconfig(8).
- `Watch`: group events from reads triggered by devd(8) CARP
  notifications and a bounded poll; a snapshot after every gap.
- `Settings` and `Stats` (per VNET; counters after the known ones are
  kept in `Unknown`).
- `Demote` / `DemotionHandle`: owned contributions to
  net.inet.carp.demotion, taken back exactly; no reset.
- `EnterMaintenance`: hands the master role to a peer the application has
  confirmed ready, and reports groups still MASTER.
- `carpctl settings`, `stats`, `demotion`, `watch`, `maintenance`.
- Two-node live tests in VNET jails joined by an epair.

[Unreleased]: https://github.com/zombocoder/go-freebsd-carp/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/zombocoder/go-freebsd-carp/releases/tag/v0.1.0
