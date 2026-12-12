# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
