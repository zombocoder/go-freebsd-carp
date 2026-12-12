# go-freebsd-carp

[![CI](https://github.com/zombocoder/go-freebsd-carp/actions/workflows/ci.yml/badge.svg)](https://github.com/zombocoder/go-freebsd-carp/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zombocoder/go-freebsd-carp.svg)](https://pkg.go.dev/github.com/zombocoder/go-freebsd-carp)
[![Go Report Card](https://goreportcard.com/badge/github.com/zombocoder/go-freebsd-carp)](https://goreportcard.com/report/github.com/zombocoder/go-freebsd-carp)
[![License](https://img.shields.io/badge/license-BSD--2--Clause-green.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-%3E%3D1.25-00ADD8.svg)](https://golang.org/)

Read and configure FreeBSD [carp(4)](https://man.freebsd.org/carp/4)
groups and their virtual addresses from Go, over the kernel's native
netlink(4) interface. Pure Go, no cgo, no ifconfig(8).

- **Desired state.** `Ensure` creates or updates a group and binds its
  addresses, changing only what differs; running it again changes nothing.
- **Never takes over.** An address that already exists elsewhere (on
  another interface, without the VHID, or with another VHID) is refused,
  because the kernel would silently replace it. Addresses bound to the
  VHID but not in the configuration are reported and left alone.
- **Explicit secrets.** A different key is applied only with
  `AllowSecretChange`; keys are compared by privileged read-back in
  constant time, never printed, marshalled or logged.
- **Never forces state.** No request sets MASTER or BACKUP; the protocol
  decides.
- **Read back and compensate.** Every change is read back. If a step
  fails, addresses this call added (or removed) are restored, and the
  result says per step what was applied, rolled back, or must be fixed by
  hand.

> **Status:** milestone 1 of the [plan](FEATURES.md) is done. Events,
> statistics and demotion follow in milestone 2. VRRPv3 groups (FreeBSD
> 15) are reported, not configured.

## Requirements

- FreeBSD 14.5 or 15.1 (amd64, arm64) with carp(4) loaded
  (`kldload carp`, or `carp_load="YES"`). The library never loads it.
- Reading works for any user (without the key); changes need root (or
  `PRIV_NETINET_CARP` in a jail).
- Go 1.25 or later.

## Installation

```sh
go get github.com/zombocoder/go-freebsd-carp
```

## Quick start

```go
c, err := carp.New()
if err != nil {
	log.Fatal(err)
}
defer c.Close()

caps, _ := c.Available(ctx)
if !caps.CARP {
	log.Fatal(caps.Reason)
}

secret, err := carp.ReadSecretFile("/usr/local/etc/carp/vhid10.key") // mode 0600
if err != nil {
	log.Fatal(err)
}
defer secret.Destroy()

res, err := c.Ensure(ctx, carp.Config{
	Interface: "vlan10",
	VHID:      10,
	AdvSkew:   100,
	Addresses: []netip.Prefix{
		netip.MustParsePrefix("192.0.2.1/24"),
		netip.MustParsePrefix("2001:db8::1/64"),
	},
	Secret: secret,
}, carp.EnsureOptions{})
for _, s := range res.Steps {
	fmt.Println(s.Status, s.Op, s.Address, s.Changes)
}
if err != nil {
	log.Fatal(err) // errors.Is(err, carp.ErrPartialApply) etc.
}

groups, _ := c.List(ctx)
for _, g := range groups {
	fmt.Println(g.Interface, g.Key.VHID, g.State, g.Addresses)
}
```

To remove addresses, name them; removing a group's last addresses
destroys the group and needs `RemoveGroup`:

```go
_, err = c.Remove(ctx, res.Key, carp.RemoveOptions{
	Addresses:   []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8::1/64")},
	RemoveGroup: true,
})
```

## Command-line tool

```sh
carpctl probe
carpctl list [--json]
carpctl status vlan10 10
carpctl configure --file vhid10.json --secret-file vhid10.key           # shows the plan
carpctl configure --file vhid10.json --secret-file vhid10.key --apply   # makes it so
carpctl remove vlan10 10 --address 192.0.2.1/24 --apply
```

`vhid10.json` holds a `Config` (`interface`, `vhid`, `advbase`, `advskew`,
`addresses`, `peer4`, `peer6`); unknown fields are errors. The secret
comes from a 0600 file or `--secret-stdin`, never from an argument.

## How it works

See [docs/architecture.md](docs/architecture.md),
[docs/compatibility.md](docs/compatibility.md) and
[docs/security.md](docs/security.md).

## Development

```sh
make fmt-check vet test-unit test-race
make test-fuzz FUZZTIME=30s
doas make test-live    # FreeBSD test machine: disposable VNET jail
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

BSD 2-Clause; see [LICENSE](LICENSE).
