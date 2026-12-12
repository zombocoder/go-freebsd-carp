package carp

import (
	"fmt"
	"net"
	"net/netip"
)

// MaxAddresses bounds the addresses of one configuration.
const MaxAddresses = 64

// normalized is a validated configuration with defaults applied.
type normalized struct {
	cfg     Config
	advBase uint8
	peer4   netip.Addr
	peer6   netip.Addr
}

// validate checks a configuration against carp(4)'s bounds and the
// interface it names. It never reads the kernel's groups.
func validate(cfg Config, ifc iface) (normalized, error) {
	n := normalized{cfg: cfg, advBase: cfg.AdvBase, peer4: cfg.Peer4, peer6: cfg.Peer6}
	bad := func(f string, a ...any) (normalized, error) {
		return normalized{}, fmt.Errorf("%w: "+f, append([]any{ErrInvalid}, a...)...)
	}
	if ifc.Flags&net.FlagMulticast == 0 {
		return bad("interface %s does not support multicast; carp(4) needs it", ifc.Name)
	}
	if cfg.VHID == 0 {
		return bad("vhid must be 1..255")
	}
	if n.advBase == 0 {
		n.advBase = 1
	}
	if cfg.AdvSkew > 254 {
		return bad("advskew %d: must be 0..254", cfg.AdvSkew)
	}
	if len(cfg.Addresses) == 0 {
		return bad("at least one address is required: carp(4) removes a group with its last address and cannot delete an empty one")
	}
	if len(cfg.Addresses) > MaxAddresses {
		return bad("%d addresses; at most %d", len(cfg.Addresses), MaxAddresses)
	}
	seen := map[netip.Addr]bool{}
	for _, p := range cfg.Addresses {
		if err := checkVIP(p); err != nil {
			return normalized{}, err
		}
		if seen[p.Addr()] {
			return bad("address %v listed twice", p.Addr())
		}
		seen[p.Addr()] = true
	}
	switch {
	case !n.peer4.IsValid():
		n.peer4 = DefaultPeer4
	case !n.peer4.Is4() || n.peer4.IsUnspecified():
		return bad("peer4 %v must be an IPv4 address", cfg.Peer4)
	}
	switch {
	case !n.peer6.IsValid():
		n.peer6 = DefaultPeer6
	case !n.peer6.Is6() || n.peer6.Is4In6() || n.peer6.IsUnspecified() || n.peer6.Zone() != "" || n.peer6.IsLinkLocalUnicast():
		return bad("peer6 %v must be a global or multicast IPv6 address", cfg.Peer6)
	}
	return n, nil
}

// checkVIP accepts unicast IPv4 and IPv6 prefixes usable as shared
// addresses. Host bits are kept: the address is the VIP, the length its
// subnet.
func checkVIP(p netip.Prefix) error {
	a := p.Addr()
	switch {
	case !p.IsValid():
		return fmt.Errorf("%w: address %v is not a prefix", ErrInvalid, p)
	case p.Bits() == 0:
		return fmt.Errorf("%w: address %v has no subnet length", ErrInvalid, p)
	case a.Zone() != "" || a.Is4In6():
		return fmt.Errorf("%w: address %v: zones and IPv4-mapped addresses are not supported", ErrInvalid, p)
	case a.IsUnspecified() || a.IsLoopback() || a.IsMulticast():
		return fmt.Errorf("%w: address %v cannot be a CARP address", ErrInvalid, p)
	case a.Is6() && a.IsLinkLocalUnicast():
		return fmt.Errorf("%w: address %v: link-local CARP addresses are not supported", ErrInvalid, p)
	case a.Is4() && p.Bits() < 32 && a == p.Masked().Addr():
		return fmt.Errorf("%w: address %v is the network address of its subnet", ErrInvalid, p)
	}
	return nil
}
