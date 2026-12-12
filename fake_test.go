package carp

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"

	"github.com/zombocoder/go-freebsd-carp/internal/abi"
	"github.com/zombocoder/go-freebsd-carp/internal/netlink"
)

// fakeKernel models carp(4) as ip_carp.c implements it: SET creates or
// updates (advbase 0 keeps, an empty key keeps, advskew always
// overwritten), a group dies with its last address, NEWADDR replaces an
// address that exists on the interface, and the key is reported only to
// privileged callers.
type fakeKernel struct {
	mu          sync.Mutex
	ifs         []iface
	unsupported map[uint32]bool // EOPNOTSUPP interface types
	grp         map[uint32][]abi.Group
	addrs       []abi.Address
	privileged  bool
	loaded      bool

	// Fault injection: return err for the nth call of an op (1-based),
	// optionally still applying the change (lost reply).
	faults map[string]fault
	calls  map[string]int
	sets   []abi.SetRequest
}

type fault struct {
	n     int
	err   error
	apply bool
}

func newFake() *fakeKernel {
	return &fakeKernel{
		ifs: []iface{
			{Index: 1, Name: "em0", Flags: net.FlagUp | net.FlagBroadcast | net.FlagMulticast},
			{Index: 2, Name: "lo0", Flags: net.FlagUp | net.FlagLoopback | net.FlagMulticast},
			{Index: 3, Name: "vlan10", Flags: net.FlagUp | net.FlagBroadcast | net.FlagMulticast},
			{Index: 4, Name: "tun0", Flags: net.FlagUp | net.FlagPointToPoint},
		},
		unsupported: map[uint32]bool{2: true, 4: true},
		grp:         map[uint32][]abi.Group{},
		privileged:  true,
		loaded:      true,
		faults:      map[string]fault{},
		calls:       map[string]int{},
	}
}

func (k *fakeKernel) fail(op string) (error, bool) {
	k.calls[op]++
	f, ok := k.faults[op]
	if ok && f.n == k.calls[op] {
		return f.err, f.apply
	}
	return nil, true
}

func (k *fakeKernel) family(ctx context.Context) (uint32, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.loaded {
		return 0, netlink.ErrNoFamily
	}
	return 1, nil
}

func (k *fakeKernel) groups(ctx context.Context, idx uint32) ([]abi.Group, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.loaded {
		return nil, netlink.ErrNoFamily
	}
	if err, _ := k.fail("groups"); err != nil {
		return nil, err
	}
	if k.unsupported[idx] {
		return nil, &netlink.Error{Errno: syscall.EOPNOTSUPP}
	}
	var out []abi.Group
	for _, g := range k.grp[idx] {
		g.Key = bytes.Clone(g.Key)
		if !k.privileged {
			g.Key, g.KeyReported = nil, false
		}
		out = append(out, g)
	}
	return out, nil
}

func (k *fakeKernel) set(ctx context.Context, r abi.SetRequest) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.privileged {
		return &netlink.Error{Errno: syscall.EPERM}
	}
	if _, err := r.Message(1); err != nil {
		return &netlink.Error{Errno: syscall.EINVAL}
	}
	r.Key = bytes.Clone(r.Key)
	k.sets = append(k.sets, r)
	err, apply := k.fail("set")
	if !apply {
		return err
	}
	gs := k.grp[r.IfIndex]
	i := slices.IndexFunc(gs, func(g abi.Group) bool { return g.VHID == r.VHID })
	if i < 0 {
		gs = append(gs, abi.Group{IfIndex: r.IfIndex, VHID: r.VHID, AdvBase: 1, State: 0, Version: abi.VersionCARP, Key: make([]byte, abi.KeyLen), KeyReported: true, Peer4: DefaultPeer4, Peer6: DefaultPeer6})
		i = len(gs) - 1
	}
	g := &gs[i]
	if r.AdvBase != 0 {
		g.AdvBase = r.AdvBase
	}
	g.AdvSkew = r.AdvSkew
	if len(r.Key) > 0 && r.Key[0] != 0 {
		g.Key = make([]byte, abi.KeyLen)
		copy(g.Key, r.Key)
	}
	if r.Peer4.IsValid() {
		g.Peer4 = r.Peer4
	}
	if r.Peer6.IsValid() {
		g.Peer6 = r.Peer6
	}
	k.grp[r.IfIndex] = gs
	return err
}

func (k *fakeKernel) addresses(ctx context.Context) ([]abi.Address, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err, _ := k.fail("addresses"); err != nil {
		return nil, err
	}
	return slices.Clone(k.addrs), nil
}

func (k *fakeKernel) addAddress(ctx context.Context, a abi.Address) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.privileged {
		return &netlink.Error{Errno: syscall.EPERM}
	}
	err, apply := k.fail("add")
	if !apply {
		return err
	}
	if a.VHID != 0 && !slices.ContainsFunc(k.grp[a.IfIndex], func(g abi.Group) bool { return g.VHID == a.VHID }) {
		return &netlink.Error{Errno: syscall.ENOENT}
	}
	// SIOCAIFADDR: an existing address on the interface is replaced.
	k.addrs = slices.DeleteFunc(k.addrs, func(x abi.Address) bool { return x.IfIndex == a.IfIndex && x.Prefix.Addr() == a.Prefix.Addr() })
	k.addrs = append(k.addrs, a)
	return err
}

func (k *fakeKernel) delAddress(ctx context.Context, a abi.Address) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.privileged {
		return &netlink.Error{Errno: syscall.EPERM}
	}
	err, apply := k.fail("del")
	if !apply {
		return err
	}
	i := slices.IndexFunc(k.addrs, func(x abi.Address) bool { return x.IfIndex == a.IfIndex && x.Prefix.Addr() == a.Prefix.Addr() })
	if i < 0 {
		return &netlink.Error{Errno: syscall.EADDRNOTAVAIL}
	}
	vhid := k.addrs[i].VHID
	k.addrs = slices.Delete(k.addrs, i, i+1)
	if vhid != 0 && !slices.ContainsFunc(k.addrs, func(x abi.Address) bool { return x.IfIndex == a.IfIndex && x.VHID == vhid }) {
		k.grp[a.IfIndex] = slices.DeleteFunc(k.grp[a.IfIndex], func(g abi.Group) bool { return g.VHID == vhid })
	}
	return err
}

func (k *fakeKernel) interfaces() ([]iface, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.ifs), nil
}

// setState changes a group's state, as an advertisement would.
func (k *fakeKernel) setState(idx, vhid uint32, state uint32) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := range k.grp[idx] {
		if k.grp[idx][i].VHID == vhid {
			k.grp[idx][i].State = state
		}
	}
}
func (k *fakeKernel) close() error { return nil }

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func secret(s string) *Secret {
	x, err := NewSecret([]byte(s))
	if err != nil {
		panic(err)
	}
	return x
}
