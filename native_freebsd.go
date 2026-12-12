//go:build freebsd

package carp

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"

	"github.com/zombocoder/go-freebsd-carp/internal/abi"
	"github.com/zombocoder/go-freebsd-carp/internal/netlink"
)

// nativeBackend talks to the kernel over two netlink sockets: generic
// (carp) and route (addresses).
type nativeBackend struct {
	gen, route *netlink.Conn
	mu         sync.Mutex
	fam        uint16
}

func newNative() (backend, error) {
	g, err := netlink.Dial(netlink.ProtoGeneric)
	if err != nil {
		return nil, err
	}
	r, err := netlink.Dial(netlink.ProtoRoute)
	if err != nil {
		g.Close()
		return nil, err
	}
	return &nativeBackend{gen: g, route: r}, nil
}

func (b *nativeBackend) family(ctx context.Context) (uint32, error) {
	f, err := netlink.ResolveFamily(ctx, b.gen, abi.CarpFamily)
	if err != nil {
		return 0, err
	}
	b.mu.Lock()
	b.fam = f.ID
	b.mu.Unlock()
	return f.Version, nil
}

// familyID resolves the family once; the ID is dynamic, so it is looked
// up again after the module is reloaded (ENOENT on a stale ID).
func (b *nativeBackend) familyID(ctx context.Context) (uint16, error) {
	b.mu.Lock()
	id := b.fam
	b.mu.Unlock()
	if id != 0 {
		return id, nil
	}
	if _, err := b.family(ctx); err != nil {
		return 0, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.fam, nil
}

func (b *nativeBackend) groups(ctx context.Context, ifIndex uint32) ([]abi.Group, error) {
	id, err := b.familyID(ctx)
	if err != nil {
		return nil, err
	}
	msgs, err := b.gen.Execute(ctx, abi.GetRequest(id, ifIndex, 0))
	switch {
	case errors.Is(err, syscall.ENOENT):
		return nil, nil // no CARP on this interface
	case err != nil:
		return nil, err
	}
	defer netlink.ClearMessages(msgs) // they hold the key
	out := make([]abi.Group, 0, len(msgs))
	for _, m := range msgs {
		g, err := abi.DecodeGroup(m, ifIndex)
		if err != nil {
			for _, o := range out {
				clear(o.Key)
			}
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

func (b *nativeBackend) set(ctx context.Context, r abi.SetRequest) error {
	id, err := b.familyID(ctx)
	if err != nil {
		return err
	}
	m, err := r.Message(id)
	if err != nil {
		return err
	}
	defer clear(m.Data) // holds the key
	_, err = b.gen.Execute(ctx, m)
	return err
}

func (b *nativeBackend) addresses(ctx context.Context) ([]abi.Address, error) {
	msgs, err := b.route.Execute(ctx, abi.DumpAddrsRequest())
	if err != nil {
		return nil, err
	}
	var out []abi.Address
	for _, m := range msgs {
		if m.Header.Type != abi.RTMNewAddr {
			continue
		}
		a, ok, err := abi.DecodeAddr(m)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, a)
		}
	}
	return out, nil
}

func (b *nativeBackend) addAddress(ctx context.Context, a abi.Address) error {
	m, err := abi.AddrRequest(true, a)
	if err != nil {
		return err
	}
	_, err = b.route.Execute(ctx, m)
	return err
}

func (b *nativeBackend) delAddress(ctx context.Context, a abi.Address) error {
	m, err := abi.AddrRequest(false, a)
	if err != nil {
		return err
	}
	_, err = b.route.Execute(ctx, m)
	return err
}

func (b *nativeBackend) interfaces() ([]iface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]iface, 0, len(ifs))
	for _, i := range ifs {
		out = append(out, iface{Index: uint32(i.Index), Name: i.Name, Flags: i.Flags})
	}
	return out, nil
}

func (b *nativeBackend) close() error {
	return errors.Join(b.gen.Close(), b.route.Close())
}
