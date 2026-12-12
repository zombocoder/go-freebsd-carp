package carp

import (
	"context"
	"net"

	"github.com/zombocoder/go-freebsd-carp/internal/abi"
)

// backend is the kernel as the client sees it. The native one speaks
// netlink; tests use an in-memory one with carp(4)'s semantics.
type backend interface {
	// family resolves the carp netlink family; it fails with
	// netlink.ErrNoFamily when carp(4) is not loaded.
	family(ctx context.Context) (uint32, error)
	// groups lists the groups of an interface; none when the interface
	// has no CARP, ErrUnsupported (EOPNOTSUPP) for an unsupported type.
	groups(ctx context.Context, ifIndex uint32) ([]abi.Group, error)
	set(ctx context.Context, r abi.SetRequest) error
	addresses(ctx context.Context) ([]abi.Address, error)
	addAddress(ctx context.Context, a abi.Address) error
	delAddress(ctx context.Context, a abi.Address) error
	interfaces() ([]iface, error)
	close() error
}

type iface struct {
	Index uint32
	Name  string
	Flags net.Flags
}
