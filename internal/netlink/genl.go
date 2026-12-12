package netlink

import (
	"context"
	"errors"
	"fmt"
	"syscall"
)

// Generic netlink constants from sys/netlink/netlink_generic.h.
const (
	GenlIDCtrl         = 16 // GENL_ID_CTRL
	genlCmdGetFamily   = 3  // CTRL_CMD_GETFAMILY
	genlAttrFamilyID   = 1  // CTRL_ATTR_FAMILY_ID, u16
	genlAttrFamilyName = 2  // CTRL_ATTR_FAMILY_NAME, string
	genlAttrVersion    = 3  // CTRL_ATTR_VERSION, u32
	genlNameMax        = 16 // GENL_NAMSIZ, including NUL
	GenlHeaderLen      = 4  // sizeof(struct genlmsghdr)
)

// GenlHeader returns a genlmsghdr for cmd.
func GenlHeader(cmd, version uint8) []byte { return []byte{cmd, version, 0, 0} }

// ErrNoFamily: the kernel has no generic netlink family of that name (for
// carp, the module is not loaded).
var ErrNoFamily = errors.New("netlink: no such generic family")

// Family is a resolved generic netlink family.
type Family struct {
	ID      uint16
	Version uint32
}

// Executor sends one request and returns its replies; *Conn implements
// it on FreeBSD.
type Executor interface {
	Execute(ctx context.Context, m Message) ([]Message, error)
}

// ResolveFamily looks up a generic netlink family by name.
func ResolveFamily(ctx context.Context, c Executor, name string) (Family, error) {
	if len(name) == 0 || len(name) >= genlNameMax {
		return Family{}, fmt.Errorf("netlink: family name %q", name)
	}
	b := NewBuilder(GenlHeader(genlCmdGetFamily, 1))
	b.AddString(genlAttrFamilyName, name)
	data, err := b.Bytes()
	if err != nil {
		return Family{}, err
	}
	replies, err := c.Execute(ctx, Message{Header: Header{Type: GenlIDCtrl, Flags: FlagRequest}, Data: data})
	if errors.Is(err, syscall.ENOENT) {
		return Family{}, fmt.Errorf("%w %q", ErrNoFamily, name)
	}
	if err != nil {
		return Family{}, err
	}
	for _, m := range replies {
		if len(m.Data) < GenlHeaderLen {
			return Family{}, fmt.Errorf("%w: short generic reply", ErrMalformed)
		}
		attrs, err := ParseAttrs(m.Data[GenlHeaderLen:])
		if err != nil {
			return Family{}, err
		}
		n, ok := Find(attrs, genlAttrFamilyName)
		if !ok || n.String() != name {
			continue
		}
		id, ok := Find(attrs, genlAttrFamilyID)
		if !ok {
			return Family{}, fmt.Errorf("%w: family %q without an id", ErrMalformed, name)
		}
		f := Family{}
		if f.ID, err = id.Uint16(); err != nil {
			return Family{}, err
		}
		if v, ok := Find(attrs, genlAttrVersion); ok {
			if f.Version, err = v.Uint32(); err != nil {
				return Family{}, err
			}
		}
		if f.ID < GenlIDCtrl {
			return Family{}, fmt.Errorf("%w: family id %d", ErrMalformed, f.ID)
		}
		return f, nil
	}
	return Family{}, fmt.Errorf("%w %q", ErrNoFamily, name)
}
