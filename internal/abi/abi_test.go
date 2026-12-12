package abi

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/zombocoder/go-freebsd-carp/internal/netlink"
)

func reply(build func(b *netlink.Builder)) netlink.Message {
	b := netlink.NewBuilder(netlink.GenlHeader(CarpCmdGet, 0))
	build(b)
	d, _ := b.Bytes()
	return netlink.Message{Data: d}
}

func TestSetRequest(t *testing.T) {
	r := SetRequest{IfIndex: 3, VHID: 7, AdvBase: 1, AdvSkew: 100, Key: []byte("pw"), Peer4: netip.MustParseAddr("192.0.2.2")}
	m, err := r.Message(40)
	if err != nil || m.Header.Type != 40 {
		t.Fatal(err)
	}
	if m.Data[0] != CarpCmdSet {
		t.Error("cmd")
	}
	attrs, err := netlink.ParseAttrs(m.Data[netlink.GenlHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	want := map[uint16]int{carpIfIndex: 4, carpVHID: 4, carpAdvBase: 4, carpAdvSkew: 4, carpKey: KeyLen, carpAddr: 4}
	if len(attrs) != len(want) {
		t.Fatalf("%d attributes", len(attrs))
	}
	for _, a := range attrs {
		if want[a.Type] != len(a.Data) {
			t.Errorf("attribute %d: %d bytes", a.Type, len(a.Data))
		}
	}
	k, _ := netlink.Find(attrs, carpKey)
	if string(k.Data[:2]) != "pw" || k.Data[2] != 0 {
		t.Error("key padding")
	}
	for _, bad := range []SetRequest{
		{VHID: 0, AdvBase: 1}, {VHID: 256, AdvBase: 1}, {VHID: 1, AdvBase: 0}, {VHID: 1, AdvBase: 256},
		{VHID: 1, AdvBase: 1, AdvSkew: 255}, {VHID: 1, AdvBase: 1, Key: []byte{}},
		{VHID: 1, AdvBase: 1, Key: []byte{0, 1}}, {VHID: 1, AdvBase: 1, Key: make([]byte, 21)},
	} {
		if _, err := bad.Message(40); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestDecodeGroup(t *testing.T) {
	m := reply(func(b *netlink.Builder) {
		b.AddUint32(carpVHID, 5)
		b.AddUint32(carpState, 2)
		b.AddUint32(carpAdvBase, 1)
		b.AddUint32(carpAdvSkew, 50)
		b.Add(carpKey, append([]byte("abc"), make([]byte, 17)...))
		b.Add(carpAddr, []byte{224, 0, 0, 18})
		b.AddUint8(carpVersion, VersionCARP)
		b.AddUint16(99, 1) // unknown attributes are ignored
	})
	g, err := DecodeGroup(m, 4)
	if err != nil {
		t.Fatal(err)
	}
	if g.VHID != 5 || g.State != 2 || g.AdvSkew != 50 || !g.KeyReported || string(g.Key[:3]) != "abc" || g.Peer4.String() != "224.0.0.18" || g.Version != 2 || g.IfIndex != 4 {
		t.Errorf("%+v", g)
	}
	for name, m := range map[string]netlink.Message{
		"no vhid":    reply(func(b *netlink.Builder) { b.AddUint32(carpState, 1) }),
		"vhid 256":   reply(func(b *netlink.Builder) { b.AddUint32(carpVHID, 256) }),
		"long key":   reply(func(b *netlink.Builder) { b.AddUint32(carpVHID, 1); b.Add(carpKey, make([]byte, 21)) }),
		"short addr": reply(func(b *netlink.Builder) { b.AddUint32(carpVHID, 1); b.Add(carpAddr, []byte{1}) }),
		"repeated":   reply(func(b *netlink.Builder) { b.AddUint32(carpVHID, 1); b.AddUint32(carpVHID, 2) }),
		"short":      {Data: []byte{1}},
	} {
		if _, err := DecodeGroup(m, 1); !errors.Is(err, netlink.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func addrMsg(fam, plen byte, idx uint32, build func(b *netlink.Builder)) netlink.Message {
	h := make([]byte, ifaddrmsgSz)
	h[0], h[1] = fam, plen
	binary.NativeEndian.PutUint32(h[4:], idx)
	b := netlink.NewBuilder(h)
	build(b)
	d, _ := b.Bytes()
	return netlink.Message{Header: netlink.Header{Type: RTMNewAddr}, Data: d}
}

func TestAddresses(t *testing.T) {
	a := Address{IfIndex: 2, Prefix: netip.MustParsePrefix("192.0.2.10/24"), VHID: 9}
	m, err := AddrRequest(true, a)
	if err != nil || m.Header.Type != RTMNewAddr {
		t.Fatal(err)
	}
	// The request decodes as the kernel's dump would report it.
	got, ok, err := DecodeAddr(m)
	if err != nil || !ok || got != a {
		t.Fatalf("%v %v %+v", err, ok, got)
	}
	d, err := AddrRequest(false, a)
	if err != nil || d.Header.Type != RTMDelAddr {
		t.Fatal(err)
	}
	if got, _, _ := DecodeAddr(d); got.VHID != 0 {
		t.Error("delete carries a vhid")
	}
	m6, err := AddrRequest(true, Address{IfIndex: 2, Prefix: netip.MustParsePrefix("2001:db8::5/64"), VHID: 9})
	if err != nil {
		t.Fatal(err)
	}
	attrs, _ := netlink.ParseAttrs(m6.Data[ifaddrmsgSz:])
	ci, ok := netlink.Find(attrs, ifaCacheInfo)
	if !ok || len(ci.Data) != 16 || binary.NativeEndian.Uint32(ci.Data) != infiniteLifetime || binary.NativeEndian.Uint32(ci.Data[4:]) != infiniteLifetime {
		t.Error("IPv6 address without infinite lifetimes")
	}
	attrs, _ = netlink.ParseAttrs(m.Data[ifaddrmsgSz:])
	if _, ok := netlink.Find(attrs, ifaCacheInfo); ok {
		t.Error("IPv4 address with lifetimes")
	}
	v6 := addrMsg(afInet6, 64, 3, func(b *netlink.Builder) {
		b.Add(ifaAddress, netip.MustParseAddr("2001:db8::1").AsSlice())
	})
	if got, ok, err := DecodeAddr(v6); err != nil || !ok || got.Prefix.String() != "2001:db8::1/64" || got.VHID != 0 {
		t.Fatal(err, got)
	}
	if _, ok, err := DecodeAddr(addrMsg(18, 0, 1, func(*netlink.Builder) {})); ok || err != nil {
		t.Error("AF_LINK entry")
	}
	for name, m := range map[string]netlink.Message{
		"plen":    addrMsg(afInet, 33, 1, func(b *netlink.Builder) { b.Add(ifaLocal, []byte{1, 2, 3, 4}) }),
		"no addr": addrMsg(afInet, 24, 1, func(*netlink.Builder) {}),
		"size":    addrMsg(afInet, 24, 1, func(b *netlink.Builder) { b.Add(ifaLocal, []byte{1, 2, 3}) }),
		"vhid": addrMsg(afInet, 24, 1, func(b *netlink.Builder) {
			b.Add(ifaLocal, []byte{1, 2, 3, 4})
			b.Begin(ifaFreeBSD)
			b.AddUint32(ifafVHID, 300)
			b.End()
		}),
	} {
		if _, _, err := DecodeAddr(m); !errors.Is(err, netlink.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	m, _ := AddrRequest(true, Address{IfIndex: 1, Prefix: netip.MustParsePrefix("192.0.2.1/24"), VHID: 1})
	f.Add(m.Data)
	f.Add(reply(func(b *netlink.Builder) { b.AddUint32(carpVHID, 1) }).Data)
	f.Fuzz(func(t *testing.T, b []byte) {
		msg := netlink.Message{Data: b}
		DecodeGroup(msg, 1)
		if a, ok, err := DecodeAddr(msg); err == nil && ok {
			if !a.Prefix.IsValid() || a.VHID > MaxVHID {
				t.Fatalf("accepted %+v", a)
			}
		}
	})
}
