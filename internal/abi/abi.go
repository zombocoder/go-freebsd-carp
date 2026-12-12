// Package abi encodes and decodes the netlink messages of carp(4) and of
// interface addresses, as defined by sys/netinet/ip_carp_nl.h and
// sys/netlink/route/ifaddrs.h (FreeBSD 14.5 and 15.1; 15 adds the
// version and VRRP attributes). It is pure Go and tested on any OS.
package abi

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/zombocoder/go-freebsd-carp/internal/netlink"
)

// carp(4) generic netlink family.
const (
	CarpFamily = "carp"

	CarpCmdGet = 1
	CarpCmdSet = 2

	carpVHID         = 1  // u32
	carpState        = 2  // u32
	carpAdvBase      = 3  // s32
	carpAdvSkew      = 4  // s32
	carpKey          = 5  // bytes, at most KeyLen
	carpIfIndex      = 6  // u32
	carpAddr         = 7  // in_addr: unicast peer
	carpAddr6        = 8  // in6_addr: unicast peer
	carpIfName       = 9  // string
	carpVersion      = 10 // u8, 15.0+
	carpVRRPPriority = 11 // u8, 15.0+
	carpVRRPInterval = 12 // u16 centiseconds, 15.0+

	KeyLen   = 20  // CARP_KEY_LEN
	MaxVHID  = 255 // CARP_MAXVHID
	MaxSkew  = 254 // advskew < 255
	MaxBase  = 255
	MinBase  = 1 // CARP_DFLTINTV
	MaxState = 2 // INIT, BACKUP, MASTER

	VersionCARP   = 2 // CARP_VERSION_CARP
	VersionVRRPv3 = 3 // CARP_VERSION_VRRPv3
)

// rtnetlink addresses.
const (
	RTMNewAddr = 20
	RTMDelAddr = 21
	RTMGetAddr = 22

	ifaAddress   = 1
	ifaLocal     = 2
	ifaCacheInfo = 6 // struct ifa_cacheinfo: pltime, vltime, cstamp, tstamp (u32)
	ifaFreeBSD   = 11
	ifafVHID     = 1
	ifaddrmsgSz  = 8

	afInet  = 2  // AF_INET
	afInet6 = 28 // AF_INET6

	infiniteLifetime = 0xffffffff // ND6_INFINITE_LIFETIME
)

// Group is a carp(4) softc as GET reports it. Key holds the kernel's key
// only when the caller is privileged; the caller must zero it after use.
type Group struct {
	IfIndex      uint32
	VHID         uint32
	State        uint32
	Version      uint8 // 0 when the kernel does not report it (14.x): CARP
	AdvBase      int32
	AdvSkew      int32
	Peer4        netip.Addr
	Peer6        netip.Addr
	Key          []byte
	KeyReported  bool
	VRRPPriority uint8
	VRRPInterval uint16
}

// GetRequest asks for the groups of an interface (vhid 0: all).
func GetRequest(family uint16, ifIndex, vhid uint32) netlink.Message {
	b := netlink.NewBuilder(netlink.GenlHeader(CarpCmdGet, 0))
	b.AddUint32(carpIfIndex, ifIndex)
	if vhid != 0 {
		b.AddUint32(carpVHID, vhid)
	}
	d, _ := b.Bytes()
	return netlink.Message{Header: netlink.Header{Type: family, Flags: netlink.FlagDump}, Data: d}
}

// SetRequest is a CARP_NL_CMD_SET for a CARP (not VRRP) group. The kernel
// overwrites advskew, keeps advbase when 0, keeps the key when Key is
// empty, and keeps the peers when unspecified. State is never sent: a
// non-zero state forces a transition.
type SetRequest struct {
	IfIndex uint32
	VHID    uint32
	AdvBase int32
	AdvSkew int32
	Key     []byte // 1..KeyLen bytes, first byte non-zero; nil keeps the key
	Peer4   netip.Addr
	Peer6   netip.Addr
}

// Message encodes the request. The version attribute is not sent, so the
// same message works on 14.x (CARP is the default).
func (r SetRequest) Message(family uint16) (netlink.Message, error) {
	if r.VHID < 1 || r.VHID > MaxVHID || r.AdvBase < MinBase || r.AdvBase > MaxBase || r.AdvSkew < 0 || r.AdvSkew > MaxSkew {
		return netlink.Message{}, fmt.Errorf("abi: carp set: vhid %d advbase %d advskew %d out of range", r.VHID, r.AdvBase, r.AdvSkew)
	}
	if r.Key != nil && (len(r.Key) == 0 || len(r.Key) > KeyLen || r.Key[0] == 0) {
		return netlink.Message{}, fmt.Errorf("abi: carp key must be 1..%d bytes and not start with NUL", KeyLen)
	}
	b := netlink.NewBuilder(netlink.GenlHeader(CarpCmdSet, 0))
	b.AddUint32(carpIfIndex, r.IfIndex)
	b.AddUint32(carpVHID, r.VHID)
	b.AddUint32(carpAdvBase, uint32(r.AdvBase))
	b.AddUint32(carpAdvSkew, uint32(r.AdvSkew))
	if r.Key != nil {
		var k [KeyLen]byte // the kernel copies KeyLen bytes; pad with NUL
		copy(k[:], r.Key)
		b.Add(carpKey, k[:])
		clear(k[:])
	}
	if r.Peer4.Is4() {
		a := r.Peer4.As4()
		b.Add(carpAddr, a[:])
	}
	if r.Peer6.Is6() {
		a := r.Peer6.As16()
		b.Add(carpAddr6, a[:])
	}
	d, err := b.Bytes()
	if err != nil {
		return netlink.Message{}, err
	}
	return netlink.Message{Header: netlink.Header{Type: family}, Data: d}, nil
}

// DecodeGroup decodes one GET reply.
func DecodeGroup(m netlink.Message, ifIndex uint32) (Group, error) {
	g := Group{IfIndex: ifIndex}
	if len(m.Data) < netlink.GenlHeaderLen {
		return g, fmt.Errorf("%w: short carp reply", netlink.ErrMalformed)
	}
	attrs, err := netlink.ParseAttrs(m.Data[netlink.GenlHeaderLen:])
	if err != nil {
		return g, err
	}
	seen := map[uint16]bool{}
	for _, a := range attrs {
		if seen[a.Type] {
			return g, fmt.Errorf("%w: carp attribute %d repeated", netlink.ErrMalformed, a.Type)
		}
		seen[a.Type] = true
		switch a.Type {
		case carpVHID:
			g.VHID, err = a.Uint32()
		case carpState:
			g.State, err = a.Uint32()
		case carpVersion:
			g.Version, err = a.Uint8()
		case carpAdvBase:
			g.AdvBase, err = a.Int32()
		case carpAdvSkew:
			g.AdvSkew, err = a.Int32()
		case carpAddr:
			g.Peer4, err = addr(a, 4)
		case carpAddr6:
			g.Peer6, err = addr(a, 16)
		case carpKey:
			if len(a.Data) > KeyLen {
				return g, fmt.Errorf("%w: carp key of %d bytes", netlink.ErrMalformed, len(a.Data))
			}
			g.Key = append(make([]byte, 0, KeyLen), a.Data...)
			g.KeyReported = true
		case carpVRRPPriority:
			g.VRRPPriority, err = a.Uint8()
		case carpVRRPInterval:
			g.VRRPInterval, err = a.Uint16()
		}
		if err != nil {
			return g, err
		}
	}
	if g.VHID < 1 || g.VHID > MaxVHID {
		return g, fmt.Errorf("%w: carp vhid %d", netlink.ErrMalformed, g.VHID)
	}
	return g, nil
}

func addr(a netlink.Attr, n int) (netip.Addr, error) {
	if len(a.Data) != n {
		return netip.Addr{}, fmt.Errorf("%w: address attribute of %d bytes", netlink.ErrMalformed, len(a.Data))
	}
	v, _ := netip.AddrFromSlice(a.Data)
	return v, nil
}

// Address is an interface address with its CARP vhid (0: none).
type Address struct {
	IfIndex uint32
	Prefix  netip.Prefix // host bits kept
	VHID    uint32
}

// DumpAddrsRequest asks for every interface address.
func DumpAddrsRequest() netlink.Message {
	return netlink.Message{Header: netlink.Header{Type: RTMGetAddr, Flags: netlink.FlagDump}, Data: make([]byte, ifaddrmsgSz)}
}

// AddrRequest encodes RTM_NEWADDR (add) or RTM_DELADDR. FreeBSD treats a
// new address that exists as a replacement (SIOCAIFADDR), so callers
// must check first.
func AddrRequest(add bool, a Address) (netlink.Message, error) {
	p := a.Prefix
	if !p.IsValid() || a.IfIndex == 0 {
		return netlink.Message{}, fmt.Errorf("abi: address %v on index %d", p, a.IfIndex)
	}
	hdr := make([]byte, ifaddrmsgSz)
	ip := p.Addr()
	if ip.Is4() {
		hdr[0] = afInet
	} else {
		hdr[0] = afInet6
	}
	hdr[1] = uint8(p.Bits())
	binary.NativeEndian.PutUint32(hdr[4:], a.IfIndex)
	b := netlink.NewBuilder(hdr)
	b.Add(ifaLocal, ip.AsSlice())
	if add && ip.Is6() {
		// Without lifetimes the kernel gives an IPv6 address a valid
		// lifetime of 0 and expires it within a second (iface.c
		// handle_newaddr_inet6); ifconfig(8) sends infinite ones.
		var ci [16]byte
		binary.NativeEndian.PutUint32(ci[0:], infiniteLifetime)
		binary.NativeEndian.PutUint32(ci[4:], infiniteLifetime)
		b.Add(ifaCacheInfo, ci[:])
	}
	if add {
		b.Begin(ifaFreeBSD)
		if a.VHID != 0 {
			b.AddUint32(ifafVHID, a.VHID)
		}
		b.End()
	}
	d, err := b.Bytes()
	if err != nil {
		return netlink.Message{}, err
	}
	t := uint16(RTMDelAddr)
	if add {
		t = RTMNewAddr
	}
	return netlink.Message{Header: netlink.Header{Type: t}, Data: d}, nil
}

// DecodeAddr decodes one RTM_NEWADDR dump entry. ok is false for an
// entry that is not IPv4 or IPv6.
func DecodeAddr(m netlink.Message) (a Address, ok bool, err error) {
	if len(m.Data) < ifaddrmsgSz {
		return a, false, fmt.Errorf("%w: short ifaddrmsg", netlink.ErrMalformed)
	}
	fam, plen := m.Data[0], int(m.Data[1])
	a.IfIndex = binary.NativeEndian.Uint32(m.Data[4:])
	var size int
	switch fam {
	case afInet:
		size = 4
	case afInet6:
		size = 16
	default:
		return a, false, nil
	}
	if plen > size*8 {
		return a, false, fmt.Errorf("%w: prefix length %d", netlink.ErrMalformed, plen)
	}
	attrs, err := netlink.ParseAttrs(m.Data[ifaddrmsgSz:])
	if err != nil {
		return a, false, err
	}
	// The interface's own address: IFA_LOCAL for IPv4 (and p2p), else
	// IFA_ADDRESS (dump_iface_addr).
	at, found := netlink.Find(attrs, ifaLocal)
	if !found {
		at, found = netlink.Find(attrs, ifaAddress)
	}
	if !found {
		return a, false, fmt.Errorf("%w: address entry without an address", netlink.ErrMalformed)
	}
	ip, err := addr(at, size)
	if err != nil {
		return a, false, err
	}
	a.Prefix = netip.PrefixFrom(ip, plen)
	if fb, ok := netlink.Find(attrs, ifaFreeBSD); ok {
		inner, err := netlink.ParseAttrs(fb.Data)
		if err != nil {
			return a, false, err
		}
		if v, ok := netlink.Find(inner, ifafVHID); ok {
			if a.VHID, err = v.Uint32(); err != nil {
				return a, false, err
			}
			if a.VHID > MaxVHID {
				return a, false, fmt.Errorf("%w: address vhid %d", netlink.ErrMalformed, a.VHID)
			}
		}
	}
	return a, true, nil
}
