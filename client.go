package carp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/zombocoder/go-freebsd-carp/internal/abi"
	"github.com/zombocoder/go-freebsd-carp/internal/netlink"
	"github.com/zombocoder/go-freebsd-sysctl"
)

// Client reads and changes CARP groups on the local system (its VNET).
// It is safe for concurrent use; changes made through one Client are
// serialized, but other processes may change the system at any time.
type Client struct {
	b    backend
	sys  *sysctl.Client
	mu   sync.Mutex // serializes changes
	once sync.Once
	now  func() time.Time

	demoMu  sync.Mutex
	handles map[*DemotionHandle]struct{}

	// dialDevd connects to devd(8)'s event socket (replaced in tests).
	dialDevd func(ctx context.Context, path string) (io.ReadCloser, error)

	closeMu sync.RWMutex
	closed  bool
}

// New opens netlink sockets. It changes nothing and loads no module; it
// fails with ErrUnsupported off FreeBSD or without netlink(4).
func New() (*Client, error) {
	b, err := newNative()
	if err != nil {
		return nil, opErr("open", "", err)
	}
	s, err := sysctl.New()
	if err != nil {
		b.close()
		return nil, opErr("open", "sysctl", err)
	}
	c := newWithBackend(b)
	c.sys = s
	return c, nil
}

func newWithBackend(b backend) *Client {
	return &Client{b: b, now: time.Now, handles: map[*DemotionHandle]struct{}{}, dialDevd: dialDevd}
}

// Close releases the sockets; it is safe to call more than once. It does
// not release demotion handles: their contributions stay in the kernel.
func (c *Client) Close() error {
	var err error
	c.once.Do(func() {
		c.closeMu.Lock()
		c.closed = true
		c.closeMu.Unlock()
		err = c.b.close()
		if c.sys != nil {
			err = errors.Join(err, c.sys.Close())
		}
	})
	return err
}

func (c *Client) use() (func(), error) {
	c.closeMu.RLock()
	if c.closed {
		c.closeMu.RUnlock()
		return nil, ErrClosed
	}
	return c.closeMu.RUnlock, nil
}

// Available reports whether netlink and carp(4) are present. It loads
// nothing: when carp(4) is not loaded CARP is false and Reason says so.
func (c *Client) Available(ctx context.Context) (Capabilities, error) {
	done, err := c.use()
	if err != nil {
		return Capabilities{}, err
	}
	defer done()
	caps := Capabilities{Netlink: true}
	v, err := c.b.family(ctx)
	switch {
	case errors.Is(err, netlink.ErrNoFamily):
		caps.Reason = "carp(4) is not loaded (kldload carp, or carp_load=\"YES\" in loader.conf)"
		return caps, nil
	case err != nil:
		return caps, opErr("probe", "", err)
	}
	caps.CARP, caps.FamilyVersion = true, v
	return caps, nil
}

// List returns every group on every interface, ordered by interface
// name and VHID.
func (c *Client) List(ctx context.Context) ([]Status, error) {
	done, err := c.use()
	if err != nil {
		return nil, err
	}
	defer done()
	ifs, err := c.b.interfaces()
	if err != nil {
		return nil, opErr("list", "interfaces", err)
	}
	addrs, err := c.b.addresses(ctx)
	if err != nil {
		return nil, opErr("list", "addresses", err)
	}
	now := c.now()
	out := []Status{}
	for _, ifc := range ifs {
		gs, err := c.groupsOf(ctx, ifc)
		if err != nil {
			return nil, opErr("list", ifc.Name, err)
		}
		for _, g := range gs {
			s, err := statusOf(g, ifc, addrs, now)
			if err != nil {
				return nil, opErr("list", ifc.Name, err)
			}
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Interface != out[j].Interface {
			return out[i].Interface < out[j].Interface
		}
		return out[i].Key.VHID < out[j].Key.VHID
	})
	return out, nil
}

// groupsOf lists an interface's groups; interfaces carp(4) does not
// support, or that vanished, have none.
func (c *Client) groupsOf(ctx context.Context, ifc iface) ([]abi.Group, error) {
	gs, err := c.b.groups(ctx, ifc.Index)
	if s := mapCause(err); s == ErrUnsupported && !errors.Is(err, netlink.ErrNoFamily) || s == ErrNotFound {
		return nil, nil
	}
	return gs, err
}

// Get returns one group.
func (c *Client) Get(ctx context.Context, key GroupKey) (Status, error) {
	done, err := c.use()
	if err != nil {
		return Status{}, err
	}
	defer done()
	ifc, err := c.ifaceByIndex(key.InterfaceIndex)
	if err != nil {
		return Status{}, opErr("get", key.String(), err)
	}
	return c.get(ctx, ifc, key.VHID)
}

func (c *Client) get(ctx context.Context, ifc iface, vhid uint8) (Status, error) {
	res := fmt.Sprintf("%s vhid %d", ifc.Name, vhid)
	gs, err := c.groupsOf(ctx, ifc)
	if err != nil {
		return Status{}, opErr("get", res, err)
	}
	defer zeroKeys(gs)
	for _, g := range gs {
		if g.VHID == uint32(vhid) {
			addrs, err := c.b.addresses(ctx)
			if err != nil {
				return Status{}, opErr("get", res, err)
			}
			s, err := statusOf(g, ifc, addrs, c.now())
			return s, opErr("get", res, err)
		}
	}
	return Status{}, opErr("get", res, ErrNotFound)
}

// KeyOf returns the key of a group from its interface name.
func (c *Client) KeyOf(name string, vhid uint8) (GroupKey, error) {
	ifc, err := c.ifaceByName(name)
	if err != nil {
		return GroupKey{}, opErr("lookup", name, err)
	}
	return GroupKey{InterfaceIndex: ifc.Index, VHID: vhid}, nil
}

func (c *Client) ifaceByName(name string) (iface, error) {
	ifs, err := c.b.interfaces()
	if err != nil {
		return iface{}, err
	}
	for _, i := range ifs {
		if i.Name == name {
			return i, nil
		}
	}
	return iface{}, fmt.Errorf("%w: interface %q", ErrNotFound, name)
}

func (c *Client) ifaceByIndex(idx uint32) (iface, error) {
	ifs, err := c.b.interfaces()
	if err != nil {
		return iface{}, err
	}
	for _, i := range ifs {
		if i.Index == idx {
			return i, nil
		}
	}
	return iface{}, fmt.Errorf("%w: interface index %d", ErrNotFound, idx)
}

func zeroKeys(gs []abi.Group) {
	for i := range gs {
		clear(gs[i].Key)
	}
}

// statusOf builds a Status and clears the group's key.
func statusOf(g abi.Group, ifc iface, addrs []abi.Address, now time.Time) (Status, error) {
	defer clear(g.Key)
	s := Status{Key: GroupKey{InterfaceIndex: ifc.Index, VHID: uint8(g.VHID)}, Interface: ifc.Name, ObservedAt: now, Addresses: []netip.Prefix{}}
	switch g.Version {
	case 0, abi.VersionCARP:
		s.Protocol = ProtocolCARP
		if g.AdvBase < 0 || g.AdvBase > abi.MaxBase || g.AdvSkew < 0 || g.AdvSkew > 255 {
			return s, fmt.Errorf("%w: advbase %d advskew %d", ErrABI, g.AdvBase, g.AdvSkew)
		}
		s.AdvBase, s.AdvSkew = uint8(g.AdvBase), uint8(g.AdvSkew)
		s.Peer4, s.Peer6 = g.Peer4, g.Peer6
	case abi.VersionVRRPv3:
		s.Protocol = ProtocolVRRPv3
		s.VRRPPriority, s.VRRPIntervalCenti = g.VRRPPriority, g.VRRPInterval
	default:
		s.Protocol = Protocol(fmt.Sprintf("version-%d", g.Version))
	}
	switch g.State {
	case 0:
		s.State = StateInit
	case 1:
		s.State = StateBackup
	case 2:
		s.State = StateMaster
	}
	s.Secret = SecretUnknown
	if g.KeyReported {
		s.Secret = SecretUnset
		if slices.ContainsFunc(g.Key, func(b byte) bool { return b != 0 }) {
			s.Secret = SecretSet
		}
	}
	for _, a := range addrs {
		if a.IfIndex == ifc.Index && a.VHID == g.VHID {
			s.Addresses = append(s.Addresses, a.Prefix)
		}
	}
	sortPrefixes(s.Addresses)
	return s, nil
}

func sortPrefixes(p []netip.Prefix) {
	slices.SortFunc(p, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
}

// Ensure makes the group described by cfg exist on its interface with
// these parameters and addresses, changing only what differs, so it can
// be repeated. It never takes over an address that exists elsewhere (on
// another interface, without the VHID, or with another VHID): carp(4)
// would silently replace it. Addresses bound to the VHID but not in cfg
// are reported in Result.Foreign and left alone; see Remove.
//
// Changing the key of an existing group needs AllowSecretChange. carp(4)
// cannot remove a key, so a group with one cannot be made keyless here.
// The kernel keeps no copy of the secret readable by unprivileged
// callers; comparing keys needs privileges, as any change does.
//
// Changes are made in order (group, then addresses) and each is read
// back. If one fails, the addresses this call added are removed; group
// parameters cannot be restored and are reported with the old values.
// The error then wraps ErrPartialApply when something stays changed.
// Ensure never forces a state transition: the kernel's advertisements
// decide MASTER and BACKUP.
func (c *Client) Ensure(ctx context.Context, cfg Config, opts EnsureOptions) (Result, error) {
	done, err := c.use()
	if err != nil {
		return Result{}, err
	}
	defer done()
	c.mu.Lock()
	defer c.mu.Unlock()
	res := Result{DryRun: opts.DryRun, SecretRevision: cfg.SecretRevision, Steps: []Step{}}
	ifc, err := c.ifaceByName(cfg.Interface)
	if err != nil {
		return res, opErr("ensure", cfg.Interface, err)
	}
	res.Key = GroupKey{InterfaceIndex: ifc.Index, VHID: cfg.VHID}
	resource := fmt.Sprintf("%s vhid %d", ifc.Name, cfg.VHID)
	n, err := validate(cfg, ifc)
	if err != nil {
		return res, opErr("ensure", resource, err)
	}
	gs, err := c.b.groups(ctx, ifc.Index)
	if err != nil && mapCause(err) != ErrNotFound {
		return res, opErr("ensure", resource, err)
	}
	defer zeroKeys(gs)
	addrs, err := c.b.addresses(ctx)
	if err != nil {
		return res, opErr("ensure", resource, err)
	}
	plan, err := planEnsure(n, ifc, gs, addrs, opts)
	if err != nil {
		return res, opErr("ensure", resource, err)
	}
	res.Foreign = plan.foreign
	for _, s := range plan.steps {
		s.Key = res.Key
		s.Status = StepPlanned
		res.Steps = append(res.Steps, s)
	}
	if opts.DryRun || len(res.Steps) == 0 {
		return res, nil
	}
	return c.run(ctx, &res, plan, n, ifc, resource)
}

type ensurePlan struct {
	steps   []Step
	sendKey bool
	old     *abi.Group // existing group before the change
	foreign []netip.Prefix
}

func planEnsure(n normalized, ifc iface, gs []abi.Group, addrs []abi.Address, opts EnsureOptions) (ensurePlan, error) {
	var p ensurePlan
	cfg := n.cfg
	vhid := uint32(cfg.VHID)
	for i := range gs {
		if gs[i].VHID == vhid {
			p.old = &gs[i]
		}
	}
	// Addresses: present, missing, or taken.
	var missing []netip.Prefix
	for _, want := range cfg.Addresses {
		found := false
		for _, a := range addrs {
			if a.Prefix.Addr() != want.Addr() {
				continue
			}
			switch {
			case a.IfIndex == ifc.Index && a.VHID == vhid && a.Prefix.Bits() == want.Bits():
				found = true
			case a.IfIndex == ifc.Index && a.VHID == vhid:
				return p, fmt.Errorf("%w: %v is bound to the group as %v; remove it first", ErrConflict, want.Addr(), a.Prefix)
			case a.VHID != 0:
				return p, fmt.Errorf("%w: %v is in use on interface index %d with vhid %d", ErrConflict, want.Addr(), a.IfIndex, a.VHID)
			default:
				return p, fmt.Errorf("%w: %v is in use on interface index %d (not a CARP address)", ErrConflict, want.Addr(), a.IfIndex)
			}
		}
		if !found {
			missing = append(missing, want)
		}
	}
	for _, a := range addrs {
		if a.IfIndex == ifc.Index && a.VHID == vhid && !slices.ContainsFunc(cfg.Addresses, func(w netip.Prefix) bool { return w.Addr() == a.Prefix.Addr() }) {
			p.foreign = append(p.foreign, a.Prefix)
		}
	}
	sortPrefixes(p.foreign)

	// The group.
	if p.old == nil {
		ch := []string{fmt.Sprintf("advbase %d", n.advBase), fmt.Sprintf("advskew %d", cfg.AdvSkew)}
		if n.peer4 != DefaultPeer4 {
			ch = append(ch, "peer4 "+n.peer4.String())
		}
		if n.peer6 != DefaultPeer6 {
			ch = append(ch, "peer6 "+n.peer6.String())
		}
		if cfg.Secret != nil {
			ch = append(ch, "secret")
			p.sendKey = true
		}
		p.steps = append(p.steps, Step{Op: OpCreateGroup, Changes: ch})
	} else {
		o := p.old
		if o.Version == abi.VersionVRRPv3 {
			return p, fmt.Errorf("%w: vhid %d is a VRRPv3 group; this package manages CARP groups", ErrConflict, vhid)
		}
		var ch []string
		if o.AdvBase != int32(n.advBase) {
			ch = append(ch, fmt.Sprintf("advbase %d -> %d", o.AdvBase, n.advBase))
		}
		if o.AdvSkew != int32(cfg.AdvSkew) {
			ch = append(ch, fmt.Sprintf("advskew %d -> %d", o.AdvSkew, cfg.AdvSkew))
		}
		if o.Peer4.IsValid() && o.Peer4 != n.peer4 {
			ch = append(ch, fmt.Sprintf("peer4 %v -> %v", o.Peer4, n.peer4))
		}
		if o.Peer6.IsValid() && o.Peer6 != n.peer6 {
			ch = append(ch, fmt.Sprintf("peer6 %v -> %v", o.Peer6, n.peer6))
		}
		switch {
		case o.KeyReported:
			has := slices.ContainsFunc(o.Key, func(b byte) bool { return b != 0 })
			switch {
			case cfg.Secret == nil && has:
				return p, fmt.Errorf("%w: the group has a key and carp(4) cannot remove one; remove the group and create it again", ErrUnsupported)
			case cfg.Secret != nil && !cfg.Secret.matches(o.Key):
				if !opts.AllowSecretChange {
					return p, fmt.Errorf("%w: the group's key differs from the configured secret; a change breaks the pair until the peer matches (AllowSecretChange)", ErrConflict)
				}
				ch = append(ch, "secret")
				p.sendKey = true
			}
		case cfg.Secret != nil:
			// Unprivileged: the key cannot be compared.
			if opts.AllowSecretChange {
				ch = append(ch, "secret (not compared: reading the key needs privileges)")
				p.sendKey = true
			}
		}
		if len(ch) > 0 {
			p.steps = append(p.steps, Step{Op: OpUpdateGroup, Changes: ch})
		}
	}
	for _, m := range missing {
		p.steps = append(p.steps, Step{Op: OpAddAddress, Address: m})
	}
	return p, nil
}

// run applies a plan step by step; see Ensure.
func (c *Client) run(ctx context.Context, res *Result, plan ensurePlan, n normalized, ifc iface, resource string) (Result, error) {
	var failure error
	for i := range res.Steps {
		st := &res.Steps[i]
		if failure != nil {
			st.Status = StepSkipped
			continue
		}
		var err error
		switch st.Op {
		case OpCreateGroup, OpUpdateGroup:
			err = c.applyGroup(ctx, n, ifc, plan.sendKey)
		case OpAddAddress:
			err = c.applyAddress(ctx, abi.Address{IfIndex: ifc.Index, Prefix: st.Address, VHID: uint32(n.cfg.VHID)})
		}
		if err == nil {
			st.Status = StepApplied
			res.Changed = true
			continue
		}
		st.Error = err.Error()
		st.Status = StepFailed
		if errors.Is(err, ErrIndeterminate) {
			st.Status = StepIndeterminate
			st.Recovery = "read the group (carpctl status) before trying again"
			res.Changed = true
		}
		failure = err
	}
	if failure == nil {
		return *res, nil
	}
	// Compensate: remove the addresses this call added, newest first.
	for i := len(res.Steps) - 1; i >= 0; i-- {
		st := &res.Steps[i]
		if st.Status != StepApplied {
			continue
		}
		switch st.Op {
		case OpAddAddress:
			if err := c.b.delAddress(ctx, abi.Address{IfIndex: ifc.Index, Prefix: st.Address, VHID: uint32(n.cfg.VHID)}); err != nil {
				st.Status = StepRollbackFailed
				st.Recovery = fmt.Sprintf("remove %v from %s by hand", st.Address, ifc.Name)
			} else {
				st.Status = StepRolledBack
			}
		case OpCreateGroup:
			st.Status = StepNotRolledBack
			st.Recovery = fmt.Sprintf("carp(4) cannot delete a group: vhid %d on %s has no address and sends no advertisements; it goes away when the interface does, or with the last address once one is added", n.cfg.VHID, ifc.Name)
		case OpUpdateGroup:
			st.Status = StepNotRolledBack
			if o := plan.old; o != nil {
				st.Recovery = fmt.Sprintf("previous parameters: advbase %d advskew %d peer4 %v peer6 %v", o.AdvBase, o.AdvSkew, o.Peer4, o.Peer6)
				if plan.sendKey {
					st.Recovery += "; the previous key cannot be restored by this library"
				}
			}
		}
	}
	res.Changed = false
	for _, st := range res.Steps {
		switch st.Status {
		case StepApplied, StepNotRolledBack, StepRollbackFailed, StepIndeterminate:
			res.Changed = true
		}
	}
	if res.Changed {
		return *res, opErr("ensure", resource, fmt.Errorf("%w: %w", ErrPartialApply, failure))
	}
	return *res, opErr("ensure", resource, failure)
}

// applyGroup sends SET and reads the group back.
func (c *Client) applyGroup(ctx context.Context, n normalized, ifc iface, sendKey bool) error {
	r := abi.SetRequest{IfIndex: ifc.Index, VHID: uint32(n.cfg.VHID), AdvBase: int32(n.advBase), AdvSkew: int32(n.cfg.AdvSkew), Peer4: n.peer4, Peer6: n.peer6}
	if sendKey {
		r.Key = n.cfg.Secret.bytes()
	}
	err := c.b.set(ctx, r)
	r.Key = nil
	gs, rerr := c.b.groups(ctx, ifc.Index)
	defer zeroKeys(gs)
	var got *abi.Group
	for i := range gs {
		if gs[i].VHID == uint32(n.cfg.VHID) {
			got = &gs[i]
		}
	}
	match := got != nil && got.AdvBase == int32(n.advBase) && got.AdvSkew == int32(n.cfg.AdvSkew) &&
		(!got.Peer4.IsValid() || got.Peer4 == n.peer4) && (!got.Peer6.IsValid() || got.Peer6 == n.peer6) &&
		(!sendKey || !got.KeyReported || n.cfg.Secret.matches(got.Key))
	switch {
	case err != nil && rerr == nil && !match:
		return err // a clear failure: the kernel holds something else
	case err != nil && rerr == nil && match:
		return nil // the reply was lost, the change took effect
	case err != nil:
		return fmt.Errorf("%w: %w (read back: %v)", ErrIndeterminate, err, rerr)
	case rerr != nil:
		return fmt.Errorf("%w: set succeeded but reading back failed: %w", ErrIndeterminate, rerr)
	case !match:
		return fmt.Errorf("%w: the kernel did not take the parameters", ErrConflict)
	}
	return nil
}

// applyAddress adds a VHID address and reads it back.
func (c *Client) applyAddress(ctx context.Context, a abi.Address) error {
	err := c.b.addAddress(ctx, a)
	addrs, rerr := c.b.addresses(ctx)
	present := slices.ContainsFunc(addrs, func(x abi.Address) bool { return x == a })
	switch {
	case rerr != nil:
		return fmt.Errorf("%w: add %v: %v (read back: %v)", ErrIndeterminate, a.Prefix, err, rerr)
	case present:
		return nil
	case err != nil:
		return err
	}
	return fmt.Errorf("%w: %v is not bound to vhid %d after adding it", ErrConflict, a.Prefix, a.VHID)
}

// Remove removes the listed addresses from a group, and nothing else.
// carp(4) destroys a group with its last address, so removing every
// address needs RemoveGroup, and RemoveGroup needs every address listed.
// Each removal is read back; if one fails, the addresses this call
// removed are added back.
func (c *Client) Remove(ctx context.Context, key GroupKey, opts RemoveOptions) (Result, error) {
	done, err := c.use()
	if err != nil {
		return Result{}, err
	}
	defer done()
	c.mu.Lock()
	defer c.mu.Unlock()
	res := Result{Key: key, DryRun: opts.DryRun, Steps: []Step{}}
	ifc, err := c.ifaceByIndex(key.InterfaceIndex)
	if err != nil {
		return res, opErr("remove", key.String(), err)
	}
	resource := fmt.Sprintf("%s vhid %d", ifc.Name, key.VHID)
	if len(opts.Addresses) == 0 {
		return res, opErr("remove", resource, fmt.Errorf("%w: list the addresses to remove", ErrInvalid))
	}
	gs, err := c.groupsOf(ctx, ifc)
	zeroKeys(gs)
	if err != nil {
		return res, opErr("remove", resource, err)
	}
	if !slices.ContainsFunc(gs, func(g abi.Group) bool { return g.VHID == uint32(key.VHID) }) {
		return res, opErr("remove", resource, ErrNotFound)
	}
	addrs, err := c.b.addresses(ctx)
	if err != nil {
		return res, opErr("remove", resource, err)
	}
	var bound []abi.Address
	for _, a := range addrs {
		if a.IfIndex == ifc.Index && a.VHID == uint32(key.VHID) {
			bound = append(bound, a)
		}
	}
	seen := map[netip.Addr]bool{}
	var targets []abi.Address
	for _, p := range opts.Addresses {
		if seen[p.Addr()] {
			return res, opErr("remove", resource, fmt.Errorf("%w: %v listed twice", ErrInvalid, p))
		}
		seen[p.Addr()] = true
		i := slices.IndexFunc(bound, func(a abi.Address) bool { return a.Prefix.Addr() == p.Addr() })
		if i < 0 {
			return res, opErr("remove", resource, fmt.Errorf("%w: %v is not bound to vhid %d on %s", ErrNotFound, p, key.VHID, ifc.Name))
		}
		targets = append(targets, bound[i])
	}
	remaining := len(bound) - len(targets)
	switch {
	case remaining == 0 && !opts.RemoveGroup:
		return res, opErr("remove", resource, fmt.Errorf("%w: these are the group's last addresses and removing them destroys the group (RemoveGroup)", ErrConflict))
	case remaining > 0 && opts.RemoveGroup:
		return res, opErr("remove", resource, fmt.Errorf("%w: RemoveGroup needs every address listed; %d more are bound", ErrConflict, remaining))
	}
	for _, t := range targets {
		res.Steps = append(res.Steps, Step{Op: OpRemoveAddress, Key: key, Address: t.Prefix, Status: StepPlanned})
	}
	if opts.DryRun {
		return res, nil
	}
	var failure error
	for i, t := range targets {
		st := &res.Steps[i]
		if failure != nil {
			st.Status = StepSkipped
			continue
		}
		err := c.b.delAddress(ctx, t)
		now, rerr := c.b.addresses(ctx)
		gone := rerr == nil && !slices.ContainsFunc(now, func(a abi.Address) bool { return a.IfIndex == t.IfIndex && a.Prefix.Addr() == t.Prefix.Addr() })
		switch {
		case gone:
			st.Status = StepApplied
			res.Changed = true
		case rerr != nil:
			st.Status, st.Error = StepIndeterminate, fmt.Sprintf("%v (read back: %v)", err, rerr)
			st.Recovery = "read the group (carpctl status) before trying again"
			failure = fmt.Errorf("%w: remove %v", ErrIndeterminate, t.Prefix)
		default:
			if err == nil {
				err = fmt.Errorf("%w: %v is still present", ErrConflict, t.Prefix)
			}
			st.Status, st.Error = StepFailed, err.Error()
			failure = err
		}
	}
	if failure == nil {
		return res, nil
	}
	for i := len(targets) - 1; i >= 0; i-- {
		st := &res.Steps[i]
		if st.Status != StepApplied {
			continue
		}
		if err := c.b.addAddress(ctx, targets[i]); err != nil {
			st.Status = StepRollbackFailed
			st.Recovery = fmt.Sprintf("add %v with vhid %d to %s by hand", targets[i].Prefix, key.VHID, ifc.Name)
		} else {
			st.Status = StepRolledBack
		}
	}
	res.Changed = slices.ContainsFunc(res.Steps, func(s Step) bool {
		return s.Status == StepRollbackFailed || s.Status == StepIndeterminate
	})
	if res.Changed {
		return res, opErr("remove", resource, fmt.Errorf("%w: %w", ErrPartialApply, failure))
	}
	return res, opErr("remove", resource, failure)
}
