package carp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"testing"

	"github.com/zombocoder/go-freebsd-carp/internal/abi"
	"github.com/zombocoder/go-freebsd-carp/internal/netlink"
)

var ctx = context.Background()

func baseConfig() Config {
	return Config{Interface: "em0", VHID: 10, AdvSkew: 100, Addresses: []netip.Prefix{pfx("192.0.2.10/24"), pfx("2001:db8::10/64")}, Secret: secret("hunter2"), SecretRevision: "r1"}
}

func statuses(t *testing.T, steps []Step) []string {
	t.Helper()
	var out []string
	for _, s := range steps {
		out = append(out, fmt.Sprintf("%s:%s", s.Op, s.Status))
	}
	return out
}

func TestAvailable(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	caps, err := c.Available(ctx)
	if err != nil || !caps.CARP || !caps.Netlink {
		t.Fatal(err, caps)
	}
	k.loaded = false
	caps, err = c.Available(ctx)
	if err != nil || caps.CARP || !strings.Contains(caps.Reason, "kldload carp") {
		t.Fatal(err, caps)
	}
	if _, err := c.List(ctx); !errors.Is(err, ErrUnsupported) {
		t.Error("list without carp:", err)
	}
}

func TestEnsureCreatesThenIsIdempotent(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	cfg := baseConfig()

	dry, err := c.Ensure(ctx, cfg, EnsureOptions{DryRun: true})
	if err != nil || dry.Changed || len(k.sets) != 0 {
		t.Fatal(err, dry, k.sets)
	}
	if got := statuses(t, dry.Steps); strings.Join(got, " ") != "create-group:planned add-address:planned add-address:planned" {
		t.Fatal(got)
	}

	res, err := c.Ensure(ctx, cfg, EnsureOptions{})
	if err != nil || !res.Changed || res.SecretRevision != "r1" {
		t.Fatal(err, res)
	}
	for _, s := range res.Steps {
		if s.Status != StepApplied {
			t.Fatal(res.Steps)
		}
	}
	if r := k.sets[0]; r.AdvBase != 1 || r.AdvSkew != 100 || string(r.Key) != "hunter2" || r.Peer4 != DefaultPeer4 {
		t.Errorf("set request %+v", r)
	}

	st, err := c.Get(ctx, res.Key)
	if err != nil {
		t.Fatal(err)
	}
	if st.Interface != "em0" || st.Protocol != ProtocolCARP || st.AdvBase != 1 || st.AdvSkew != 100 || st.Secret != SecretSet || len(st.Addresses) != 2 || st.State != StateInit {
		t.Errorf("%+v", st)
	}

	again, err := c.Ensure(ctx, cfg, EnsureOptions{})
	if err != nil || again.Changed || len(again.Steps) != 0 || len(k.sets) != 1 {
		t.Fatal(err, again, len(k.sets))
	}
}

func TestEnsureUpdatesOnlyWhatDiffers(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	cfg := baseConfig()
	if _, err := c.Ensure(ctx, cfg, EnsureOptions{}); err != nil {
		t.Fatal(err)
	}
	cfg.AdvSkew = 200
	cfg.Addresses = append(cfg.Addresses, pfx("192.0.2.11/24"))
	res, err := c.Ensure(ctx, cfg, EnsureOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := statuses(t, res.Steps); strings.Join(got, " ") != "update-group:applied add-address:applied" {
		t.Fatal(got)
	}
	if ch := res.Steps[0].Changes; len(ch) != 1 || ch[0] != "advskew 100 -> 200" {
		t.Error(ch)
	}
	// The key matched, so it was not resent.
	if k.sets[1].Key != nil {
		t.Error("unchanged key resent")
	}
}

func TestEnsureSecretRules(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	cfg := baseConfig()
	if _, err := c.Ensure(ctx, cfg, EnsureOptions{}); err != nil {
		t.Fatal(err)
	}
	cfg.Secret = secret("another")
	if _, err := c.Ensure(ctx, cfg, EnsureOptions{}); !errors.Is(err, ErrConflict) {
		t.Fatal("key change without permission:", err)
	}
	res, err := c.Ensure(ctx, cfg, EnsureOptions{AllowSecretChange: true})
	if err != nil || res.Steps[0].Changes[0] != "secret" {
		t.Fatal(err, res)
	}
	cfg.Secret = nil
	if _, err := c.Ensure(ctx, cfg, EnsureOptions{AllowSecretChange: true}); !errors.Is(err, ErrUnsupported) {
		t.Fatal("key removal:", err)
	}
	// Unprivileged: the key cannot be read, so it is not compared.
	k.privileged = false
	cfg.Secret = secret("another")
	res, err = c.Ensure(ctx, cfg, EnsureOptions{DryRun: true})
	if err != nil || len(res.Steps) != 0 {
		t.Fatal(err, res)
	}
	st, _ := c.Get(ctx, res.Key)
	if st.Secret != SecretUnknown {
		t.Error(st.Secret)
	}
	// And changes fail with a permission error.
	cfg.AdvSkew = 5
	if _, err := c.Ensure(ctx, cfg, EnsureOptions{}); !errors.Is(err, ErrPermission) || !errors.Is(err, syscall.EPERM) {
		t.Fatal(err)
	}
}

func TestEnsureRefusesAddressesInUse(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	k.addrs = []abi.Address{
		{IfIndex: 1, Prefix: pfx("192.0.2.10/24")},            // plain address on em0
		{IfIndex: 3, Prefix: pfx("198.51.100.1/24"), VHID: 7}, // another group's VIP
	}
	cfg := baseConfig()
	_, err := c.Ensure(ctx, cfg, EnsureOptions{DryRun: true})
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "not a CARP address") {
		t.Fatal(err)
	}
	cfg.Addresses = []netip.Prefix{pfx("198.51.100.1/24")}
	if _, err := c.Ensure(ctx, cfg, EnsureOptions{}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if len(k.sets) != 0 {
		t.Error("changed despite a conflict")
	}
}

func TestEnsureReportsForeignAddresses(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	cfg := baseConfig()
	c.Ensure(ctx, cfg, EnsureOptions{})
	k.addrs = append(k.addrs, abi.Address{IfIndex: 1, Prefix: pfx("192.0.2.99/24"), VHID: 10})
	res, err := c.Ensure(ctx, cfg, EnsureOptions{})
	if err != nil || len(res.Foreign) != 1 || res.Foreign[0] != pfx("192.0.2.99/24") || res.Changed {
		t.Fatal(err, res)
	}
}

func TestEnsureRollsBackAddedAddresses(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	k.faults["add"] = fault{n: 2, err: &netlink.Error{Errno: syscall.EINVAL}}
	res, err := c.Ensure(ctx, baseConfig(), EnsureOptions{})
	if !errors.Is(err, ErrPartialApply) || !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	got := strings.Join(statuses(t, res.Steps), " ")
	if got != "create-group:not-rolled-back add-address:rolled-back add-address:failed" {
		t.Fatal(got)
	}
	if !strings.Contains(res.Steps[0].Recovery, "cannot delete a group") {
		t.Error(res.Steps[0].Recovery)
	}
	// The first address was removed again; with it went the group, as in
	// the kernel.
	if len(k.addrs) != 0 {
		t.Error(k.addrs)
	}
}

func TestEnsureLostReplyIsReadBack(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	k.faults["set"] = fault{n: 1, err: errors.New("netlink: receive: timeout"), apply: true}
	k.faults["add"] = fault{n: 1, err: errors.New("netlink: receive: timeout"), apply: true}
	res, err := c.Ensure(ctx, baseConfig(), EnsureOptions{})
	if err != nil || !res.Changed {
		t.Fatal(err, res)
	}
}

func TestEnsureIndeterminate(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	k.faults["set"] = fault{n: 1, err: errors.New("timeout"), apply: true}
	k.faults["groups"] = fault{n: 2, err: errors.New("timeout")} // the read back
	res, err := c.Ensure(ctx, baseConfig(), EnsureOptions{})
	if !errors.Is(err, ErrIndeterminate) || !errors.Is(err, ErrPartialApply) || res.Steps[0].Status != StepIndeterminate {
		t.Fatal(err, res)
	}
}

func TestEnsureNeverForcesState(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	c.Ensure(ctx, baseConfig(), EnsureOptions{})
	m, err := k.sets[0].Message(40)
	if err != nil {
		t.Fatal(err)
	}
	attrs, _ := netlink.ParseAttrs(m.Data[netlink.GenlHeaderLen:])
	for _, a := range attrs {
		if a.Type == 2 || a.Type == 10 { // STATE, VERSION
			t.Errorf("attribute %d sent", a.Type)
		}
	}
}

func TestEnsureRejectsVRRPGroup(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	k.grp[1] = []abi.Group{{IfIndex: 1, VHID: 10, Version: abi.VersionVRRPv3, VRRPPriority: 100, VRRPInterval: 100}}
	if _, err := c.Ensure(ctx, baseConfig(), EnsureOptions{}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	st, err := c.Get(ctx, GroupKey{1, 10})
	if err != nil || st.Protocol != ProtocolVRRPv3 || st.VRRPPriority != 100 || st.AdvBase != 0 {
		t.Fatal(err, st)
	}
}

func TestValidation(t *testing.T) {
	c := newWithBackend(newFake())
	mod := func(f func(*Config)) Config { cfg := baseConfig(); f(&cfg); return cfg }
	for name, cfg := range map[string]Config{
		"no interface":     mod(func(c *Config) { c.Interface = "nope0" }),
		"no multicast":     mod(func(c *Config) { c.Interface = "tun0" }),
		"vhid 0":           mod(func(c *Config) { c.VHID = 0 }),
		"advskew 255":      mod(func(c *Config) { c.AdvSkew = 255 }),
		"no addresses":     mod(func(c *Config) { c.Addresses = nil }),
		"duplicate":        mod(func(c *Config) { c.Addresses = append(c.Addresses, pfx("192.0.2.10/25")) }),
		"network address":  mod(func(c *Config) { c.Addresses = []netip.Prefix{pfx("192.0.2.0/24")} }),
		"/0":               mod(func(c *Config) { c.Addresses = []netip.Prefix{pfx("192.0.2.1/0")} }),
		"multicast":        mod(func(c *Config) { c.Addresses = []netip.Prefix{pfx("224.0.0.1/32")} }),
		"loopback":         mod(func(c *Config) { c.Addresses = []netip.Prefix{pfx("127.0.0.2/8")} }),
		"link-local v6":    mod(func(c *Config) { c.Addresses = []netip.Prefix{pfx("fe80::1/64")} }),
		"mapped":           mod(func(c *Config) { c.Addresses = []netip.Prefix{pfx("::ffff:192.0.2.1/128")} }),
		"peer4 not v4":     mod(func(c *Config) { c.Peer4 = netip.MustParseAddr("2001:db8::1") }),
		"peer6 link-local": mod(func(c *Config) { c.Peer6 = netip.MustParseAddr("fe80::1") }),
		"invalid prefix":   mod(func(c *Config) { c.Addresses = []netip.Prefix{{}} }),
	} {
		_, err := c.Ensure(ctx, cfg, EnsureOptions{DryRun: true})
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A /32 VIP is fine (its own network address).
	if _, err := c.Ensure(ctx, mod(func(c *Config) { c.Addresses = []netip.Prefix{pfx("192.0.2.10/32")} }), EnsureOptions{DryRun: true}); err != nil {
		t.Error(err)
	}
}

func TestRemove(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	res, _ := c.Ensure(ctx, baseConfig(), EnsureOptions{})
	key := res.Key
	if _, err := c.Remove(ctx, key, RemoveOptions{}); !errors.Is(err, ErrInvalid) {
		t.Error("no addresses:", err)
	}
	if _, err := c.Remove(ctx, key, RemoveOptions{Addresses: []netip.Prefix{pfx("192.0.2.77/24")}}); !errors.Is(err, ErrNotFound) {
		t.Error("unknown address:", err)
	}
	all := []netip.Prefix{pfx("192.0.2.10/24"), pfx("2001:db8::10/64")}
	if _, err := c.Remove(ctx, key, RemoveOptions{Addresses: all}); !errors.Is(err, ErrConflict) {
		t.Error("last addresses without RemoveGroup:", err)
	}
	if _, err := c.Remove(ctx, key, RemoveOptions{Addresses: all[:1], RemoveGroup: true}); !errors.Is(err, ErrConflict) {
		t.Error("RemoveGroup with addresses left:", err)
	}
	r, err := c.Remove(ctx, key, RemoveOptions{Addresses: all[:1]})
	if err != nil || !r.Changed {
		t.Fatal(err, r)
	}
	// A failure restores what this call removed.
	c.Ensure(ctx, baseConfig(), EnsureOptions{})
	k.faults["del"] = fault{n: k.calls["del"] + 2, err: &netlink.Error{Errno: syscall.EBUSY}}
	r, err = c.Remove(ctx, key, RemoveOptions{Addresses: all, RemoveGroup: true})
	if err == nil || errors.Is(err, ErrPartialApply) || !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if got := strings.Join(statuses(t, r.Steps), " "); got != "remove-address:rolled-back remove-address:failed" {
		t.Fatal(got)
	}
	if st, err := c.Get(ctx, key); err != nil || len(st.Addresses) != 2 {
		t.Fatal(err, st)
	}
	r, err = c.Remove(ctx, key, RemoveOptions{Addresses: all, RemoveGroup: true})
	if err != nil {
		t.Fatal(err, r)
	}
	if _, err := c.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Error("group survived:", err)
	}
}

func TestListSkipsUnsupportedInterfaces(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	c.Ensure(ctx, baseConfig(), EnsureOptions{})
	cfg := baseConfig()
	cfg.Interface, cfg.VHID, cfg.Addresses = "vlan10", 3, []netip.Prefix{pfx("198.51.100.5/24")}
	if _, err := c.Ensure(ctx, cfg, EnsureOptions{}); err != nil {
		t.Fatal(err)
	}
	list, err := c.List(ctx)
	if err != nil || len(list) != 2 || list[0].Interface != "em0" || list[1].Interface != "vlan10" {
		t.Fatal(err, list)
	}
}

func TestNoSecretInOutput(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	cfg := baseConfig()
	cfg.Secret = secret("topsecretvalue")
	res, _ := c.Ensure(ctx, cfg, EnsureOptions{})
	list, _ := c.List(ctx)
	cfg.Secret = secret("othersecretval")
	_, err := c.Ensure(ctx, cfg, EnsureOptions{})
	cfgJSON, _ := json.Marshal(cfg)
	secJSON, _ := json.Marshal(cfg.Secret)
	for _, s := range []string{
		fmt.Sprint(res), fmt.Sprintf("%+v %#v %s %q %x", cfg, cfg, cfg.Secret, cfg.Secret, cfg.Secret),
		fmt.Sprint(list), fmt.Sprint(err), string(cfgJSON), string(secJSON),
	} {
		if strings.Contains(s, "topsecret") || strings.Contains(s, "othersecret") || strings.Contains(s, "746f70") {
			t.Errorf("secret leaked: %s", s)
		}
	}
	s := secret("x")
	s.Destroy()
	if s.b != nil {
		t.Error("not destroyed")
	}
}

func TestSecretInput(t *testing.T) {
	for in, ok := range map[string]bool{
		"pass\n": true, "pass\r\n": true, "": false, "\n": false,
		"\x00abc": false, strings.Repeat("a", 20): true, strings.Repeat("a", 21): false,
	} {
		s, err := ReadSecret(strings.NewReader(in))
		if (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
		if err == nil && strings.ContainsAny(string(s.b), "\r\n") {
			t.Errorf("%q kept a newline", in)
		}
	}
	if !secret("ab").matches([]byte("ab\x00\x00")) || secret("ab").matches([]byte("abc")) {
		t.Error("matches")
	}
}

func TestClosed(t *testing.T) {
	c := newWithBackend(newFake())
	c.Close()
	if _, err := c.List(ctx); !errors.Is(err, ErrClosed) {
		t.Error(err)
	}
	if c.Close() != nil {
		t.Error("second close")
	}
}

func TestErrorMapping(t *testing.T) {
	for errno, want := range map[syscall.Errno]error{
		syscall.EPERM: ErrPermission, syscall.ENOENT: ErrNotFound, syscall.EINVAL: ErrInvalid,
		syscall.EEXIST: ErrConflict, syscall.EBUSY: ErrBusy, syscall.EOPNOTSUPP: ErrUnsupported,
	} {
		err := opErr("x", "", &netlink.Error{Errno: errno})
		if !errors.Is(err, want) || !errors.Is(err, errno) {
			t.Errorf("%v: %v", errno, err)
		}
	}
	if err := opErr("x", "", fmt.Errorf("w: %w", netlink.ErrMalformed)); !errors.Is(err, ErrABI) {
		t.Error(err)
	}
}
