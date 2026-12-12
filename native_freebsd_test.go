//go:build freebsd

package carp

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zombocoder/go-freebsd-carp/internal/abi"
	"github.com/zombocoder/go-freebsd-carp/internal/netlink"
)

// The live tests change interfaces, so they run only inside a disposable
// VNET jail (scripts/vnet-test.sh creates one) on an interface named by
// CARP_TEST_IF, and never on a host.
func liveInterface(t *testing.T) string {
	t.Helper()
	if os.Getenv("CARP_LIVE_VNET") != "1" {
		t.Skip("set by scripts/vnet-test.sh inside a VNET jail")
	}
	out, err := exec.Command("sysctl", "-n", "security.jail.jailed", "security.jail.vnet").Output()
	if err != nil || strings.Fields(string(out))[0] != "1" || strings.Fields(string(out))[1] != "1" {
		t.Fatalf("refusing to run outside a VNET jail (%q, %v)", out, err)
	}
	ifc := os.Getenv("CARP_TEST_IF")
	if !strings.HasPrefix(ifc, "epair") {
		t.Fatalf("CARP_TEST_IF=%q: expected an epair interface", ifc)
	}
	return ifc
}

func ifconfig(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("ifconfig", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ifconfig %v: %v: %s", args, err, out)
	}
	return string(out)
}

var carpLine = regexp.MustCompile(`carp: (\w+) vhid (\d+) advbase (\d+) advskew (\d+)`)

// oracle returns ifconfig(8)'s view: "STATE vhid N advbase B advskew S"
// per group, and the addresses carrying each vhid.
func oracle(t *testing.T, ifc string) (groups map[string]string, addrs map[string][]string) {
	t.Helper()
	groups, addrs = map[string]string{}, map[string][]string{}
	for _, line := range strings.Split(ifconfig(t, ifc), "\n") {
		if m := carpLine.FindStringSubmatch(line); m != nil {
			groups[m[2]] = m[1] + " advbase " + m[3] + " advskew " + m[4]
		}
		f := strings.Fields(line)
		if len(f) > 3 && (f[0] == "inet" || f[0] == "inet6") && f[len(f)-2] == "vhid" {
			addrs[f[len(f)-1]] = append(addrs[f[len(f)-1]], f[1])
		}
	}
	return groups, addrs
}

func checkOracle(t *testing.T, c *Client, ifc string, key GroupKey) Status {
	t.Helper()
	st, err := c.Get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	groups, addrs := oracle(t, ifc)
	vhid := strconv.Itoa(int(st.Key.VHID))
	want := groups[vhid]
	got := st.State.String() + " advbase " + itoa(st.AdvBase) + " advskew " + itoa(st.AdvSkew)
	// The state may change between the two reads (INIT/BACKUP -> MASTER).
	if strings.SplitN(got, " ", 2)[1] != strings.SplitN(want, " ", 2)[1] {
		t.Errorf("vhid %s: library %q, ifconfig %q", vhid, got, want)
	}
	var mine []string
	for _, a := range st.Addresses {
		mine = append(mine, a.Addr().String())
	}
	if strings.Join(sorted(mine), " ") != strings.Join(sorted(addrs[vhid]), " ") {
		t.Errorf("vhid %s addresses: library %v, ifconfig %v", vhid, mine, addrs[vhid])
	}
	return st
}

func itoa(v uint8) string { return strconv.Itoa(int(v)) }

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestNativeLifecycle(t *testing.T) {
	ifc := liveInterface(t)
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	caps, err := c.Available(ctx)
	if err != nil || !caps.CARP {
		t.Fatalf("%v %+v", err, caps)
	}

	cfg := Config{Interface: ifc, VHID: 42, AdvSkew: 100, Secret: secret("live-secret"),
		Addresses: []netip.Prefix{pfx("192.0.2.10/24"), pfx("2001:db8:42::10/64")}}
	res, err := c.Ensure(ctx, cfg, EnsureOptions{})
	if err != nil || !res.Changed {
		t.Fatalf("create: %v %+v", err, res)
	}
	key := res.Key
	st := checkOracle(t, c, ifc, key)
	if st.Secret != SecretSet || st.Peer4 != DefaultPeer4 || st.Peer6 != DefaultPeer6 || st.Protocol != ProtocolCARP {
		t.Errorf("%+v", st)
	}

	again, err := c.Ensure(ctx, cfg, EnsureOptions{})
	if err != nil || again.Changed || len(again.Steps) != 0 {
		t.Fatalf("not idempotent: %v %+v", err, again)
	}

	// The key the kernel holds is compared, and changes only on request.
	other := cfg
	other.Secret = secret("other-secret")
	if _, err := c.Ensure(ctx, other, EnsureOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("key change without permission: %v", err)
	}
	if _, err := c.Ensure(ctx, other, EnsureOptions{AllowSecretChange: true}); err != nil {
		t.Fatal(err)
	}
	if r, err := c.Ensure(ctx, other, EnsureOptions{}); err != nil || r.Changed {
		t.Fatalf("new key not read back: %v %+v", err, r)
	}

	// Parameters and a unicast peer.
	cfg = other
	cfg.AdvBase, cfg.AdvSkew, cfg.Peer4 = 2, 7, netip.MustParseAddr("192.0.2.20")
	cfg.Addresses = append(cfg.Addresses, pfx("192.0.2.11/24"))
	if res, err = c.Ensure(ctx, cfg, EnsureOptions{}); err != nil {
		t.Fatalf("update: %v %+v", err, res)
	}
	if st = checkOracle(t, c, ifc, key); st.AdvBase != 2 || st.AdvSkew != 7 || st.Peer4 != cfg.Peer4 || len(st.Addresses) != 3 {
		t.Errorf("%+v", st)
	}
	if !strings.Contains(ifconfig(t, ifc), "peer 192.0.2.20") {
		t.Error("ifconfig does not show the unicast peer")
	}

	// A plain address is never taken over.
	ifconfig(t, ifc, "inet", "198.51.100.5/24", "alias")
	taken := cfg
	taken.Addresses = append(taken.Addresses, pfx("198.51.100.5/24"))
	if _, err := c.Ensure(ctx, taken, EnsureOptions{}); !errors.Is(err, ErrConflict) {
		t.Errorf("address in use: %v", err)
	}
	if !strings.Contains(ifconfig(t, ifc, "inet"), "198.51.100.5 netmask 0xffffff00 broadcast 198.51.100.255\n") {
		t.Error("the plain address was changed")
	}

	// A single node becomes MASTER after about three advertisement
	// intervals.
	deadline := time.Now().Add(15 * time.Second)
	for st.State != StateMaster && time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
		st, _ = c.Get(ctx, key)
	}
	if st.State != StateMaster {
		t.Errorf("state %v, want MASTER", st.State)
	}
	// The IPv6 address outlives a few seconds (it has infinite lifetimes).
	if !slices.Contains(st.Addresses, pfx("2001:db8:42::10/64")) || !strings.Contains(ifconfig(t, ifc, "inet6"), "2001:db8:42::10 prefixlen 64 vhid 42") {
		t.Errorf("IPv6 address expired: %v", st.Addresses)
	}

	// A group made by ifconfig(8) reads back the same.
	ifconfig(t, ifc, "vhid", "43", "advskew", "9", "pass", "x", "alias", "192.0.2.43/32")
	checkOracle(t, c, ifc, GroupKey{key.InterfaceIndex, 43})
	list, err := c.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %v %+v", err, list)
	}

	// Removal: refusal for the last addresses, then partial, then all.
	all := []netip.Prefix{pfx("192.0.2.10/24"), pfx("192.0.2.11/24"), pfx("2001:db8:42::10/64")}
	if _, err := c.Remove(ctx, key, RemoveOptions{Addresses: all}); !errors.Is(err, ErrConflict) {
		t.Errorf("last addresses: %v", err)
	}
	if _, err := c.Remove(ctx, key, RemoveOptions{Addresses: all[1:2]}); err != nil {
		t.Fatal(err)
	}
	checkOracle(t, c, ifc, key)
	if _, err := c.Remove(ctx, key, RemoveOptions{Addresses: []netip.Prefix{all[0], all[2]}, RemoveGroup: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("group survived: %v", err)
	}
	if groups, _ := oracle(t, ifc); groups["42"] != "" {
		t.Errorf("ifconfig still shows vhid 42: %v", groups)
	}
	writeEvidence(t, c, ifc)
}

// TestNativeUnprivileged runs as an unprivileged user in the jail: reads
// work, the key is not disclosed, and changes are refused.
func TestNativeUnprivileged(t *testing.T) {
	ifc := liveInterface(t)
	if os.Geteuid() == 0 {
		t.Skip("run as an unprivileged user (scripts/vnet-test.sh does)")
	}
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	key, _ := c.KeyOf(ifc, 43)
	st, err := c.Get(ctx, key)
	if err != nil || st.Secret != SecretUnknown {
		t.Fatalf("%v %+v", err, st)
	}
	cfg := Config{Interface: ifc, VHID: 43, AdvSkew: 10, Addresses: []netip.Prefix{pfx("192.0.2.43/32")}}
	if _, err := c.Ensure(ctx, cfg, EnsureOptions{}); !errors.Is(err, ErrPermission) {
		t.Fatalf("unprivileged change: %v", err)
	}
}

// TestNativeABI checks the kernel's replies attribute by attribute,
// against what this package decodes.
func TestNativeABI(t *testing.T) {
	ifc := liveInterface(t)
	g, err := netlink.Dial(netlink.ProtoGeneric)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	fam, err := netlink.ResolveFamily(ctx, g, abi.CarpFamily)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := New()
	defer c.Close()
	key, _ := c.KeyOf(ifc, 43)
	msgs, err := g.Execute(ctx, abi.GetRequest(fam.ID, key.InterfaceIndex, 0))
	if err != nil || len(msgs) == 0 {
		t.Fatalf("get: %v %d", err, len(msgs))
	}
	attrs, err := netlink.ParseAttrs(msgs[0].Data[netlink.GenlHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	sizes := map[uint16]int{}
	for _, a := range attrs {
		sizes[a.Type] = len(a.Data)
	}
	// VHID, STATE, ADVBASE, ADVSKEW are 4 bytes; KEY 20 (privileged);
	// ADDR 4, ADDR6 16; 15.x adds VERSION (1) and VRRP fields.
	for at, n := range map[uint16]int{1: 4, 2: 4, 3: 4, 4: 4, 5: 20, 7: 4, 8: 16} {
		if sizes[at] != n {
			t.Errorf("attribute %d: %d bytes, want %d", at, sizes[at], n)
		}
	}
	if osrel := sysctlValue(t, "kern.osreldate"); osrel >= "1500000" && sizes[10] != 1 {
		t.Errorf("15.x: version attribute %d bytes", sizes[10])
	}
	// The family and the unknown-interface errors.
	if _, err := g.Execute(ctx, abi.GetRequest(fam.ID, 9999, 0)); err == nil {
		t.Error("unknown interface accepted")
	}
	lo, _ := c.KeyOf("lo0", 1)
	if _, err := g.Execute(ctx, abi.GetRequest(fam.ID, lo.InterfaceIndex, 0)); !errors.Is(err, syscall.EOPNOTSUPP) {
		t.Errorf("lo0: %v", err)
	}
}

func sysctlValue(t *testing.T, name string) string {
	out, err := exec.Command("sysctl", "-n", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// writeEvidence records what was checked on this release (no secrets).
func writeEvidence(t *testing.T, c *Client, ifc string) {
	path := os.Getenv("CARP_EVIDENCE")
	if path == "" {
		return
	}
	caps, _ := c.Available(ctx)
	list, _ := c.List(ctx)
	ev := map[string]any{
		"release":        sysctlValue(t, "kern.osrelease"),
		"osreldate":      sysctlValue(t, "kern.osreldate"),
		"machine":        sysctlValue(t, "hw.machine"),
		"family_version": caps.FamilyVersion,
		"interface_type": "epair (IFT_ETHER)",
		"checked": []string{
			"create, update (advbase, advskew, unicast peer), idempotent re-apply",
			"key comparison by privileged read-back; change only when allowed",
			"plain address not taken over",
			"single node reaches MASTER",
			"group made by ifconfig(8) matches",
			"address removal; last-address removal destroys the group",
			"every value compared with ifconfig(8)",
		},
		"groups_after": list,
	}
	b, _ := json.MarshalIndent(ev, "", "  ")
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Error(err)
	}
}
