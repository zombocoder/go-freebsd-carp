//go:build freebsd

package carp

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestNativeNodeM2 runs in the single-node VNET jail: settings, stats,
// owned demotion next to an external contribution, and devd events.
func TestNativeNodeM2(t *testing.T) {
	ifc := liveInterface(t)
	if os.Geteuid() != 0 {
		t.Skip("needs root in the jail")
	}
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	set, err := c.Settings(ctx)
	if err != nil || !set.Allow {
		t.Fatalf("settings: %v %+v", err, set)
	}

	// Events. Where devd delivers CARP notifications (CARP_EXPECT_DEVD=1)
	// an hour-long poll interval leaves devd as the only trigger;
	// elsewhere the poll fallback must deliver them.
	expectDevd := os.Getenv("CARP_EXPECT_DEVD") == "1"
	poll := time.Second
	if expectDevd {
		poll = time.Hour
	}
	w, err := c.Watch(ctx, WatchOptions{PollInterval: poll})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if e := <-w.Events(); e.Kind != EventSnapshot {
		t.Fatalf("%+v", e)
	}
	cfg := Config{Interface: ifc, VHID: 50, Addresses: []netip.Prefix{pfx("192.0.2.50/24")}}
	res, err := c.Ensure(ctx, cfg, EnsureOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Remove(ctx, res.Key, RemoveOptions{Addresses: cfg.Addresses, RemoveGroup: true})
	gotMaster := false
	timeout := time.After(20 * time.Second)
	for !gotMaster {
		select {
		case e := <-w.Events():
			t.Logf("event %s %v %v->%v (%s)", e.Kind, e.Key, e.Old, e.New, e.Trigger)
			if e.Key == res.Key && e.New == StateMaster {
				gotMaster = true
				if expectDevd && e.Trigger != "devd" {
					t.Errorf("trigger %q, want devd", e.Trigger)
				}
			}
		case <-timeout:
			t.Fatalf("no MASTER event (devd connected: %v)", w.DevdConnected())
		}
	}

	st, err := c.Stats(ctx)
	if err != nil || st.OutputIPv4 == 0 || len(st.Unknown) != 0 {
		t.Errorf("stats: %v %+v", err, st)
	}

	// Demotion: an external contribution (as sysctl(8) would add it) is
	// kept; ours is added and taken back exactly.
	base, err := c.Demotion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sysctl", "net.inet.carp.demotion=7").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	defer exec.Command("sysctl", "net.inet.carp.demotion=-7").Run()
	h, err := c.Demote(ctx, 10, "test")
	if err != nil {
		t.Fatal(err)
	}
	d, _ := c.Demotion(ctx)
	if d.Total != base.Total+17 || d.Owned != 10 || d.Other != base.Total+7 {
		t.Errorf("%+v (base %+v)", d, base)
	}
	if set, _ := c.Settings(ctx); set.Demotion != d.Total {
		t.Errorf("settings demotion %d", set.Demotion)
	}
	if err := h.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.Release(ctx); !errors.Is(err, ErrReleased) {
		t.Error("double release:", err)
	}
	if d, _ := c.Demotion(ctx); d.Total != base.Total+7 || d.Owned != 0 {
		t.Errorf("after release %+v", d)
	}
}

// The pair test orchestrates two VNET jails joined by an epair; it runs on
// the host but acts only through jexec(8) inside those jails, which
// scripts/vnet-test.sh creates and destroys.
type node struct {
	t       *testing.T
	jail    string
	ifc     string
	carpctl string
}

func pairNodes(t *testing.T) (a, b node) {
	if os.Getenv("CARP_LIVE_PAIR") != "1" {
		t.Skip("set by scripts/vnet-test.sh")
	}
	bin := os.Getenv("CARPCTL")
	a = node{t, os.Getenv("CARP_PAIR_A"), os.Getenv("CARP_PAIR_IF_A"), bin}
	b = node{t, os.Getenv("CARP_PAIR_B"), os.Getenv("CARP_PAIR_IF_B"), bin}
	for _, n := range []node{a, b} {
		if !strings.HasPrefix(n.jail, "gocarp") || !strings.HasPrefix(n.ifc, "epair") || bin == "" {
			t.Fatalf("bad pair environment %+v", n)
		}
		// The interface must be inside the jail.
		n.run("ifconfig", n.ifc)
	}
	return a, b
}

func (n node) cmd(args ...string) *exec.Cmd {
	return exec.Command("jexec", append([]string{n.jail}, args...)...)
}

func (n node) run(args ...string) string {
	n.t.Helper()
	out, err := n.cmd(args...).CombinedOutput()
	if err != nil {
		n.t.Fatalf("%s: %v: %v: %s", n.jail, args, err, out)
	}
	return string(out)
}

func (n node) state(vhid int) State {
	n.t.Helper()
	out, err := n.cmd(n.carpctl, "status", n.ifc, strconv.Itoa(vhid), "--json").Output()
	if err != nil {
		return StateUnknown
	}
	var st Status
	json.Unmarshal(out, &st)
	return st.State
}

func (n node) demotion() int {
	n.t.Helper()
	var d DemotionStatus
	json.Unmarshal([]byte(n.run(n.carpctl, "demotion", "--json")), &d)
	return d.Total
}

func waitStates(t *testing.T, what string, want map[*node]map[int]State) {
	t.Helper()
	deadline := time.Now().Add(25 * time.Second)
	for {
		ok, got := true, ""
		for n, m := range want {
			for vhid, s := range m {
				g := n.state(vhid)
				got += n.jail + " vhid " + strconv.Itoa(vhid) + " " + g.String() + "; "
				if g != s {
					ok = false
				}
			}
		}
		if ok {
			t.Logf("%s %s: %s", time.Now().UTC().Format("15:04:05.000"), what, got)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %s", what, got)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// maintenance starts carpctl maintenance in a jail and returns its first
// report and a stop function.
func (n node) maintenance(wait string, groups ...int) (MaintenanceResult, func()) {
	n.t.Helper()
	args := []string{n.carpctl, "maintenance", "--peer-confirmed", "--wait", wait, "--json"}
	for _, g := range groups {
		args = append(args, "--group", n.ifc+":"+strconv.Itoa(g))
	}
	cmd := n.cmd(args...)
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		n.t.Fatal(err)
	}
	var res MaintenanceResult
	if err := json.NewDecoder(stdout).Decode(&res); err != nil {
		cmd.Process.Kill()
		n.t.Fatal("maintenance report:", err)
	}
	return res, func() {
		cmd.Process.Signal(syscall.SIGTERM)
		go io.Copy(io.Discard, stdout)
		if err := cmd.Wait(); err != nil {
			n.t.Errorf("maintenance exit: %v", err)
		}
	}
}

func TestNativePair(t *testing.T) {
	a, b := pairNodes(t)
	dir := t.TempDir()
	secret := filepath.Join(dir, "key")
	if err := os.WriteFile(secret, []byte("pair-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := func(n node, vhid, skew int, vip string) string {
		p := filepath.Join(dir, n.jail+strconv.Itoa(vhid)+".json")
		b, _ := json.Marshal(map[string]any{"interface": n.ifc, "vhid": vhid, "advskew": skew, "addresses": []string{vip}})
		os.WriteFile(p, b, 0o644)
		return p
	}
	a.run("ifconfig", a.ifc, "inet", "10.77.0.1/24")
	b.run("ifconfig", b.ifc, "inet", "10.77.0.2/24")
	for _, n := range []node{a, b} {
		n.run("sysctl", "net.inet.carp.preempt=1")
	}
	// vhid 10 prefers A, vhid 20 prefers B.
	a.run(a.carpctl, "configure", "--file", conf(a, 10, 0, "10.77.0.10/24"), "--secret-file", secret, "--apply")
	a.run(a.carpctl, "configure", "--file", conf(a, 20, 100, "10.77.0.20/24"), "--secret-file", secret, "--apply")
	b.run(b.carpctl, "configure", "--file", conf(b, 10, 100, "10.77.0.10/24"), "--secret-file", secret, "--apply")
	b.run(b.carpctl, "configure", "--file", conf(b, 20, 0, "10.77.0.20/24"), "--secret-file", secret, "--apply")

	// Watch on B for the whole test.
	expectDevd := os.Getenv("CARP_EXPECT_DEVD") == "1"
	wargs := []string{b.carpctl, "watch", "--json", "--poll", "250ms"}
	diag := os.Getenv("CARP_PAIR_DEVD_DIAG") == "1"
	if !expectDevd && !diag {
		wargs = append(wargs, "--no-devd") // test the poll fallback alone
	}
	watch := b.cmd(wargs...)
	wout, _ := watch.StdoutPipe()
	watch.Stderr = os.Stderr
	if err := watch.Start(); err != nil {
		t.Fatal(err)
	}
	var events []Event
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		sc := bufio.NewScanner(wout)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				events = append(events, e)
			}
		}
	}()

	steady := map[*node]map[int]State{&a: {10: StateMaster, 20: StateBackup}, &b: {10: StateBackup, 20: StateMaster}}
	waitStates(t, "steady", steady)

	// Maintenance on A: B takes vhid 10; A's demotion covers every group.
	res, stop := a.maintenance("20s", 10)
	if len(res.Relinquished) != 1 || len(res.StillMaster) != 0 {
		t.Errorf("maintenance: %+v", res)
	}
	waitStates(t, "A in maintenance", map[*node]map[int]State{&a: {10: StateBackup, 20: StateBackup}, &b: {10: StateMaster, 20: StateMaster}})
	if d := a.demotion(); d != MaxDemotion {
		t.Errorf("A demotion %d", d)
	}
	stop()
	if d := a.demotion(); d != 0 {
		t.Errorf("A demotion after release %d", d)
	}
	waitStates(t, "A back (preempt)", steady)

	// Without preemption on B, maintenance on A cannot hand over.
	b.run("sysctl", "net.inet.carp.preempt=0")
	res, stop = a.maintenance("4s", 10)
	if len(res.StillMaster) != 1 {
		t.Errorf("maintenance without peer preemption: %+v", res)
	}
	stop()
	b.run("sysctl", "net.inet.carp.preempt=1")
	waitStates(t, "steady again", steady)

	// Link failure on A: B takes over; A takes vhid 10 back when the link
	// returns.
	a.run("ifconfig", a.ifc, "down")
	waitStates(t, "A link down", map[*node]map[int]State{&b: {10: StateMaster, 20: StateMaster}})
	a.run("ifconfig", a.ifc, "up")
	waitStates(t, "A link up", steady)

	if diag || os.Getenv("CARP_PAIR_WATCH_DUMP") == "1" {
		watch.Process.Signal(syscall.SIGQUIT) // goroutine dump on stderr
	} else {
		watch.Process.Signal(syscall.SIGTERM)
	}
	watch.Wait()
	<-collected
	devd, b10master := 0, 0
	for _, e := range events {
		t.Logf("B event %s %s vhid %d %v->%v trigger %s %s%s", e.At.Format("15:04:05.000"), e.Kind, e.Key.VHID, e.Old, e.New, e.Trigger, e.Reason, e.Error)
		if e.Trigger == "devd" {
			devd++
		}
		if e.Kind == EventState && e.Key.VHID == 10 && e.New == StateMaster {
			b10master++
		}
	}
	// With devd every transition triggers a read; polling alone may
	// coalesce a short MASTER period (documented), so then one suffices.
	wantMaster := 1
	if expectDevd {
		wantMaster = 2
	}
	if len(events) == 0 || events[0].Kind != EventSnapshot || b10master < wantMaster || (expectDevd && devd == 0) {
		t.Errorf("events: %d (devd-triggered %d, B vhid 10 to MASTER %d)", len(events), devd, b10master)
	}
	t.Logf("B saw %d events, %d triggered by devd", len(events), devd)

	var stats Stats
	json.Unmarshal([]byte(b.run(b.carpctl, "stats", "--json")), &stats)
	if stats.InputIPv4 == 0 || stats.OutputIPv4 == 0 {
		t.Errorf("B stats %+v", stats)
	}
	writePairEvidence(t, events, stats)
}

func writePairEvidence(t *testing.T, events []Event, stats Stats) {
	path := os.Getenv("CARP_PAIR_EVIDENCE")
	if path == "" {
		return
	}
	var seen []string
	for _, e := range events {
		if e.Kind == EventState {
			seen = append(seen, "vhid "+strconv.Itoa(int(e.Key.VHID))+" "+e.Old.String()+" -> "+e.New.String()+" ("+e.Trigger+")")
		}
	}
	ev := map[string]any{
		"release": sysctlValue(t, "kern.osrelease"),
		"checked": []string{
			"two VNET jails joined by an epair, vhid 10 preferring A and 20 preferring B, preempt on",
			"maintenance on A (demotion 240): B takes vhid 10; release: A takes it back",
			"maintenance with peer preemption off: not relinquished, reported",
			"link down on A: B takes over; link up: A takes vhid 10 back",
			"events on B from carpctl watch (devd-triggered reads, poll fallback)",
		},
		"b_state_events": seen,
		"b_stats":        stats,
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(ev)
	os.WriteFile(path, []byte(buf.String()), 0o644)
}
