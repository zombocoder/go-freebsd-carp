package carp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zombocoder/go-freebsd-sysctl"
	"github.com/zombocoder/go-freebsd-sysctl/sysctltest"
)

const rw = sysctl.FlagRead | sysctl.FlagWrite

// carpSysctls is the carp(4) sysctl tree; demotion writes add, as in
// carp_demote_adj_sysctl.
func carpSysctls(t *testing.T, c *Client) *sysctltest.Tree {
	t.Helper()
	tree := sysctltest.New()
	tree.AddInt(sysAllow, sysctl.KindInt, 1, rw)
	tree.AddInt(sysPreempt, sysctl.KindInt, 0, rw)
	tree.AddInt(sysLog, sysctl.KindInt, 1, rw)
	tree.AddInt(sysDSCP, sysctl.KindInt, 56, rw)
	tree.AddInt(sysDemotion, sysctl.KindInt, 0, rw)
	tree.AddInt(sysSendErrFactor, sysctl.KindInt, 1, rw)
	tree.AddInt(sysIfDownFactor, sysctl.KindInt, 240, rw)
	stats := make([]byte, 17*8)
	for i := 0; i < 17; i++ {
		binary.NativeEndian.PutUint64(stats[8*i:], uint64(i+1))
	}
	tree.AddOpaque(sysStats, stats, sysctl.FlagRead)
	tree.SetWriteFilter(func(name string, data []byte) ([]byte, error) {
		if name != sysDemotion {
			return data, nil
		}
		cur, _ := tree.Raw(sysDemotion)
		v := int32(binary.NativeEndian.Uint32(cur)) + int32(binary.NativeEndian.Uint32(data))
		out := make([]byte, 4)
		binary.NativeEndian.PutUint32(out, uint32(v))
		return out, nil
	})
	s, err := sysctl.New(sysctl.WithBackend(tree))
	if err != nil {
		t.Fatal(err)
	}
	c.sys = s
	return tree
}

func demotionOf(t *testing.T, tree *sysctltest.Tree) int32 {
	raw, _ := tree.Raw(sysDemotion)
	return int32(binary.NativeEndian.Uint32(raw))
}

func TestSettingsAndStats(t *testing.T) {
	c := newWithBackend(newFake())
	if _, err := c.Settings(ctx); !errors.Is(err, ErrUnsupported) {
		t.Error("without sysctl:", err)
	}
	tree := carpSysctls(t, c)
	s, err := c.Settings(ctx)
	if err != nil || !s.Allow || s.Preempt || s.DSCP != 56 || s.InterfaceDownDemotionFactor != 240 {
		t.Fatal(err, s)
	}
	st, err := c.Stats(ctx)
	if err != nil || st.InputIPv4 != 1 || st.Preemptions != 16 || len(st.Unknown) != 1 || st.Unknown[0] != 17 {
		t.Fatal(err, st)
	}
	tree.Put(sysStats, make([]byte, 15*8))
	if _, err := c.Stats(ctx); !errors.Is(err, ErrABI) {
		t.Error("short stats:", err)
	}
	tree.Remove(sysPreempt)
	if _, err := c.Settings(ctx); !errors.Is(err, ErrUnsupported) {
		t.Error("carp not loaded:", err)
	}
}

func TestDemotionHandles(t *testing.T) {
	c := newWithBackend(newFake())
	tree := carpSysctls(t, c)
	// Somebody else (the kernel: an interface went down) contributes.
	tree.Put(sysDemotion, sysctltest.Encode(sysctl.KindInt, 240))

	for _, bad := range []int{0, 241, -241} {
		if _, err := c.Demote(ctx, bad, "x"); !errors.Is(err, ErrInvalid) {
			t.Errorf("delta %d: %v", bad, err)
		}
	}
	var wg sync.WaitGroup
	hs := make([]*DemotionHandle, 10)
	for i := range hs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, err := c.Demote(ctx, 10, "test")
			if err != nil {
				t.Error(err)
			}
			hs[i] = h
		}()
	}
	wg.Wait()
	st, err := c.Demotion(ctx)
	if err != nil || st.Total != 340 || st.Owned != 100 || st.Other != 240 {
		t.Fatal(err, st)
	}
	for _, h := range hs {
		if err := h.Release(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := hs[0].Release(ctx); !errors.Is(err, ErrReleased) {
		t.Error("double release:", err)
	}
	if got := demotionOf(t, tree); got != 240 {
		t.Errorf("external contribution not preserved: %d", got)
	}

	// A kernel rejection adds nothing and gives no handle.
	tree.SetHook(func(op sysctltest.Op, name string) error {
		if op == sysctltest.OpWrite {
			return syscall.EPERM
		}
		return nil
	})
	if h, err := c.Demote(ctx, 5, "x"); h != nil || !errors.Is(err, ErrPermission) {
		t.Error(h, err)
	}
	// An unexplained failure is indeterminate: the handle cannot simply
	// be released.
	tree.SetHook(func(op sysctltest.Op, name string) error {
		if op == sysctltest.OpWrite {
			return errors.New("lost")
		}
		return nil
	})
	h, err := c.Demote(ctx, 5, "x")
	if !errors.Is(err, ErrIndeterminate) || h == nil || h.State() != HandleIndeterminate {
		t.Fatal(h, err)
	}
	tree.SetHook(nil)
	if err := h.Release(ctx); !errors.Is(err, ErrIndeterminate) {
		t.Error(err)
	}
	if st, _ := c.Demotion(ctx); st.Indeterminate != 5 {
		t.Error(st)
	}
	if err := h.Forget(); err != nil || h.State() != HandleReleased {
		t.Error(err)
	}
	if got := demotionOf(t, tree); got != 240 {
		t.Errorf("demotion %d", got)
	}
}

// pipeDevd is a devd socket the test writes notices into.
type pipeDevd struct {
	mu    sync.Mutex
	conns []*io.PipeWriter
	fail  bool
}

func (p *pipeDevd) dial(ctx context.Context, path string) (io.ReadCloser, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail {
		return nil, syscall.ECONNREFUSED
	}
	r, w := io.Pipe()
	p.conns = append(p.conns, w)
	return r, nil
}

func (p *pipeDevd) notify(s string) {
	p.mu.Lock()
	w := p.conns[len(p.conns)-1]
	p.mu.Unlock()
	w.Write([]byte(s))
}

func (p *pipeDevd) drop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.conns[len(p.conns)-1].CloseWithError(io.ErrUnexpectedEOF)
}

func next(t *testing.T, w *Watcher) Event {
	t.Helper()
	select {
	case e, ok := <-w.Events():
		if !ok {
			t.Fatal("watch ended")
		}
		return e
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
	}
	return Event{}
}

func TestWatch(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	devd := &pipeDevd{}
	c.dialDevd = devd.dial
	res, err := c.Ensure(ctx, baseConfig(), EnsureOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// A long poll interval: changes must come from devd triggers.
	w, err := c.Watch(ctx, WatchOptions{PollInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if e := next(t, w); e.Kind != EventSnapshot || len(e.Groups) != 1 || e.Trigger != "start" {
		t.Fatalf("%+v", e)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !w.DevdConnected() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	k.setState(1, 10, 2)
	devd.notify("!system=CARP subsystem=10@em0 type=MASTER\n")
	if e := next(t, w); e.Kind != EventState || e.Old != StateInit || e.New != StateMaster || e.Key != res.Key || e.Trigger != "devd" {
		t.Fatalf("%+v", e)
	}
	// Other systems' notices trigger nothing.
	devd.notify("!system=IFNET subsystem=em0 type=LINK_UP\n")

	// A gap: devd goes away; after reconnecting the watch resyncs.
	k.setState(1, 10, 1)
	devd.drop()
	e := next(t, w)
	if e.Kind != EventSnapshot || e.Trigger != "resync" || e.Groups[0].State != StateBackup {
		t.Fatalf("%+v", e)
	}

	// A gap while a trigger is already pending still yields a snapshot.
	w.resync.Store(true)
	devd.notify("!system=CARP subsystem=10@em0 type=BACKUP\n")
	if e := next(t, w); e.Kind != EventSnapshot || e.Trigger != "resync" {
		t.Fatalf("%+v", e)
	}

	// A group removed.
	c.Remove(ctx, res.Key, RemoveOptions{Addresses: baseConfig().Addresses, RemoveGroup: true})
	devd.notify("!system=CARP subsystem=10@em0 type=INIT\n")
	if e := next(t, w); e.Kind != EventRemoved || e.Key != res.Key {
		t.Fatalf("%+v", e)
	}
}

func TestWatchPollsWithoutDevd(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	devd := &pipeDevd{fail: true}
	c.dialDevd = devd.dial
	w, err := c.Watch(ctx, WatchOptions{PollInterval: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if e := next(t, w); e.Kind != EventSnapshot || len(e.Groups) != 0 {
		t.Fatalf("%+v", e)
	}
	c.Ensure(ctx, baseConfig(), EnsureOptions{})
	if e := next(t, w); e.Kind != EventAdded || e.Trigger != "poll" || e.Status.State != StateInit {
		t.Fatalf("%+v", e)
	}
	// A read failure, then recovery with a snapshot.
	k.mu.Lock()
	k.faults["addresses"] = fault{n: k.calls["addresses"] + 1, err: syscall.ENOBUFS}
	k.mu.Unlock()
	if e := next(t, w); e.Kind != EventError || !strings.Contains(e.Error, "no buffer") {
		t.Fatalf("%+v", e)
	}
	if e := next(t, w); e.Kind != EventSnapshot || !strings.Contains(e.Reason, "recovered") {
		t.Fatalf("%+v", e)
	}
	if w.DevdConnected() {
		t.Error("devd connected")
	}
	if _, err := c.Watch(ctx, WatchOptions{PollInterval: time.Millisecond}); !errors.Is(err, ErrInvalid) {
		t.Error(err)
	}
}

func TestWatchEndsWithContext(t *testing.T) {
	c := newWithBackend(newFake())
	c.dialDevd = (&pipeDevd{}).dial
	cctx, cancel := context.WithCancel(ctx)
	w, err := c.Watch(cctx, WatchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	for range w.Events() {
	}
	w.Close() // idempotent after the end
}

func TestParseDevd(t *testing.T) {
	n, ok := parseDevd("!system=CARP subsystem=42@vlan10 type=BACKUP\n")
	if !ok || n.system != "CARP" || n.subsystem != "42@vlan10" || n.typ != "BACKUP" {
		t.Error(n)
	}
	for _, s := range []string{"+uhub0 at ...", "", "!", "!garbage"} {
		if _, ok := parseDevd(s); ok {
			t.Errorf("parsed %q", s)
		}
	}
}

func TestMaintenance(t *testing.T) {
	k := newFake()
	c := newWithBackend(k)
	tree := carpSysctls(t, c)
	res, _ := c.Ensure(ctx, baseConfig(), EnsureOptions{})
	k.setState(1, 10, 2) // MASTER
	ready := func(context.Context) error { return nil }

	if _, _, err := c.EnterMaintenance(ctx, MaintenanceOptions{Groups: []GroupKey{res.Key}}); !errors.Is(err, ErrInvalid) {
		t.Error("no PeerReady:", err)
	}
	if _, _, err := c.EnterMaintenance(ctx, MaintenanceOptions{PeerReady: ready}); !errors.Is(err, ErrInvalid) {
		t.Error("no groups:", err)
	}
	notReady := func(context.Context) error { return errors.New("peer health check failed") }
	if _, _, err := c.EnterMaintenance(ctx, MaintenanceOptions{Groups: []GroupKey{res.Key}, PeerReady: notReady}); err == nil || demotionOf(t, tree) != 0 {
		t.Error("demoted although the peer is not ready:", err)
	}

	// The peer does not take over (preempt off): demotion stays held.
	m, r, err := c.EnterMaintenance(ctx, MaintenanceOptions{Groups: []GroupKey{res.Key}, PeerReady: ready, Wait: 300 * time.Millisecond, PollInterval: 50 * time.Millisecond})
	if !errors.Is(err, ErrNotRelinquished) || m == nil || len(r.StillMaster) != 1 || demotionOf(t, tree) != MaxDemotion {
		t.Fatal(err, r)
	}
	if err := m.Exit(ctx); err != nil || demotionOf(t, tree) != 0 {
		t.Fatal(err)
	}

	// The peer takes over shortly after the demotion.
	tree.SetHook(func(op sysctltest.Op, name string) error {
		if op == sysctltest.OpWrite && name == sysDemotion {
			go func() { time.Sleep(100 * time.Millisecond); k.setState(1, 10, 1) }()
		}
		return nil
	})
	m, r, err = c.EnterMaintenance(ctx, MaintenanceOptions{Groups: []GroupKey{res.Key}, PeerReady: ready, Delta: 50, PollInterval: 20 * time.Millisecond})
	if err != nil || len(r.Relinquished) != 1 || r.Delta != 50 || demotionOf(t, tree) != 50 {
		t.Fatal(err, r)
	}
	tree.SetHook(nil)
	if err := m.Exit(ctx); err != nil || demotionOf(t, tree) != 0 {
		t.Fatal(err)
	}
	if err := m.Exit(ctx); !errors.Is(err, ErrReleased) {
		t.Error(err)
	}
}
