package carp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultDevdSocket is devd(8)'s event socket.
const DefaultDevdSocket = "/var/run/devd.seqpacket.pipe"

// EventKind says what an Event reports.
type EventKind string

// Event kinds.
const (
	// EventSnapshot carries every group (Groups). It is sent first, and
	// again after any gap in which changes may have been missed: devd
	// reconnected, or a read failed and then recovered.
	EventSnapshot EventKind = "snapshot"
	// EventState: a group's state changed from Old to New.
	EventState EventKind = "state"
	// EventAdded and EventRemoved: a group appeared or disappeared.
	EventAdded   EventKind = "added"
	EventRemoved EventKind = "removed"
	// EventError: reading failed; the watch continues and sends a snapshot
	// when reading works again.
	EventError EventKind = "error"
)

// Event is one observation. Every event comes from reading the kernel's
// groups: devd notifications only trigger the read, since they name an
// interface without its VNET. Transitions faster than a read are
// coalesced: Old is the last state observed.
type Event struct {
	Kind      EventKind `json:"kind"`
	Key       GroupKey  `json:"key,omitzero"`
	Interface string    `json:"interface,omitempty"`
	Old       State     `json:"old,omitempty"`
	New       State     `json:"new,omitempty"`
	Status    *Status   `json:"status,omitempty"`
	Groups    []Status  `json:"groups,omitempty"`
	// Trigger is what caused the read: "start", "devd", "poll", "resync".
	Trigger string    `json:"trigger"`
	Reason  string    `json:"reason,omitempty"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
}

// WatchOptions control Watch.
type WatchOptions struct {
	// PollInterval bounds how long a change can go unnoticed when devd is
	// unavailable or a notification is lost. Default 2s, at least 100ms.
	PollInterval time.Duration
	// DevdSocket is devd's seqpacket socket; default DefaultDevdSocket.
	DevdSocket string
	// NoDevd polls only.
	NoDevd bool
	// Buffer is the event channel's capacity; default 16. The watch
	// blocks while the channel is full; no event is dropped.
	Buffer int
}

// Watcher delivers events until its context ends or Close is called.
type Watcher struct {
	events chan Event
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	devd   bool
	resync atomic.Bool // a gap: the next read sends a snapshot
}

// Events returns the event channel; it is closed when the watch ends.
func (w *Watcher) Events() <-chan Event { return w.events }

// Close stops the watch and waits for it to end.
func (w *Watcher) Close() {
	w.cancel()
	<-w.done
}

// DevdConnected reports whether devd notifications are being received.
func (w *Watcher) DevdConnected() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.devd
}

// Watch reports CARP group changes. It reads every group at once (the
// first event is a snapshot), then again on each devd CARP notification
// and at least every PollInterval, and reports the differences.
func (c *Client) Watch(ctx context.Context, opts WatchOptions) (*Watcher, error) {
	if opts.PollInterval == 0 {
		opts.PollInterval = 2 * time.Second
	}
	if opts.PollInterval < 100*time.Millisecond {
		return nil, opErr("watch", "", errors.Join(ErrInvalid, errors.New("poll interval below 100ms")))
	}
	if opts.DevdSocket == "" {
		opts.DevdSocket = DefaultDevdSocket
	}
	if opts.Buffer <= 0 {
		opts.Buffer = 16
	}
	groups, err := c.List(ctx)
	if err != nil {
		return nil, opErr("watch", "", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	w := &Watcher{events: make(chan Event, opts.Buffer), cancel: cancel, done: make(chan struct{})}
	triggers := make(chan string, 1)
	var wg sync.WaitGroup
	if !opts.NoDevd {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.followDevd(ctx, w, opts, triggers)
		}()
	}
	go func() {
		defer close(w.done)
		defer close(w.events)
		defer wg.Wait()
		defer cancel()
		c.watchLoop(ctx, w, opts, groups, triggers)
	}()
	return w, nil
}

// readTimeout bounds one read of the groups during a watch.
func readTimeout(poll time.Duration) time.Duration { return max(5*time.Second, 2*poll) }

func (c *Client) watchLoop(ctx context.Context, w *Watcher, opts WatchOptions, prev []Status, triggers <-chan string) {
	send := func(e Event) bool {
		e.At = c.now()
		select {
		case w.events <- e:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if !send(Event{Kind: EventSnapshot, Groups: prev, Trigger: "start"}) {
		return
	}
	tick := time.NewTicker(opts.PollInterval)
	defer tick.Stop()
	failed := false
	for {
		trigger := "poll"
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case trigger = <-triggers:
		}
		// A read that does not finish becomes an error (and a snapshot
		// once reading works), never a silent stall.
		rctx, rcancel := context.WithTimeout(ctx, readTimeout(opts.PollInterval))
		cur, err := c.List(rctx)
		rcancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failed = true
			if !send(Event{Kind: EventError, Trigger: trigger, Error: err.Error()}) {
				return
			}
			continue
		}
		if w.resync.Swap(false) {
			trigger = "resync"
		}
		if failed || trigger == "resync" {
			reason := "devd reconnected"
			if failed {
				reason = "reading recovered after an error"
			}
			failed = false
			prev = cur
			if !send(Event{Kind: EventSnapshot, Groups: cur, Trigger: trigger, Reason: reason}) {
				return
			}
			continue
		}
		for _, e := range diff(prev, cur) {
			e.Trigger = trigger
			if !send(e) {
				return
			}
		}
		prev = cur
	}
}

// diff reports what changed between two snapshots, ordered as cur (then
// removals).
func diff(prev, cur []Status) []Event {
	old := map[GroupKey]Status{}
	for _, s := range prev {
		old[s.Key] = s
	}
	var out []Event
	seen := map[GroupKey]bool{}
	for _, s := range cur {
		seen[s.Key] = true
		st := s
		o, ok := old[s.Key]
		switch {
		case !ok:
			out = append(out, Event{Kind: EventAdded, Key: s.Key, Interface: s.Interface, New: s.State, Status: &st})
		case o.State != s.State:
			out = append(out, Event{Kind: EventState, Key: s.Key, Interface: s.Interface, Old: o.State, New: s.State, Status: &st})
		}
	}
	for _, s := range prev {
		if !seen[s.Key] {
			out = append(out, Event{Kind: EventRemoved, Key: s.Key, Interface: s.Interface, Old: s.State})
		}
	}
	return out
}

// followDevd reads devd's CARP notifications and turns them into
// triggers. After a disconnection it reconnects (backing off up to the
// poll interval, at least 1s) and asks for a resync, since notifications
// may have been lost meanwhile.
func (c *Client) followDevd(ctx context.Context, w *Watcher, opts WatchOptions, triggers chan<- string) {
	trigger := func(t string) {
		select {
		case triggers <- t:
		default: // a read is already pending
		}
	}
	setConnected := func(v bool) {
		w.mu.Lock()
		w.devd = v
		w.mu.Unlock()
	}
	backoff := 100 * time.Millisecond
	first := true
	for ctx.Err() == nil {
		conn, err := c.dialDevd(ctx, opts.DevdSocket)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, max(opts.PollInterval, time.Second))
			continue
		}
		backoff = 100 * time.Millisecond
		setConnected(true)
		if !first {
			// Set before triggering, so a pending trigger also resyncs.
			w.resync.Store(true)
			trigger("resync")
		}
		first = false
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		readDevd(conn, func(n devdNotice) {
			if n.system == "CARP" {
				trigger("devd")
			}
		})
		stop()
		conn.Close()
		setConnected(false)
	}
}

type devdNotice struct {
	system, subsystem, typ string
}

// readDevd reads devd messages until the connection fails. Notify
// messages look like "!system=CARP subsystem=42@em0 type=MASTER".
func readDevd(r io.Reader, fn func(devdNotice)) {
	br := bufio.NewReaderSize(r, 8192)
	for {
		line, err := br.ReadString('\n')
		if len(line) > 8192 {
			return
		}
		if n, ok := parseDevd(line); ok {
			fn(n)
		}
		if err != nil {
			return
		}
	}
}

func parseDevd(line string) (devdNotice, bool) {
	line = strings.TrimRight(line, "\n")
	if !strings.HasPrefix(line, "!") {
		return devdNotice{}, false
	}
	var n devdNotice
	for _, f := range strings.Fields(line[1:]) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		switch k {
		case "system":
			n.system = v
		case "subsystem":
			n.subsystem = v
		case "type":
			n.typ = v
		}
	}
	return n, n.system != ""
}

func dialDevd(ctx context.Context, path string) (io.ReadCloser, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unixpacket", path)
}
