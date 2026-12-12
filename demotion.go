package carp

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"syscall"

	"github.com/zombocoder/go-freebsd-sysctl"
)

// MaxDemotion bounds one contribution: carp(4) clamps advskew plus
// demotion to CARP_MAXSKEW (240), so more has no further effect.
const MaxDemotion = 240

// ErrReleased: the demotion handle was already released.
var ErrReleased = errors.New("carp: demotion already released")

// HandleState is the state of a demotion contribution.
type HandleState string

// Handle states.
const (
	HandleHeld          HandleState = "held"          // added to the kernel's demotion
	HandleReleased      HandleState = "released"      // taken back
	HandleIndeterminate HandleState = "indeterminate" // unknown whether the kernel has it
)

// DemotionHandle is one contribution this process added to
// net.inet.carp.demotion. The kernel only keeps the sum of all
// contributions (its own and every process's), so each handle takes back
// exactly what it added and nothing else; there is no reset.
//
// The contribution outlives the process: if it exits without releasing,
// the demotion stays, which keeps a positive demotion on the safe side.
type DemotionHandle struct {
	c      *Client
	delta  int
	reason string
	mu     sync.Mutex
	state  HandleState
}

// Delta is the contribution (positive: less preferred).
func (h *DemotionHandle) Delta() int { return h.delta }

// Reason is the label given to Demote.
func (h *DemotionHandle) Reason() string { return h.reason }

// State reports whether the contribution is held.
func (h *DemotionHandle) State() HandleState {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state
}

// DemotionStatus splits the kernel's demotion into what this Client holds
// and everything else (the kernel's own contributions and other
// processes').
type DemotionStatus struct {
	Total int `json:"total"`
	Owned int `json:"owned"`
	Other int `json:"other"`
	// Indeterminate counts contributions whose write had an unknown
	// outcome; Other may include them.
	Indeterminate int `json:"indeterminate,omitempty"`
}

// Demote adds delta (-MaxDemotion..MaxDemotion, not 0) to the VNET's
// demotion: every CARP group then advertises as if its advskew were that
// much higher (lower for a negative delta). With net.inet.carp.preempt
// set on the peer, a positive demotion hands the master role to it.
func (c *Client) Demote(ctx context.Context, delta int, reason string) (*DemotionHandle, error) {
	done, err := c.use()
	if err != nil {
		return nil, err
	}
	defer done()
	if delta == 0 || delta > MaxDemotion || delta < -MaxDemotion {
		return nil, opErr("demote", "", fmt.Errorf("%w: delta %d: must be -%d..%d and not 0", ErrInvalid, delta, MaxDemotion, MaxDemotion))
	}
	if err := c.sysctlReady(); err != nil {
		return nil, opErr("demote", "", err)
	}
	h := &DemotionHandle{c: c, delta: delta, reason: reason}
	c.demoMu.Lock()
	defer c.demoMu.Unlock()
	if err := c.addDemotion(ctx, delta); err != nil {
		if errors.Is(err, ErrIndeterminate) {
			h.state = HandleIndeterminate
			c.handles[h] = struct{}{}
			return h, opErr("demote", reason, err)
		}
		return nil, opErr("demote", reason, err)
	}
	h.state = HandleHeld
	c.handles[h] = struct{}{}
	return h, nil
}

// Release takes the contribution back. A second Release fails with
// ErrReleased, so a contribution is never subtracted twice. Releasing an
// indeterminate handle fails with ErrIndeterminate: compare
// DemotionStatus with what is expected, then call Forget or Release with
// force.
func (h *DemotionHandle) Release(ctx context.Context) error {
	return h.release(ctx, false)
}

// ReleaseIndeterminate subtracts an indeterminate contribution, for a
// caller who has established that the kernel has it.
func (h *DemotionHandle) ReleaseIndeterminate(ctx context.Context) error {
	return h.release(ctx, true)
}

func (h *DemotionHandle) release(ctx context.Context, force bool) error {
	c := h.c
	done, err := c.use()
	if err != nil {
		return err
	}
	defer done()
	c.demoMu.Lock()
	defer c.demoMu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.state == HandleReleased:
		return opErr("release", h.reason, ErrReleased)
	case h.state == HandleIndeterminate && !force:
		return opErr("release", h.reason, fmt.Errorf("%w: the contribution may not have been added", ErrIndeterminate))
	case h.state == HandleHeld && force:
		return opErr("release", h.reason, fmt.Errorf("%w: the handle is held; use Release", ErrInvalid))
	}
	if err := c.addDemotion(ctx, -h.delta); err != nil {
		if errors.Is(err, ErrIndeterminate) {
			h.state = HandleIndeterminate
		}
		return opErr("release", h.reason, err)
	}
	h.state = HandleReleased
	delete(c.handles, h)
	return nil
}

// Forget drops an indeterminate handle without changing the kernel, for a
// caller who has established that the kernel does not have it.
func (h *DemotionHandle) Forget() error {
	c := h.c
	c.demoMu.Lock()
	defer c.demoMu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.state != HandleIndeterminate {
		return fmt.Errorf("%w: only an indeterminate handle can be forgotten", ErrInvalid)
	}
	h.state = HandleReleased
	delete(c.handles, h)
	return nil
}

// Demotion reads the VNET's demotion and how much of it this Client holds.
func (c *Client) Demotion(ctx context.Context) (DemotionStatus, error) {
	done, err := c.use()
	if err != nil {
		return DemotionStatus{}, err
	}
	defer done()
	if err := c.sysctlReady(); err != nil {
		return DemotionStatus{}, opErr("demotion", "", err)
	}
	c.demoMu.Lock()
	defer c.demoMu.Unlock()
	total, err := c.sys.GetInt(ctx, sysDemotion)
	if err != nil {
		return DemotionStatus{}, opErr("demotion", sysDemotion, notLoaded(err))
	}
	st := DemotionStatus{Total: int(total)}
	for h := range c.handles {
		switch h.state {
		case HandleHeld:
			st.Owned += h.delta
		case HandleIndeterminate:
			st.Indeterminate += h.delta
		}
	}
	st.Other = st.Total - st.Owned
	return st, nil
}

// addDemotion writes a delta: the kernel adds what is written
// (carp_demote_adj_sysctl). The handler adds only after it has the value
// and then succeeds, so a kernel error means nothing was added; any other
// failure is indeterminate. Callers hold demoMu.
func (c *Client) addDemotion(ctx context.Context, delta int) error {
	err := c.sys.SetInt(ctx, sysDemotion, int64(delta))
	if err == nil {
		return nil
	}
	var errno syscall.Errno
	switch {
	case errors.As(err, &errno), errors.Is(err, sysctl.ErrNotFound), errors.Is(err, sysctl.ErrPermission),
		errors.Is(err, sysctl.ErrInvalid), errors.Is(err, sysctl.ErrReadOnly), errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded):
		return notLoaded(err)
	}
	return fmt.Errorf("%w: %w", ErrIndeterminate, err)
}

// notLoaded maps a missing carp sysctl to ErrUnsupported and keeps other
// errors.
func notLoaded(err error) error {
	if errors.Is(err, sysctl.ErrNotFound) {
		return fmt.Errorf("%w: carp(4) is not loaded: %w", ErrUnsupported, err)
	}
	if errors.Is(err, sysctl.ErrPermission) {
		return fmt.Errorf("%w: %w", ErrPermission, err)
	}
	return err
}
