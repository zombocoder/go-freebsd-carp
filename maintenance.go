package carp

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrNotRelinquished: after demotion, some groups were still MASTER when
// the wait ended (the peer did not take over: it is absent, not ready, or
// has net.inet.carp.preempt off).
var ErrNotRelinquished = errors.New("carp: master role not relinquished")

// MaintenanceOptions control EnterMaintenance.
type MaintenanceOptions struct {
	// Groups must leave MASTER for maintenance to be entered. At least
	// one is required.
	Groups []GroupKey
	// PeerReady is the application's confirmation that the peer can take
	// over (for example its health checks pass and it is BACKUP for the
	// same groups). It is required: readiness is never assumed. Any error
	// aborts before anything changes.
	PeerReady func(ctx context.Context) error
	// Delta is the demotion to add; default MaxDemotion, which makes this
	// node the least preferred whatever its advskew.
	Delta int
	// Wait bounds the wait for the groups to leave MASTER; default 30s.
	Wait time.Duration
	// PollInterval is how often the groups are read while waiting;
	// default 250ms.
	PollInterval time.Duration
}

// Maintenance is a held demotion taken for maintenance.
type Maintenance struct {
	c      *Client
	handle *DemotionHandle
	groups []GroupKey
}

// MaintenanceResult reports the groups' states when the wait ended.
type MaintenanceResult struct {
	Delta        int        `json:"delta"`
	Relinquished []GroupKey `json:"relinquished"` // no longer MASTER
	StillMaster  []GroupKey `json:"still_master,omitempty"`
}

// EnterMaintenance hands the master role to the peer: after PeerReady
// confirms the peer, it adds a demotion (which applies to every group of
// the VNET) and waits until Groups are no longer MASTER.
//
// It does not fence or check the peer itself. If groups are still MASTER
// when the wait ends, it returns the Maintenance (the demotion stays
// held) with an error wrapping ErrNotRelinquished; the caller decides
// whether to wait more or Exit.
func (c *Client) EnterMaintenance(ctx context.Context, opts MaintenanceOptions) (*Maintenance, MaintenanceResult, error) {
	var res MaintenanceResult
	if len(opts.Groups) == 0 {
		return nil, res, opErr("maintenance", "", fmt.Errorf("%w: name the groups that must leave MASTER", ErrInvalid))
	}
	if opts.PeerReady == nil {
		return nil, res, opErr("maintenance", "", fmt.Errorf("%w: PeerReady is required; peer readiness is never assumed", ErrInvalid))
	}
	if opts.Delta == 0 {
		opts.Delta = MaxDemotion
	}
	if opts.Delta < 0 {
		return nil, res, opErr("maintenance", "", fmt.Errorf("%w: maintenance needs a positive demotion", ErrInvalid))
	}
	if opts.Wait == 0 {
		opts.Wait = 30 * time.Second
	}
	if opts.PollInterval == 0 {
		opts.PollInterval = 250 * time.Millisecond
	}
	res.Delta = opts.Delta
	for _, k := range opts.Groups {
		if _, err := c.Get(ctx, k); err != nil {
			return nil, res, opErr("maintenance", k.String(), err)
		}
	}
	if err := opts.PeerReady(ctx); err != nil {
		return nil, res, opErr("maintenance", "", fmt.Errorf("peer not ready: %w", err))
	}
	h, err := c.Demote(ctx, opts.Delta, "maintenance")
	if err != nil {
		return nil, res, err
	}
	m := &Maintenance{c: c, handle: h, groups: opts.Groups}
	wctx, cancel := context.WithTimeout(ctx, opts.Wait)
	defer cancel()
	for {
		res.Relinquished, res.StillMaster = nil, nil
		for _, k := range opts.Groups {
			st, err := c.Get(wctx, k)
			if err == nil && st.State != StateMaster {
				res.Relinquished = append(res.Relinquished, k)
			} else {
				res.StillMaster = append(res.StillMaster, k)
			}
		}
		if len(res.StillMaster) == 0 {
			return m, res, nil
		}
		select {
		case <-wctx.Done():
			return m, res, opErr("maintenance", "", fmt.Errorf("%w: %d groups still MASTER (is the peer up, BACKUP and preempting?)", ErrNotRelinquished, len(res.StillMaster)))
		case <-time.After(opts.PollInterval):
		}
	}
}

// Handle returns the demotion held for maintenance.
func (m *Maintenance) Handle() *DemotionHandle { return m.handle }

// Exit releases the maintenance demotion. Whether this node then takes
// the master role back depends on its own net.inet.carp.preempt.
func (m *Maintenance) Exit(ctx context.Context) error {
	return m.handle.Release(ctx)
}
