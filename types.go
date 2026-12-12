package carp

import (
	"fmt"
	"net/netip"
	"time"
)

// GroupKey identifies a CARP group: the interface index and the virtual
// host ID. The index, not the name, is the identity: an interface can be
// renamed.
type GroupKey struct {
	InterfaceIndex uint32 `json:"interface_index"`
	VHID           uint8  `json:"vhid"`
}

// String formats the key for messages.
func (k GroupKey) String() string { return fmt.Sprintf("ifindex %d vhid %d", k.InterfaceIndex, k.VHID) }

// State is a group's CARP state.
type State uint8

// States, as carp(4) reports them.
const (
	StateUnknown State = iota // not reported, or a value this package does not know
	StateInit
	StateBackup
	StateMaster
)

// String returns the state name, as ifconfig(8) prints it.
func (s State) String() string {
	switch s {
	case StateInit:
		return "INIT"
	case StateBackup:
		return "BACKUP"
	case StateMaster:
		return "MASTER"
	}
	return "UNKNOWN"
}

// MarshalText renders the state name.
func (s State) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText parses a state name.
func (s *State) UnmarshalText(b []byte) error {
	for _, v := range []State{StateUnknown, StateInit, StateBackup, StateMaster} {
		if v.String() == string(b) {
			*s = v
			return nil
		}
	}
	return fmt.Errorf("%w: state %q", ErrInvalid, b)
}

// Protocol is the redundancy protocol of a group. This package configures
// CARP groups; VRRPv3 groups (FreeBSD 15) are reported only.
type Protocol string

// Protocols.
const (
	ProtocolCARP   Protocol = "carp"
	ProtocolVRRPv3 Protocol = "vrrpv3"
)

// SecretState says whether a group has an authentication key. The key
// itself is never returned.
type SecretState string

// Secret states. The kernel reports the key only to privileged callers,
// so an unprivileged read gives SecretUnknown.
const (
	SecretSet     SecretState = "set"
	SecretUnset   SecretState = "unset"
	SecretUnknown SecretState = "unknown"
)

// Default advertisement destinations (multicast).
var (
	DefaultPeer4 = netip.MustParseAddr("224.0.0.18")
	DefaultPeer6 = netip.MustParseAddr("ff02::12")
)

// Status is a group as observed at ObservedAt. Snapshots may race with
// state transitions.
type Status struct {
	Key       GroupKey       `json:"key"`
	Interface string         `json:"interface"` // name at observation time
	Protocol  Protocol       `json:"protocol"`
	State     State          `json:"state"`
	AdvBase   uint8          `json:"advbase,omitempty"` // seconds (CARP)
	AdvSkew   uint8          `json:"advskew"`           // CARP
	Peer4     netip.Addr     `json:"peer4,omitzero"`    // advertisement destination; multicast unless unicast was set
	Peer6     netip.Addr     `json:"peer6,omitzero"`
	Secret    SecretState    `json:"secret"`
	Addresses []netip.Prefix `json:"addresses"` // addresses bound to this VHID
	// VRRP fields (FreeBSD 15 VRRPv3 groups).
	VRRPPriority      uint8     `json:"vrrp_priority,omitempty"`
	VRRPIntervalCenti uint16    `json:"vrrp_interval_centiseconds,omitempty"`
	ObservedAt        time.Time `json:"observed_at"`
}

// Config is the desired state of one CARP group.
type Config struct {
	Interface string `json:"interface"` // existing Ethernet, VLAN or bridge interface
	VHID      uint8  `json:"vhid"`      // 1..255, unique on the shared segment
	AdvBase   uint8  `json:"advbase"`   // seconds, 1..255; 0 means 1
	AdvSkew   uint8  `json:"advskew"`   // 0..254; lower is preferred
	// Addresses are the virtual addresses bound to the VHID. At least one
	// is required: carp(4) cannot delete a group, it disappears with its
	// last address.
	Addresses []netip.Prefix `json:"addresses"`
	// Peer4 and Peer6 send advertisements to a unicast peer instead of
	// the multicast default.
	Peer4 netip.Addr `json:"peer4,omitzero"`
	Peer6 netip.Addr `json:"peer6,omitzero"`
	// Secret is the authentication key; nil means none. It never appears
	// in output.
	Secret *Secret `json:"-"`
	// SecretRevision is an application label for the secret, reported
	// back in results; it is never sent to the kernel.
	SecretRevision string `json:"secret_revision,omitempty"`
}

// Capabilities describe what the running system offers.
type Capabilities struct {
	Netlink bool `json:"netlink"` // netlink(4) is available
	CARP    bool `json:"carp"`    // carp(4) is loaded (its netlink family exists)
	// Reason explains a missing capability.
	Reason string `json:"reason,omitempty"`
	// FamilyVersion is the carp netlink family version.
	FamilyVersion uint32 `json:"family_version,omitempty"`
}

// StepOp is one kind of change.
type StepOp string

// Change kinds.
const (
	OpCreateGroup   StepOp = "create-group"
	OpUpdateGroup   StepOp = "update-group"
	OpAddAddress    StepOp = "add-address"
	OpRemoveAddress StepOp = "remove-address"
)

// StepStatus is the outcome of one change.
type StepStatus string

// Change outcomes.
const (
	StepPlanned        StepStatus = "planned"         // dry run: would be done
	StepApplied        StepStatus = "applied"         // done and read back
	StepFailed         StepStatus = "failed"          // not done; nothing changed
	StepSkipped        StepStatus = "skipped"         // not attempted after an earlier failure
	StepRolledBack     StepStatus = "rolled-back"     // done, then undone after a later failure
	StepRollbackFailed StepStatus = "rollback-failed" // done; undoing failed
	StepNotRolledBack  StepStatus = "not-rolled-back" // done; cannot be undone (see Recovery)
	StepIndeterminate  StepStatus = "indeterminate"   // the outcome is unknown: read the state
)

// Step is one change and its outcome.
type Step struct {
	Op       StepOp       `json:"op"`
	Key      GroupKey     `json:"key"`
	Address  netip.Prefix `json:"address,omitzero"`
	Changes  []string     `json:"changes,omitempty"` // for group steps: "advskew 0 -> 100", "secret"
	Status   StepStatus   `json:"status"`
	Error    string       `json:"error,omitempty"`
	Recovery string       `json:"recovery,omitempty"`
}

// Result reports Ensure or Remove.
type Result struct {
	Key            GroupKey `json:"key"`
	DryRun         bool     `json:"dry_run"`
	Changed        bool     `json:"changed"` // the system was changed
	Steps          []Step   `json:"steps"`
	SecretRevision string   `json:"secret_revision,omitempty"`
	// Foreign lists addresses bound to the VHID that the configuration
	// does not name; they are left alone.
	Foreign []netip.Prefix `json:"foreign,omitempty"`
}

// EnsureOptions control Ensure.
type EnsureOptions struct {
	// DryRun reads and plans, and writes nothing.
	DryRun bool
	// AllowSecretChange permits giving an existing group a different key
	// (or a key it did not have). A key change breaks the pair until the
	// peer has the same key, so it is never implicit.
	AllowSecretChange bool
}

// RemoveOptions control Remove. Only listed addresses are removed.
type RemoveOptions struct {
	// Addresses to remove; each must be bound to the group's VHID.
	Addresses []netip.Prefix
	// RemoveGroup permits removing the group's last addresses, which
	// destroys the group. Every address of the group must then be
	// listed.
	RemoveGroup bool
	// DryRun plans and writes nothing.
	DryRun bool
}
