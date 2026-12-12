package carp

import (
	"context"
	"encoding/binary"
	"fmt"
	"time"
)

// carp(4) sysctls (sys/netinet/ip_carp.c). All are per VNET: a process in
// a VNET jail sees and changes only its jail's values.
const (
	sysAllow          = "net.inet.carp.allow"
	sysPreempt        = "net.inet.carp.preempt"
	sysLog            = "net.inet.carp.log"
	sysDSCP           = "net.inet.carp.dscp"
	sysDemotion       = "net.inet.carp.demotion"
	sysSendErrFactor  = "net.inet.carp.senderr_demotion_factor"
	sysIfDownFactor   = "net.inet.carp.ifdown_demotion_factor"
	sysStats          = "net.inet.carp.stats"
	knownStatCounters = 16 // struct carpstats in 14.5 and 15.1
)

// Settings are carp(4)'s global settings for the calling process's VNET.
type Settings struct {
	// Allow: incoming CARP packets are accepted (net.inet.carp.allow).
	Allow bool `json:"allow"`
	// Preempt: a backup with a better advertisement takes over from the
	// master, and all groups of the VNET fail over together
	// (net.inet.carp.preempt).
	Preempt bool `json:"preempt"`
	// Log is the log level (net.inet.carp.log).
	Log int `json:"log"`
	// DSCP of advertisements (net.inet.carp.dscp).
	DSCP int `json:"dscp"`
	// Demotion is added to every group's advskew in advertisements
	// (net.inet.carp.demotion). It is the sum of every contribution:
	// the kernel's own (send errors, interfaces down) and any process's.
	Demotion int `json:"demotion"`
	// SendErrorDemotionFactor and InterfaceDownDemotionFactor are what
	// the kernel adds to Demotion on send errors and when an interface
	// with CARP goes down.
	SendErrorDemotionFactor     int `json:"senderr_demotion_factor"`
	InterfaceDownDemotionFactor int `json:"ifdown_demotion_factor"`
}

// Stats are carp(4)'s counters for the calling process's VNET
// (net.inet.carp.stats, struct carpstats). They count since the VNET (or
// the module) was created and are never reset by this package.
//
// BadAddresses, StateUpdates and Preemptions exist in struct carpstats
// but no code in the 14.5 or 15.1 kernel increments them; they read 0.
type Stats struct {
	InputIPv4      uint64 `json:"input_ipv4"`
	InputIPv6      uint64 `json:"input_ipv6"`
	BadInterface   uint64 `json:"bad_interface"`
	BadTTL         uint64 `json:"bad_ttl"`
	ShortHeader    uint64 `json:"short_header"`
	BadChecksum    uint64 `json:"bad_checksum"`
	BadVersion     uint64 `json:"bad_version"`
	BadLength      uint64 `json:"bad_length"`
	BadAuth        uint64 `json:"bad_auth"`
	BadVHID        uint64 `json:"bad_vhid"`
	BadAddresses   uint64 `json:"bad_addresses"`
	OutputIPv4     uint64 `json:"output_ipv4"`
	OutputIPv6     uint64 `json:"output_ipv6"`
	OutputNoMemory uint64 `json:"output_no_memory"`
	StateUpdates   uint64 `json:"state_updates"`
	Preemptions    uint64 `json:"preemptions"`
	// Unknown holds counters a newer kernel reports after the known ones,
	// in order.
	Unknown    []uint64  `json:"unknown,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

func (c *Client) sysctlReady() error {
	if c.sys == nil {
		return fmt.Errorf("%w: sysctl is not available", ErrUnsupported)
	}
	return nil
}

// Settings reads carp(4)'s settings. It fails with ErrUnsupported when
// carp(4) is not loaded.
func (c *Client) Settings(ctx context.Context) (Settings, error) {
	done, err := c.use()
	if err != nil {
		return Settings{}, err
	}
	defer done()
	if err := c.sysctlReady(); err != nil {
		return Settings{}, opErr("settings", "", err)
	}
	var s Settings
	var allow, preempt int
	ints := []struct {
		name string
		dst  *int
	}{
		{sysAllow, &allow}, {sysPreempt, &preempt}, {sysLog, &s.Log}, {sysDSCP, &s.DSCP},
		{sysDemotion, &s.Demotion}, {sysSendErrFactor, &s.SendErrorDemotionFactor},
		{sysIfDownFactor, &s.InterfaceDownDemotionFactor},
	}
	for _, v := range ints {
		x, err := c.sys.GetInt(ctx, v.name)
		if err != nil {
			return Settings{}, opErr("settings", v.name, notLoaded(err))
		}
		*v.dst = int(x)
	}
	s.Allow, s.Preempt = allow != 0, preempt != 0
	return s, nil
}

// Stats reads carp(4)'s counters.
func (c *Client) Stats(ctx context.Context) (Stats, error) {
	done, err := c.use()
	if err != nil {
		return Stats{}, err
	}
	defer done()
	if err := c.sysctlReady(); err != nil {
		return Stats{}, opErr("stats", "", err)
	}
	raw, err := c.sys.GetRaw(ctx, sysStats)
	if err != nil {
		return Stats{}, opErr("stats", sysStats, notLoaded(err))
	}
	s, err := decodeStats(raw)
	if err != nil {
		return Stats{}, opErr("stats", sysStats, err)
	}
	s.ObservedAt = c.now()
	return s, nil
}

func decodeStats(raw []byte) (Stats, error) {
	if len(raw)%8 != 0 || len(raw) < knownStatCounters*8 {
		return Stats{}, fmt.Errorf("%w: carpstats of %d bytes", ErrABI, len(raw))
	}
	n := make([]uint64, len(raw)/8)
	for i := range n {
		n[i] = binary.NativeEndian.Uint64(raw[8*i:])
	}
	s := Stats{
		InputIPv4: n[0], InputIPv6: n[1], BadInterface: n[2], BadTTL: n[3], ShortHeader: n[4],
		BadChecksum: n[5], BadVersion: n[6], BadLength: n[7], BadAuth: n[8], BadVHID: n[9],
		BadAddresses: n[10], OutputIPv4: n[11], OutputIPv6: n[12], OutputNoMemory: n[13],
		StateUpdates: n[14], Preemptions: n[15],
	}
	if len(n) > knownStatCounters {
		s.Unknown = n[knownStatCounters:]
	}
	return s, nil
}
