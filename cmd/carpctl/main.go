// Command carpctl inspects and configures carp(4) groups.
//
//	carpctl probe
//	carpctl list [--json]
//	carpctl status IFACE VHID [--json]
//	carpctl configure --file group.json [--secret-file F | --secret-stdin] [--allow-secret-change] [--apply] [--json]
//	carpctl remove IFACE VHID --address PREFIX... [--remove-group] [--apply] [--json]
//	carpctl settings|stats|demotion [--json]
//	carpctl watch [--poll 2s] [--no-devd] [--json]
//	carpctl maintenance --group IFACE:VHID... --peer-confirmed [--delta N] [--wait 30s] [--json]
//
// maintenance demotes this node until it is interrupted (SIGINT or
// SIGTERM), then releases the demotion. If carpctl is killed outright the
// demotion stays, which keeps this node out of the master role.
//
// Changes are planned and shown unless --apply is given. Secrets are read
// from a file (mode 0600) or standard input, never from the command line.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	carp "github.com/zombocoder/go-freebsd-carp"
)

const usage = `usage:
  carpctl probe
  carpctl list [--json]
  carpctl status IFACE VHID [--json]
  carpctl configure --file group.json [--secret-file F | --secret-stdin] [--allow-secret-change] [--apply] [--json]
  carpctl remove IFACE VHID --address PREFIX [--address PREFIX]... [--remove-group] [--apply] [--json]
  carpctl settings|stats|demotion [--json]
  carpctl watch [--poll 2s] [--no-devd] [--json]
  carpctl maintenance --group IFACE:VHID [--group ...] --peer-confirmed [--delta N] [--wait 30s] [--json]
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type prefixes []netip.Prefix

func (p *prefixes) String() string { return fmt.Sprint(*p) }
func (p *prefixes) Set(s string) error {
	v, err := netip.ParsePrefix(s)
	if err != nil {
		return err
	}
	*p = append(*p, v)
	return nil
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print JSON")
	timeout := fs.Duration("timeout", 10*time.Second, "time limit")
	var file, secretFile *string
	var secretStdin, allowSecret, apply, removeGroup, noDevd, peerConfirmed *bool
	var poll, wait *time.Duration
	var delta *int
	var addrs prefixes
	var groups []string
	switch cmd {
	case "configure":
		file = fs.String("file", "", "group configuration (JSON)")
		secretFile = fs.String("secret-file", "", "file holding the CARP secret (mode 0600)")
		secretStdin = fs.Bool("secret-stdin", false, "read the CARP secret from standard input")
		allowSecret = fs.Bool("allow-secret-change", false, "permit changing an existing group's key")
		apply = fs.Bool("apply", false, "make the changes (default: show the plan)")
	case "remove":
		fs.Var(&addrs, "address", "address to remove (repeat)")
		removeGroup = fs.Bool("remove-group", false, "permit removing the last addresses, which destroys the group")
		apply = fs.Bool("apply", false, "make the changes (default: show the plan)")
	case "watch":
		poll = fs.Duration("poll", 2*time.Second, "poll interval (a bound when devd notifications are missed)")
		noDevd = fs.Bool("no-devd", false, "poll only")
	case "maintenance":
		fs.Func("group", "IFACE:VHID that must leave MASTER (repeat)", func(v string) error { groups = append(groups, v); return nil })
		peerConfirmed = fs.Bool("peer-confirmed", false, "confirm that the peer is ready to take over")
		delta = fs.Int("delta", carp.MaxDemotion, "demotion to add")
		wait = fs.Duration("wait", 30*time.Second, "how long to wait for the groups to leave MASTER")
	case "probe", "list", "status", "settings", "stats", "demotion":
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "carpctl: unknown command %q\n%s", cmd, usage)
		return 2
	}
	// Flags may follow positional arguments.
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return 2
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos, args = append(pos, args[0]), args[1:]
	}
	// watch and maintenance run until interrupted.
	opCtx := ctx
	if cmd != "watch" && cmd != "maintenance" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}

	c, err := carp.New()
	if err != nil {
		return fail(stderr, err)
	}
	defer c.Close()

	out := func(v any, text func()) int {
		if *asJSON {
			e := json.NewEncoder(stdout)
			e.SetIndent("", "  ")
			if err := e.Encode(v); err != nil {
				return fail(stderr, err)
			}
			return 0
		}
		text()
		return 0
	}

	switch cmd {
	case "probe":
		caps, err := c.Available(ctx)
		if err != nil {
			return fail(stderr, err)
		}
		code := out(caps, func() {
			fmt.Fprintf(stdout, "netlink: %v\ncarp: %v\n", caps.Netlink, caps.CARP)
			if caps.Reason != "" {
				fmt.Fprintln(stdout, "reason:", caps.Reason)
			}
		})
		if !caps.CARP {
			return 1
		}
		return code
	case "list":
		if len(pos) != 0 {
			return badUsage(stderr)
		}
		list, err := c.List(ctx)
		if err != nil {
			return fail(stderr, err)
		}
		return out(list, func() {
			for _, s := range list {
				printStatus(stdout, s)
			}
		})
	case "status", "remove":
		if len(pos) != 2 {
			return badUsage(stderr)
		}
		vhid, err := strconv.ParseUint(pos[1], 10, 8)
		if err != nil || vhid == 0 {
			fmt.Fprintf(stderr, "carpctl: vhid %q: must be 1..255\n", pos[1])
			return 2
		}
		key, err := c.KeyOf(pos[0], uint8(vhid))
		if err != nil {
			return fail(stderr, err)
		}
		if cmd == "status" {
			st, err := c.Get(ctx, key)
			if err != nil {
				return fail(stderr, err)
			}
			return out(st, func() { printStatus(stdout, st) })
		}
		res, err := c.Remove(ctx, key, carp.RemoveOptions{Addresses: addrs, RemoveGroup: *removeGroup, DryRun: !*apply})
		return result(stdout, stderr, *asJSON, res, err)
	case "settings":
		st, err := c.Settings(ctx)
		if err != nil {
			return fail(stderr, err)
		}
		return out(st, func() {
			fmt.Fprintf(stdout, "allow %v\npreempt %v\nlog %d\ndscp %d\ndemotion %d\nsenderr_demotion_factor %d\nifdown_demotion_factor %d\n",
				st.Allow, st.Preempt, st.Log, st.DSCP, st.Demotion, st.SendErrorDemotionFactor, st.InterfaceDownDemotionFactor)
		})
	case "stats":
		st, err := c.Stats(ctx)
		if err != nil {
			return fail(stderr, err)
		}
		return out(st, func() {
			b, _ := json.Marshal(st)
			var m map[string]any
			json.Unmarshal(b, &m)
			for _, k := range []string{"input_ipv4", "input_ipv6", "output_ipv4", "output_ipv6", "state_updates", "preemptions",
				"bad_interface", "bad_ttl", "short_header", "bad_checksum", "bad_version", "bad_length", "bad_auth", "bad_vhid",
				"bad_addresses", "output_no_memory"} {
				fmt.Fprintf(stdout, "%-17s %v\n", k, m[k])
			}
			for i, u := range st.Unknown {
				fmt.Fprintf(stdout, "unknown[%d]        %d\n", i, u)
			}
		})
	case "demotion":
		st, err := c.Demotion(ctx)
		if err != nil {
			return fail(stderr, err)
		}
		return out(st, func() { fmt.Fprintf(stdout, "demotion %d\n", st.Total) })
	case "watch":
		w, err := c.Watch(opCtx, carp.WatchOptions{PollInterval: *poll, NoDevd: *noDevd})
		if err != nil {
			return fail(stderr, err)
		}
		enc := json.NewEncoder(stdout)
		for e := range w.Events() {
			if *asJSON {
				enc.Encode(e)
				continue
			}
			ts := e.At.Format(time.RFC3339Nano)
			switch e.Kind {
			case carp.EventSnapshot:
				fmt.Fprintf(stdout, "%s snapshot (%s) %d groups %s\n", ts, e.Trigger, len(e.Groups), e.Reason)
				for _, s := range e.Groups {
					printStatus(stdout, s)
				}
			case carp.EventState:
				fmt.Fprintf(stdout, "%s %s vhid %d %s -> %s (%s)\n", ts, e.Interface, e.Key.VHID, e.Old, e.New, e.Trigger)
			case carp.EventAdded:
				fmt.Fprintf(stdout, "%s %s vhid %d added %s (%s)\n", ts, e.Interface, e.Key.VHID, e.New, e.Trigger)
			case carp.EventRemoved:
				fmt.Fprintf(stdout, "%s %s vhid %d removed (%s)\n", ts, e.Interface, e.Key.VHID, e.Trigger)
			case carp.EventError:
				fmt.Fprintf(stdout, "%s error: %s\n", ts, e.Error)
			}
		}
		return 0
	case "maintenance":
		if len(pos) != 0 || len(groups) == 0 {
			return badUsage(stderr)
		}
		if !*peerConfirmed {
			fmt.Fprintln(stderr, "carpctl: maintenance hands the master role to the peer; confirm it is ready with --peer-confirmed")
			return 2
		}
		var keys []carp.GroupKey
		for _, g := range groups {
			name, v, ok := strings.Cut(g, ":")
			vhid, err := strconv.ParseUint(v, 10, 8)
			if !ok || err != nil || vhid == 0 {
				fmt.Fprintf(stderr, "carpctl: --group %q: want IFACE:VHID\n", g)
				return 2
			}
			k, err := c.KeyOf(name, uint8(vhid))
			if err != nil {
				return fail(stderr, err)
			}
			keys = append(keys, k)
		}
		m, res, err := c.EnterMaintenance(opCtx, carp.MaintenanceOptions{
			Groups: keys, Delta: *delta, Wait: *wait,
			PeerReady: func(context.Context) error { return nil }, // confirmed by --peer-confirmed
		})
		out(res, func() {
			fmt.Fprintf(stdout, "demoted by %d; relinquished %d groups, still MASTER %d\n", res.Delta, len(res.Relinquished), len(res.StillMaster))
		})
		if m == nil {
			return fail(stderr, err)
		}
		if err != nil {
			fmt.Fprintln(stderr, "carpctl:", err)
		}
		if !*asJSON {
			fmt.Fprintln(stdout, "in maintenance; interrupt to release the demotion")
		}
		<-opCtx.Done()
		rctx, rcancel := context.WithTimeout(context.Background(), *timeout)
		defer rcancel()
		if err := m.Exit(rctx); err != nil {
			return fail(stderr, err)
		}
		if !*asJSON {
			fmt.Fprintln(stdout, "demotion released")
		}
		return 0
	case "configure":
		if len(pos) != 0 || *file == "" {
			return badUsage(stderr)
		}
		cfg, err := readConfig(*file)
		if err != nil {
			return fail(stderr, err)
		}
		switch {
		case *secretFile != "" && *secretStdin:
			fmt.Fprintln(stderr, "carpctl: use --secret-file or --secret-stdin, not both")
			return 2
		case *secretFile != "":
			cfg.Secret, err = carp.ReadSecretFile(*secretFile)
		case *secretStdin:
			cfg.Secret, err = carp.ReadSecret(stdin)
		}
		if err != nil {
			return fail(stderr, err)
		}
		defer cfg.Secret.Destroy()
		res, err := c.Ensure(ctx, cfg, carp.EnsureOptions{DryRun: !*apply, AllowSecretChange: *allowSecret})
		return result(stdout, stderr, *asJSON, res, err)
	}
	return 2
}

// readConfig reads a group configuration; unknown fields are errors, so a
// misspelt field is not silently ignored.
func readConfig(path string) (carp.Config, error) {
	var cfg carp.Config
	f, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if d.More() {
		return cfg, fmt.Errorf("%s: trailing data", path)
	}
	return cfg, nil
}

func printStatus(w io.Writer, s carp.Status) {
	var addrs []string
	for _, a := range s.Addresses {
		addrs = append(addrs, a.String())
	}
	switch s.Protocol {
	case carp.ProtocolCARP:
		fmt.Fprintf(w, "%s vhid %d %s advbase %d advskew %d secret %s", s.Interface, s.Key.VHID, s.State, s.AdvBase, s.AdvSkew, s.Secret)
		if s.Peer4.IsValid() && s.Peer4 != carp.DefaultPeer4 {
			fmt.Fprintf(w, " peer %s", s.Peer4)
		}
		if s.Peer6.IsValid() && s.Peer6 != carp.DefaultPeer6 {
			fmt.Fprintf(w, " peer6 %s", s.Peer6)
		}
	default:
		fmt.Fprintf(w, "%s vhid %d %s %s priority %d interval %d", s.Interface, s.Key.VHID, s.State, s.Protocol, s.VRRPPriority, s.VRRPIntervalCenti)
	}
	fmt.Fprintf(w, " addresses [%s]\n", strings.Join(addrs, " "))
}

func result(stdout, stderr io.Writer, asJSON bool, res carp.Result, err error) int {
	if asJSON {
		e := json.NewEncoder(stdout)
		e.SetIndent("", "  ")
		e.Encode(res)
	} else {
		if len(res.Steps) == 0 && err == nil {
			fmt.Fprintln(stdout, "no changes")
		}
		for _, s := range res.Steps {
			fmt.Fprintf(stdout, "%-15s %-14s", s.Status, s.Op)
			if s.Address.IsValid() {
				fmt.Fprintf(stdout, " %s", s.Address)
			}
			if len(s.Changes) > 0 {
				fmt.Fprintf(stdout, " %s", strings.Join(s.Changes, ", "))
			}
			fmt.Fprintln(stdout)
			if s.Error != "" {
				fmt.Fprintln(stdout, "    error:", s.Error)
			}
			if s.Recovery != "" {
				fmt.Fprintln(stdout, "    recovery:", s.Recovery)
			}
		}
		for _, f := range res.Foreign {
			fmt.Fprintln(stdout, "not managed:", f)
		}
		if res.DryRun && len(res.Steps) > 0 {
			fmt.Fprintln(stdout, "dry run: pass --apply to make these changes")
		}
	}
	if err != nil {
		return fail(stderr, err)
	}
	return 0
}

func badUsage(stderr io.Writer) int {
	fmt.Fprint(stderr, usage)
	return 2
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "carpctl:", err)
	switch {
	case errors.Is(err, carp.ErrPartialApply), errors.Is(err, carp.ErrIndeterminate):
		return 3
	}
	return 1
}
