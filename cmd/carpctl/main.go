// Command carpctl inspects and configures carp(4) groups.
//
//	carpctl probe
//	carpctl list [--json]
//	carpctl status IFACE VHID [--json]
//	carpctl configure --file group.json [--secret-file F | --secret-stdin] [--allow-secret-change] [--apply] [--json]
//	carpctl remove IFACE VHID --address PREFIX... [--remove-group] [--apply] [--json]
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
	"time"

	carp "github.com/zombocoder/go-freebsd-carp"
)

const usage = `usage:
  carpctl probe
  carpctl list [--json]
  carpctl status IFACE VHID [--json]
  carpctl configure --file group.json [--secret-file F | --secret-stdin] [--allow-secret-change] [--apply] [--json]
  carpctl remove IFACE VHID --address PREFIX [--address PREFIX]... [--remove-group] [--apply] [--json]
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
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
	var secretStdin, allowSecret, apply, removeGroup *bool
	var addrs prefixes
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
	case "probe", "list", "status":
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
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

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
