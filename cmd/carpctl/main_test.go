package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "c.json")
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	cfg, err := readConfig(write(`{"interface":"em0","vhid":10,"advskew":100,"addresses":["192.0.2.1/24"],"peer4":"192.0.2.2"}`))
	if err != nil || cfg.VHID != 10 || len(cfg.Addresses) != 1 || cfg.Peer4.String() != "192.0.2.2" || cfg.Secret != nil {
		t.Fatal(err, cfg)
	}
	for _, bad := range []string{
		`{"interface":"em0","vhdi":10}`,             // misspelt
		`{"interface":"em0","secret":"x"}`,          // secrets are not read from the file
		`{"interface":"em0"} {"interface":"em1"}`,   // trailing
		`{"interface":"em0","addresses":["1.2.3"]}`, // not a prefix
	} {
		if _, err := readConfig(write(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if run(context.Background(), nil, nil, &out, &errb) != 2 || !strings.Contains(errb.String(), "usage") {
		t.Error("no usage")
	}
	if run(context.Background(), []string{"frobnicate"}, nil, &out, &errb) != 2 {
		t.Error("unknown command")
	}
	if run(context.Background(), []string{"help"}, nil, &out, &errb) != 0 {
		t.Error("help")
	}
	// Secrets are not accepted as arguments.
	if run(context.Background(), []string{"configure", "--secret", "x"}, nil, &out, &errb) != 2 {
		t.Error("--secret accepted")
	}
}
