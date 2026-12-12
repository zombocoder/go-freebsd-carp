//go:build freebsd

package netlink

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestNativeExchange talks to the running kernel: read-only requests.
func TestNativeExchange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g, err := Dial(ProtoGeneric)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	f, err := ResolveFamily(ctx, g, "nlctrl")
	if err != nil || f.ID != GenlIDCtrl {
		t.Fatalf("nlctrl: %v %+v", err, f)
	}
	if _, err := ResolveFamily(ctx, g, "no-such-family"); !errors.Is(err, ErrNoFamily) {
		t.Errorf("missing family: %v", err)
	}
	r, err := Dial(ProtoRoute)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// RTM_GETADDR dump with an empty ifaddrmsg.
	msgs, err := r.Execute(ctx, Message{Header: Header{Type: 22, Flags: FlagDump}, Data: make([]byte, 8)})
	if err != nil || len(msgs) == 0 {
		t.Fatalf("address dump: %v %d", err, len(msgs))
	}
	// Many exchanges in a row keep request and reply matched.
	for i := 0; i < 200; i++ {
		if _, err := ResolveFamily(ctx, g, "nlctrl"); err != nil {
			t.Fatal(i, err)
		}
	}
	g.Close()
	if _, err := g.Execute(ctx, Message{}); !errors.Is(err, ErrClosed) || g.Close() != nil {
		t.Error("use after close")
	}
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	if _, err := r.Execute(cctx, Message{Header: Header{Type: 22, Flags: FlagDump}, Data: make([]byte, 8)}); err == nil {
		// The kernel may answer before the cancellation is seen; that is fine.
		t.Log("cancelled request completed")
	}
}
