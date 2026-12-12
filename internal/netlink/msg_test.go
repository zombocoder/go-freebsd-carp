package netlink

import (
	"context"
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
)

func TestBuilderRoundTrip(t *testing.T) {
	b := NewBuilder(GenlHeader(1, 0))
	b.AddUint32(1, 10)
	b.AddUint8(10, 2)
	b.AddString(9, "em0")
	b.Begin(11)
	b.AddUint32(1, 7)
	b.End()
	data, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Message{Header: Header{Type: 30, Flags: FlagRequest, Seq: 9}, Data: data}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := ParseMessages(raw)
	if err != nil || len(msgs) != 1 || msgs[0].Header.Seq != 9 || msgs[0].Header.Type != 30 {
		t.Fatalf("%v %+v", err, msgs)
	}
	attrs, err := ParseAttrs(msgs[0].Data[GenlHeaderLen:])
	if err != nil || len(attrs) != 4 {
		t.Fatalf("%v %+v", err, attrs)
	}
	if v, _ := attrs[0].Uint32(); v != 10 {
		t.Error("u32")
	}
	if v, _ := attrs[1].Uint8(); v != 2 {
		t.Error("u8")
	}
	if attrs[2].String() != "em0" {
		t.Error("string")
	}
	if !attrs[3].Nested || attrs[3].Type != 11 {
		t.Errorf("%+v", attrs[3])
	}
	inner, err := ParseAttrs(attrs[3].Data)
	if v, _ := inner[0].Uint32(); err != nil || v != 7 {
		t.Error("nested")
	}
	if _, err := attrs[0].Uint16(); !errors.Is(err, ErrMalformed) {
		t.Error("size not checked")
	}
	b.Begin(1)
	if _, err := b.Bytes(); err == nil {
		t.Error("open nest accepted")
	}
}

func TestParseRejectsBadLengths(t *testing.T) {
	for name, b := range map[string][]byte{
		"short":      {1, 2, 3},
		"len small":  le32(8, 0, 0, 0),
		"len beyond": le32(64, 0, 0, 0),
	} {
		if _, err := ParseMessages(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, b := range map[string][]byte{
		"short":      {1},
		"len small":  {2, 0, 1, 0},
		"len beyond": {9, 0, 1, 0, 0},
	} {
		if _, err := ParseAttrs(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("attr %s: %v", name, err)
		}
	}
}

func le32(v ...uint32) []byte {
	b := make([]byte, 4*len(v))
	for i, x := range v {
		binary.NativeEndian.PutUint32(b[4*i:], x)
	}
	return b
}

func errorMessage(errno int32, text string) Message {
	d := make([]byte, 4+HeaderLen)
	binary.NativeEndian.PutUint32(d, uint32(errno)) // FreeBSD: positive
	binary.NativeEndian.PutUint32(d[4:], HeaderLen)
	flags := uint16(0x100) // capped
	if text != "" {
		b := NewBuilder(nil)
		b.AddString(errAttrMsg, text)
		a, _ := b.Bytes()
		d = append(d, a...)
		flags |= FlagAckTLVs
	}
	return Message{Header: Header{Type: TypeError, Flags: flags}, Data: d}
}

func TestParseError(t *testing.T) {
	if err := parseError(errorMessage(0, "")); err != nil {
		t.Error("ack is an error", err)
	}
	err := parseError(errorMessage(int32(syscall.EPERM), "not allowed"))
	var ne *Error
	if !errors.As(err, &ne) || !errors.Is(err, syscall.EPERM) || ne.Message != "not allowed" {
		t.Errorf("%v", err)
	}
	if err := parseError(errorMessage(-int32(syscall.ENOENT), "")); !errors.Is(err, syscall.ENOENT) {
		t.Error("negative (Linux) errno", err)
	}
	if err := parseError(errorMessage(100000, "")); !errors.Is(err, ErrMalformed) {
		t.Error("absurd errno", err)
	}
	if err := parseError(Message{Data: []byte{1}}); !errors.Is(err, ErrMalformed) {
		t.Error(err)
	}
}

// fakeExec answers generic family lookups.
type fakeExec struct {
	replies []Message
	err     error
	got     Message
}

func (f *fakeExec) Execute(_ context.Context, m Message) ([]Message, error) {
	f.got = m
	return f.replies, f.err
}

func familyReply(name string, id uint16) Message {
	b := NewBuilder(GenlHeader(1, 1))
	b.AddString(genlAttrFamilyName, name)
	b.AddUint16(genlAttrFamilyID, id)
	b.AddUint32(genlAttrVersion, 2)
	d, _ := b.Bytes()
	return Message{Header: Header{Type: GenlIDCtrl}, Data: d}
}

func TestResolveFamily(t *testing.T) {
	ctx := context.Background()
	f, err := ResolveFamily(ctx, &fakeExec{replies: []Message{familyReply("carp", 33)}}, "carp")
	if err != nil || f.ID != 33 || f.Version != 2 {
		t.Fatalf("%v %+v", err, f)
	}
	if _, err := ResolveFamily(ctx, &fakeExec{err: &Error{Errno: syscall.ENOENT}}, "carp"); !errors.Is(err, ErrNoFamily) {
		t.Error(err)
	}
	if _, err := ResolveFamily(ctx, &fakeExec{replies: []Message{familyReply("other", 33)}}, "carp"); !errors.Is(err, ErrNoFamily) {
		t.Error(err)
	}
	if _, err := ResolveFamily(ctx, &fakeExec{replies: []Message{familyReply("carp", 3)}}, "carp"); !errors.Is(err, ErrMalformed) {
		t.Error("reserved id accepted", err)
	}
	if _, err := ResolveFamily(ctx, &fakeExec{}, "a-name-that-is-too-long"); err == nil {
		t.Error("long name accepted")
	}
}

func FuzzParse(f *testing.F) {
	raw, _ := Message{Header: Header{Type: 30}, Data: []byte{1, 0, 0, 0, 8, 0, 1, 0, 1, 2, 3, 4}}.Marshal()
	f.Add(raw)
	f.Fuzz(func(t *testing.T, b []byte) {
		msgs, err := ParseMessages(b)
		if err != nil {
			return
		}
		for _, m := range msgs {
			if m.Header.Type == TypeError {
				parseError(m)
			}
			attrs, err := ParseAttrs(m.Data)
			if err != nil {
				continue
			}
			for _, a := range attrs {
				a.Uint32()
				_ = a.String()
				if a.Nested {
					ParseAttrs(a.Data)
				}
			}
		}
	})
}
