//go:build freebsd

package netlink

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	recvBuf       = 256 << 10 // one read; the kernel never splits a message
	maxReplyBytes = 64 << 20  // all replies to one request
	maxReplies    = 1 << 20
)

// Conn is a netlink socket for one protocol. Requests are serialized;
// each waits for its own replies (matched by sequence number).
type Conn struct {
	mu  sync.Mutex
	f   *os.File
	seq uint32
	buf []byte
}

// Dial opens a netlink socket. It fails with an errno wrapped error when
// the kernel has no netlink support (EAFNOSUPPORT) or the protocol is not
// available (EPROTONOSUPPORT).
func Dial(proto int) (*Conn, error) {
	fd, err := unix.Socket(AFNetlink, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, proto)
	if err != nil {
		return nil, fmt.Errorf("netlink: socket: %w", err)
	}
	for _, o := range []int{OptExtAck, OptCapAck} {
		if err := unix.SetsockoptInt(fd, SolNetlink, o, 1); err != nil {
			unix.Close(fd)
			return nil, fmt.Errorf("netlink: setsockopt %d: %w", o, err)
		}
	}
	return &Conn{f: os.NewFile(uintptr(fd), "netlink"), seq: uint32(time.Now().UnixNano()), buf: make([]byte, recvBuf)}, nil
}

// Close closes the socket; it is safe to call more than once.
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return nil
	}
	err := c.f.Close()
	c.f = nil
	return err
}

// Execute sends m and returns the replies. A request with FlagDump ends
// at NLMSG_DONE; any other request is sent with FlagAck and ends at the
// kernel's acknowledgement. A kernel error is returned as *Error. The
// context bounds the wait; a request already sent may still take effect
// after a cancellation.
func (c *Conn) Execute(ctx context.Context, m Message) ([]Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f == nil {
		return nil, ErrClosed
	}
	c.seq++
	m.Header.Seq = c.seq
	m.Header.Flags |= FlagRequest
	dump := m.Header.Flags&FlagDump == FlagDump
	if !dump {
		m.Header.Flags |= FlagAck
	}
	b, err := m.Marshal()
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		c.f.SetDeadline(d)
	} else {
		c.f.SetDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() { c.f.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := c.f.Write(b); err != nil {
		return nil, c.ioErr(ctx, "send", err)
	}
	var out []Message
	total := 0
	for {
		n, err := c.recv()
		if err != nil {
			return nil, c.ioErr(ctx, "receive", err)
		}
		total += n
		if total > maxReplyBytes {
			return nil, fmt.Errorf("netlink: reply exceeds %d bytes", maxReplyBytes)
		}
		msgs, err := ParseMessages(c.buf[:n])
		if err != nil {
			clear(c.buf[:n])
			return nil, err
		}
		done, out2, err := c.collect(msgs, m.Header.Seq, dump, out)
		// Replies may hold secrets (a carp key); the copies in out are the
		// caller's to clear.
		clear(c.buf[:n])
		out = out2
		if err != nil {
			ClearMessages(out)
			return nil, err
		}
		if done {
			return out, nil
		}
	}
}

// collect handles one datagram's messages. done reports the end of the
// exchange.
func (c *Conn) collect(msgs []Message, seq uint32, dump bool, out []Message) (bool, []Message, error) {
	for _, r := range msgs {
		if r.Header.Seq != seq {
			continue // a late reply to an abandoned request
		}
		switch r.Header.Type {
		case TypeError:
			if err := parseError(r); err != nil {
				return true, out, err
			}
			if !dump {
				return true, out, nil
			}
		case TypeDone:
			// The dump's result (positive errno on FreeBSD, see
			// _nlmsg_end_dump); it also suppresses the ack.
			if len(r.Data) >= 4 {
				if code := int32(binary.NativeEndian.Uint32(r.Data)); code != 0 {
					if code > 4096 || code < -4096 {
						return true, out, fmt.Errorf("%w: errno %d", ErrMalformed, code)
					}
					return true, out, &Error{Errno: errnoOf(code)}
				}
			}
			return true, out, nil
		case TypeNoop:
		default:
			if len(out) >= maxReplies {
				return true, out, fmt.Errorf("netlink: more than %d replies", maxReplies)
			}
			// Copy: the buffer is reused by the next read.
			out = append(out, Message{Header: r.Header, Data: append([]byte(nil), r.Data...)})
		}
	}
	return false, out, nil
}

// recv reads one datagram, refusing a truncated one.
func (c *Conn) recv() (int, error) {
	rc, err := c.f.SyscallConn()
	if err != nil {
		return 0, err
	}
	var n, flags int
	var rerr error
	err = rc.Read(func(fd uintptr) bool {
		n, flags, rerr = recvmsg(int(fd), c.buf)
		return rerr != unix.EAGAIN
	})
	if err != nil {
		return 0, err
	}
	if rerr != nil {
		return 0, rerr
	}
	if flags&unix.MSG_TRUNC != 0 {
		return 0, fmt.Errorf("%w: truncated datagram", ErrMalformed)
	}
	return n, nil
}

func (c *Conn) ioErr(ctx context.Context, op string, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("netlink: %s: %w", op, ctx.Err())
	}
	return fmt.Errorf("netlink: %s: %w", op, err)
}

// recvmsg reads one datagram without asking for the sender's address:
// x/sys/unix cannot decode an AF_NETLINK sockaddr.
func recvmsg(fd int, b []byte) (n, flags int, err error) {
	iov := unix.Iovec{Base: &b[0]}
	iov.SetLen(len(b))
	msg := unix.Msghdr{Iov: &iov, Iovlen: 1}
	r, _, e := unix.Syscall(unix.SYS_RECVMSG, uintptr(fd), uintptr(unsafe.Pointer(&msg)), 0)
	if e != 0 {
		return 0, 0, e
	}
	return int(r), int(msg.Flags), nil
}
