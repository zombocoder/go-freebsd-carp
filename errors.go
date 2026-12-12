package carp

import (
	"errors"
	"syscall"

	"github.com/zombocoder/go-freebsd-carp/internal/netlink"
)

// Sentinel errors. Errors from this package match them with errors.Is;
// errors the kernel produced also match their syscall.Errno.
var (
	// ErrUnsupported: the platform, kernel or interface does not support
	// the operation (no netlink, carp(4) not loaded, interface type).
	ErrUnsupported = errors.New("carp: unsupported")
	// ErrNotFound: no such interface, group or address.
	ErrNotFound = errors.New("carp: not found")
	// ErrPermission: the caller lacks the privilege (PRIV_NETINET_CARP).
	ErrPermission = errors.New("carp: permission denied")
	// ErrInvalid: the input was rejected before or by the kernel.
	ErrInvalid = errors.New("carp: invalid argument")
	// ErrConflict: the request conflicts with the system's state (an
	// address in use, a different key, a VRRP group).
	ErrConflict = errors.New("carp: conflict")
	// ErrBusy: a transient kernel condition.
	ErrBusy = errors.New("carp: busy")
	// ErrABI: a kernel reply did not have the expected shape.
	ErrABI = errors.New("carp: unexpected kernel ABI")
	// ErrPartialApply: a change stopped after changing something; the
	// result says what.
	ErrPartialApply = errors.New("carp: partially applied")
	// ErrIndeterminate: a change's outcome is unknown; read the state
	// before trying again.
	ErrIndeterminate = errors.New("carp: outcome indeterminate")
	// ErrClosed: the client was closed.
	ErrClosed = errors.New("carp: client closed")
)

// OpError describes a failed operation. It never contains a secret.
type OpError struct {
	Op       string // "list", "get", "set", "add-address", ...
	Resource string // interface, group or address
	Err      error
}

// Error formats the operation, resource and cause.
func (e *OpError) Error() string {
	s := "carp: " + e.Op
	if e.Resource != "" {
		s += " " + e.Resource
	}
	return s + ": " + e.Err.Error()
}

// Unwrap returns the sentinel for the cause and the cause itself.
func (e *OpError) Unwrap() []error {
	if s := sentinelOf(e.Err); s != nil {
		return []error{s, e.Err}
	}
	return []error{e.Err}
}

func opErr(op, resource string, err error) error {
	if err == nil {
		return nil
	}
	return &OpError{Op: op, Resource: resource, Err: err}
}

// sentinelOf maps a lower-level cause to a sentinel; nil when there is
// none or err already matches it.
func sentinelOf(err error) error {
	s := mapCause(err)
	if s == nil || errors.Is(err, s) {
		return nil
	}
	return s
}

func mapCause(err error) error {
	var errno syscall.Errno
	switch {
	case errors.Is(err, netlink.ErrMalformed):
		return ErrABI
	case errors.Is(err, netlink.ErrClosed):
		return ErrClosed
	case errors.Is(err, netlink.ErrNoFamily):
		return ErrUnsupported
	case errors.As(err, &errno):
		switch errno {
		case syscall.EPERM, syscall.EACCES:
			return ErrPermission
		case syscall.ENOENT, syscall.ENXIO, syscall.ESRCH, syscall.EADDRNOTAVAIL:
			return ErrNotFound
		case syscall.EINVAL, syscall.ERANGE:
			return ErrInvalid
		case syscall.EEXIST, syscall.EADDRINUSE:
			return ErrConflict
		case syscall.EBUSY, syscall.EAGAIN, syscall.ENOBUFS, syscall.ENOMEM:
			return ErrBusy
		case syscall.EOPNOTSUPP, syscall.EAFNOSUPPORT, syscall.EPROTONOSUPPORT:
			return ErrUnsupported
		}
	}
	return nil
}
