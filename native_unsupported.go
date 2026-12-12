//go:build !freebsd

package carp

import "fmt"

func newNative() (backend, error) {
	return nil, fmt.Errorf("%w: carp(4) needs FreeBSD", ErrUnsupported)
}
