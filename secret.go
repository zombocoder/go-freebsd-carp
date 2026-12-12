package carp

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"io"
	"os"
)

// MaxSecretLen is the carp(4) key size (CARP_KEY_LEN). ifconfig(8)'s
// "pass" stores at most MaxSecretLen-1 characters.
const MaxSecretLen = 20

const redacted = "[redacted]"

// Secret is a CARP authentication key: 1 to MaxSecretLen bytes, the first
// not NUL (carp(4) treats a key starting with NUL as no key). It is not
// traffic encryption.
//
// A Secret never prints, marshals or logs its value. Destroy overwrites
// it; Go may still have copied it elsewhere in memory, so erasure is
// best effort.
type Secret struct {
	b []byte
}

// NewSecret copies key into a Secret. The caller should clear its own
// copy.
func NewSecret(key []byte) (*Secret, error) {
	if len(key) == 0 || len(key) > MaxSecretLen {
		return nil, fmt.Errorf("%w: a CARP secret is 1 to %d bytes", ErrInvalid, MaxSecretLen)
	}
	if key[0] == 0 {
		return nil, fmt.Errorf("%w: a CARP secret cannot start with NUL", ErrInvalid)
	}
	return &Secret{b: bytes.Clone(key)}, nil
}

// ReadSecret reads a secret from r (one trailing newline is dropped),
// for example standard input.
func ReadSecret(r io.Reader) (*Secret, error) {
	buf := make([]byte, MaxSecretLen+2)
	defer clear(buf)
	n, err := io.ReadFull(r, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return nil, fmt.Errorf("carp: read secret: %w", err)
	}
	if n == len(buf) {
		return nil, fmt.Errorf("%w: secret longer than %d bytes", ErrInvalid, MaxSecretLen)
	}
	b := buf[:n]
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	return NewSecret(b)
}

// ReadSecretFile reads a secret from a file that only its owner can read
// or write (mode 0600 or stricter). Secrets do not belong on command
// lines, where other users can see them.
func ReadSecretFile(path string) (*Secret, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("carp: secret file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("carp: secret file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: secret file %s is not a regular file", ErrInvalid, path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: secret file %s is accessible to others (mode %o); use 0600", ErrPermission, path, fi.Mode().Perm())
	}
	return ReadSecret(f)
}

// Destroy overwrites the secret.
func (s *Secret) Destroy() {
	if s != nil {
		clear(s.b)
		s.b = nil
	}
}

// matches compares, in constant time, with a key as the kernel holds it:
// KeyLen bytes, NUL padded.
func (s *Secret) matches(kernel []byte) bool {
	var want, got [MaxSecretLen]byte
	defer clear(want[:])
	defer clear(got[:])
	if s != nil {
		copy(want[:], s.b)
	}
	copy(got[:], kernel)
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

// bytes returns the key for the kernel request; callers must not keep it.
func (s *Secret) bytes() []byte { return s.b }

// String never shows the value.
func (s *Secret) String() string { return redacted }

// GoString never shows the value.
func (s *Secret) GoString() string { return redacted }

// Format never shows the value, whatever the verb.
func (s *Secret) Format(f fmt.State, _ rune) { io.WriteString(f, redacted) }

// MarshalJSON never shows the value.
func (s *Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText never shows the value.
func (s *Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
