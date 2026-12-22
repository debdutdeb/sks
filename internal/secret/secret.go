package secret

import (
	"errors"
	"log/slog"
)

const redactedText = "<redacted>"

var ErrRedacted = errors.New("cannot serialize secret value")

// Bytes holds sensitive bytes in memory with redacted formatting and explicit zeroing.
type Bytes struct {
	data []byte
}

// NewBytes copies src into a newly owned Secret Bytes value.
func NewBytes(src []byte) *Bytes {
	if src == nil {
		return &Bytes{}
	}
	cp := make([]byte, len(src))
	copy(cp, src)
	return &Bytes{data: cp}
}

// NewString copies s into a newly owned Secret Bytes value.
func NewString(s string) *Bytes {
	cp := make([]byte, len(s))
	copy(cp, s)
	return &Bytes{data: cp}
}

// Bytes returns the underlying byte slice.
// Callers must not retain or use the returned slice after calling Destroy.
func (b *Bytes) Bytes() []byte {
	if b == nil {
		return nil
	}
	return b.data
}

// StringValue returns the raw string value. Use only when plaintext is strictly required.
func (b *Bytes) StringValue() string {
	if b == nil || len(b.data) == 0 {
		return ""
	}
	return string(b.data)
}

// Clone returns an independent copy of b.
func (b *Bytes) Clone() *Bytes {
	if b == nil {
		return nil
	}
	return NewBytes(b.data)
}

// Len returns the number of secret bytes stored.
func (b *Bytes) Len() int {
	if b == nil {
		return 0
	}
	return len(b.data)
}

// Destroy overwrites the underlying bytes with zeros and releases the slice.
// It is safe to call multiple times or on a nil receiver.
func (b *Bytes) Destroy() {
	if b == nil || b.data == nil {
		return
	}
	clear(b.data)
	b.data = nil
}

// String implements fmt.Stringer without leaking secret contents.
func (b *Bytes) String() string {
	return redactedText
}

// GoString implements fmt.GoStringer without leaking secret contents.
func (b *Bytes) GoString() string {
	return "secret.Bytes(" + redactedText + ")"
}

// LogValue implements slog.LogValuer without leaking secret contents.
func (b *Bytes) LogValue() slog.Value {
	return slog.StringValue(redactedText)
}

// MarshalText refuses to serialize secret contents.
func (b *Bytes) MarshalText() ([]byte, error) {
	return nil, ErrRedacted
}

// MarshalJSON refuses to serialize secret contents.
func (b *Bytes) MarshalJSON() ([]byte, error) {
	return nil, ErrRedacted
}
