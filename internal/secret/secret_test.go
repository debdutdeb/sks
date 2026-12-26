package secret

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestBytesCopyAndDestroy(t *testing.T) {
	src := []byte("top-secret")
	s := NewBytes(src)

	// Mutating original slice must not affect Secret.
	src[0] = 'X'
	if got := s.StringValue(); got != "top-secret" {
		t.Fatalf("expected secret to remain top-secret, got %q", got)
	}

	raw := s.Bytes()
	clone := s.Clone()
	defer clone.Destroy()

	s.Destroy()
	for i, b := range raw {
		if b != 0 {
			t.Fatalf("expected zeroed byte at index %d, got %d", i, b)
		}
	}
	if s.Len() != 0 || s.Bytes() != nil {
		t.Fatalf("expected empty secret after Destroy")
	}
	// Destroy is idempotent and nil-safe.
	s.Destroy()
	var nilSecret *Bytes
	nilSecret.Destroy()
	if nilSecret.Len() != 0 || nilSecret.StringValue() != "" || nilSecret.Clone() != nil {
		t.Fatalf("unexpected behavior on nil receiver")
	}

	if clone.StringValue() != "top-secret" {
		t.Fatalf("expected clone to remain intact, got %q", clone.StringValue())
	}
}

func TestBytesRedaction(t *testing.T) {
	s := NewString("my-password")
	defer s.Destroy()

	if got := fmt.Sprintf("%s", s); got != "<redacted>" {
		t.Fatalf("unexpected %%s output: %q", got)
	}
	if got := fmt.Sprintf("%v", s); got != "<redacted>" {
		t.Fatalf("unexpected %%v output: %q", got)
	}
	if got := fmt.Sprintf("%#v", s); got != "secret.Bytes(<redacted>)" {
		t.Fatalf("unexpected %%#v output: %q", got)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("using passphrase", "pass", s)
	if strings.Contains(buf.String(), "my-password") || !strings.Contains(buf.String(), "<redacted>") {
		t.Fatalf("expected redacted slog output, got %q", buf.String())
	}

	if _, err := s.MarshalText(); !errors.Is(err, ErrRedacted) {
		t.Fatalf("expected ErrRedacted from MarshalText, got %v", err)
	}
	if _, err := json.Marshal(s); !errors.Is(err, ErrRedacted) {
		t.Fatalf("expected ErrRedacted from json.Marshal, got %v", err)
	}
}
