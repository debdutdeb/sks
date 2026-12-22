package cli

import (
	"bytes"
	"os"
	"testing"
)

func TestReadLineNoBuffer(t *testing.T) {
	r := bytes.NewBufferString("first\r\nsecond\nthird")
	for _, want := range []string{"first", "second", "third"} {
		got, err := readLineNoBuffer(r)
		if err != nil {
			t.Fatalf("readLineNoBuffer error: %v", err)
		}
		if string(got) != want {
			t.Fatalf("expected %q, got %q", want, string(got))
		}
	}
}

func TestReadPassphraseFromEnv(t *testing.T) {
	t.Setenv("TEST_SKS_PASS", "env-secret")
	pass, err := ReadPassphrase("Prompt: ", -1, "TEST_SKS_PASS", false)
	if err != nil {
		t.Fatalf("ReadPassphrase env failed: %v", err)
	}
	defer pass.Destroy()
	if pass.StringValue() != "env-secret" {
		t.Fatalf("expected env-secret, got %q", pass.StringValue())
	}
}

func TestReadPassphraseFromFD(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	if _, err := w.WriteString("fd-secret\n"); err != nil {
		t.Fatalf("write pipe: %v", err)
	}
	_ = w.Close()

	pass, err := ReadPassphrase("Prompt: ", int(r.Fd()), "", false)
	if err != nil {
		t.Fatalf("ReadPassphrase fd failed: %v", err)
	}
	defer pass.Destroy()
	if pass.StringValue() != "fd-secret" {
		t.Fatalf("expected fd-secret, got %q", pass.StringValue())
	}
}
