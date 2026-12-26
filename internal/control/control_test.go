package control

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/debdutdeb/sks/internal/secret"
)

type fakeHandler struct {
	locked   bool
	pass     string
	ifExists bool
	env      map[string]string
}

func (f *fakeHandler) Status() bool { return f.locked }
func (f *fakeHandler) Lock() error {
	f.locked = true
	return nil
}
func (f *fakeHandler) Unlock(pass *secret.Bytes, ifExists bool) (bool, error) {
	f.ifExists = ifExists
	if pass.StringValue() != f.pass {
		return false, errors.New("bad passphrase")
	}
	f.locked = false
	return false, nil
}
func (f *fakeHandler) Rekey(_ context.Context, oldPass, newPass *secret.Bytes) error {
	if oldPass.StringValue() != f.pass {
		return errors.New("bad passphrase")
	}
	f.pass = newPass.StringValue()
	return nil
}
func (f *fakeHandler) SetEnv(env map[string]string) {
	f.env = env
}

func TestControlServerClientAndStaleSocket(t *testing.T) {
	// Use /tmp so the Unix socket path stays below Linux's 108-byte sun_path limit.
	dir, err := os.MkdirTemp("/tmp", "sks-ctl-*")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "sks.sock")

	// Missing socket reports IsNotRunning.
	if _, err := Status(sockPath); !IsNotRunning(err) {
		t.Fatalf("expected IsNotRunning error, got %v", err)
	}

	// Create a stale socket file and ensure Listen replaces it cleanly.
	if err := os.WriteFile(sockPath, []byte("stale"), 0o600); err != nil {
		t.Fatalf("write stale socket: %v", err)
	}

	h := &fakeHandler{locked: true, pass: "alpha"}
	srv, err := Listen(sockPath, h, nil)
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer srv.Close()

	// Socket permissions must be 0600.
	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 socket permissions, got %o", perm)
	}

	// Second Listen while live must fail.
	if _, err := Listen(sockPath, h, nil); err == nil {
		t.Fatalf("expected error when another daemon is live")
	}

	locked, err := Status(sockPath)
	if err != nil || !locked {
		t.Fatalf("expected locked=true, got %v err=%v", locked, err)
	}

	wrong := secret.NewString("wrong")
	defer wrong.Destroy()
	if _, err := Unlock(sockPath, wrong, false); err == nil {
		t.Fatalf("expected unlock error for wrong passphrase")
	}

	p1 := secret.NewString("alpha")
	defer p1.Destroy()
	if _, err := Unlock(sockPath, p1, true); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	if !h.ifExists {
		t.Fatalf("expected ifExists flag to propagate")
	}
	if locked, err := Status(sockPath); err != nil || locked {
		t.Fatalf("expected unlocked, got locked=%v err=%v", locked, err)
	}

	p2 := secret.NewString("beta")
	defer p2.Destroy()
	if err := Rekey(sockPath, p1, p2); err != nil {
		t.Fatalf("Rekey failed: %v", err)
	}
	if h.pass != "beta" {
		t.Fatalf("expected updated pass beta, got %q", h.pass)
	}

	if err := SetEnv(sockPath, map[string]string{"DISPLAY": ":0"}); err != nil {
		t.Fatalf("SetEnv failed: %v", err)
	}
	if h.env["DISPLAY"] != ":0" {
		t.Fatalf("expected DISPLAY=:0, got %v", h.env)
	}

	if err := Lock(sockPath); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	if locked, err := Status(sockPath); err != nil || !locked {
		t.Fatalf("expected locked=true after Lock, got %v err=%v", locked, err)
	}
}
