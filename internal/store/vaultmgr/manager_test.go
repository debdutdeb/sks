package vaultmgr

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/debdutdeb/sks/internal/secret"
	"github.com/debdutdeb/sks/internal/store"
	"github.com/debdutdeb/sks/internal/store/sqlitevault"
)

func openVault(path string, pass *secret.Bytes, createIfMissing bool) (store.Store, error) {
	return sqlitevault.Open(path, pass, createIfMissing)
}

func TestManagerLockUnlockAndRekey(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sks.db")
	pass1 := secret.NewString("first-pass")
	defer pass1.Destroy()
	pass2 := secret.NewString("second-pass")
	defer pass2.Destroy()
	wrong := secret.NewString("wrong-pass")
	defer wrong.Destroy()

	v, err := sqlitevault.Init(dbPath, pass1)
	if err != nil {
		t.Fatalf("init vault: %v", err)
	}
	_ = v.Close()

	mgr := New(dbPath, openVault)
	var transitions []bool
	mgr.SetOnStateChange(func(locked bool) {
		transitions = append(transitions, locked)
	})

	if !mgr.IsLocked() {
		t.Fatalf("expected manager to start locked")
	}
	if !mgr.Exists() {
		t.Fatalf("expected vault file to exist")
	}
	if err := mgr.WithStore(func(st store.Store) error { return nil }); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("expected ErrLocked when locked, got %v", err)
	}

	// Wrong passphrase fails.
	if err := mgr.Unlock(wrong, false); !errors.Is(err, store.ErrBadKey) {
		t.Fatalf("expected ErrBadKey, got %v", err)
	}
	if !mgr.IsLocked() {
		t.Fatalf("expected manager to stay locked after bad passphrase")
	}

	// Unlock succeeds and fires callback.
	if err := mgr.Unlock(pass1, false); err != nil {
		t.Fatalf("unlock failed: %v", err)
	}
	if mgr.IsLocked() {
		t.Fatalf("expected manager to be unlocked")
	}

	// Re-unlock with wrong passphrase fails even when already unlocked.
	if err := mgr.Unlock(wrong, false); !errors.Is(err, store.ErrBadKey) {
		t.Fatalf("expected ErrBadKey on wrong re-unlock, got %v", err)
	}

	// Store an item while unlocked.
	sec := secret.NewString("hello")
	defer sec.Destroy()
	if err := mgr.WithStore(func(st store.Store) error {
		it, err := st.CreateItem(ctx, sqlitevault.DefaultCollectionID, store.Item{
			Label:      "Test",
			Attributes: map[string]string{"k": "v"},
			Secret:     sec,
		}, false)
		if err != nil {
			return err
		}
		it.Secret.Destroy()
		return nil
	}); err != nil {
		t.Fatalf("WithStore CreateItem failed: %v", err)
	}

	// Rekey while unlocked with wrong old passphrase fails.
	if err := mgr.Rekey(ctx, wrong, pass2); !errors.Is(err, store.ErrBadKey) {
		t.Fatalf("expected ErrBadKey on wrong rekey, got %v", err)
	}
	if err := mgr.Rekey(ctx, pass1, pass2); err != nil {
		t.Fatalf("Rekey while unlocked failed: %v", err)
	}

	// Lock zeroes and closes the store.
	if err := mgr.Lock(); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	if !mgr.IsLocked() {
		t.Fatalf("expected locked state")
	}
	if err := mgr.WithStore(func(st store.Store) error { return nil }); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("expected ErrLocked after Lock, got %v", err)
	}

	// Rekey while locked back to pass1.
	if err := mgr.Rekey(ctx, pass1, pass2); !errors.Is(err, store.ErrBadKey) {
		t.Fatalf("expected old pass1 to fail while locked, got %v", err)
	}
	if err := mgr.Rekey(ctx, pass2, pass1); err != nil {
		t.Fatalf("Rekey while locked failed: %v", err)
	}
	if !mgr.IsLocked() {
		t.Fatalf("expected manager to stay locked after locked Rekey")
	}

	// Unlock with pass1 and confirm item is intact.
	if err := mgr.Unlock(pass1, false); err != nil {
		t.Fatalf("Unlock with rekeyed pass1 failed: %v", err)
	}
	if err := mgr.WithStore(func(st store.Store) error {
		items, err := st.SearchItems(ctx, sqlitevault.DefaultCollectionID, map[string]string{"k": "v"})
		if err != nil {
			return err
		}
		if len(items) != 1 || items[0].Secret.StringValue() != "hello" {
			t.Fatalf("unexpected items: %+v", items)
		}
		items[0].Secret.Destroy()
		return nil
	}); err != nil {
		t.Fatalf("verify item failed: %v", err)
	}
	_ = mgr.Close()

	// Transitions: unlock(false), lock(true), unlock(false), close/lock(true).
	want := []bool{false, true, false, true}
	if len(transitions) != len(want) {
		t.Fatalf("expected transitions %v, got %v", want, transitions)
	}
	for i := range want {
		if transitions[i] != want[i] {
			t.Fatalf("transition[%d]: expected %v, got %v", i, want[i], transitions[i])
		}
	}
}
