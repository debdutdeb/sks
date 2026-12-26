package sqlitevault

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/debdutdeb/sks/internal/secret"
	"github.com/debdutdeb/sks/internal/store"
)

var testKDF = kdfParams{
	time:    1,
	memory:  8 * 1024,
	threads: 1,
}

func TestVaultInitOpenWrongKeyAndPermissions(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sub", "sks.db")
	pass := secret.NewString("correct-horse")
	defer pass.Destroy()

	v, err := initWithParams(dbPath, pass, testKDF)
	if err != nil {
		t.Fatalf("initWithParams failed: %v", err)
	}

	// File must exist with 0600 permissions and must not contain plaintext SQLite header.
	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat vault: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read vault: %v", err)
	}
	if bytes.Contains(raw, []byte("SQLite format 3")) {
		t.Fatalf("vault file contains unencrypted SQLite header")
	}

	// Second Init must fail with ErrAlreadyExists.
	if _, err := initWithParams(dbPath, pass, testKDF); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}

	// Default collection and alias must exist.
	colls, err := v.ListCollections(ctx)
	if err != nil || len(colls) != 1 || colls[0].ID != DefaultCollectionID {
		t.Fatalf("expected default collection, got %+v err=%v", colls, err)
	}
	aliasTarget, err := v.GetAlias(ctx, DefaultAliasName)
	if err != nil || aliasTarget != DefaultCollectionID {
		t.Fatalf("expected default alias -> default, got %q err=%v", aliasTarget, err)
	}
	loginTarget, err := v.GetAlias(ctx, LoginAliasName)
	if err != nil || loginTarget != DefaultCollectionID {
		t.Fatalf("expected login alias -> default, got %q err=%v", loginTarget, err)
	}
	if !v.VerifyPassphrase(pass) {
		t.Fatalf("expected VerifyPassphrase(pass) to succeed")
	}
	wrong := secret.NewString("wrong")
	defer wrong.Destroy()
	if v.VerifyPassphrase(wrong) {
		t.Fatalf("expected VerifyPassphrase(wrong) to fail")
	}
	if err := v.Close(); err != nil {
		t.Fatalf("close vault: %v", err)
	}

	// Wrong passphrase must fail with ErrBadKey.
	badPass := secret.NewString("wrong-battery")
	defer badPass.Destroy()
	if _, err := openWithParams(dbPath, badPass, false, testKDF); !errors.Is(err, store.ErrBadKey) {
		t.Fatalf("expected ErrBadKey, got %v", err)
	}

	// Corrupted ciphertext must fail with ErrBadKey.
	corrupted := append([]byte(nil), raw...)
	corrupted[len(corrupted)-1] ^= 0xff
	corruptPath := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(corruptPath, corrupted, 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	if _, err := openWithParams(corruptPath, pass, false, testKDF); !errors.Is(err, store.ErrBadKey) {
		t.Fatalf("expected ErrBadKey for corrupted vault, got %v", err)
	}

	// Invalid magic must return format error.
	badMagicPath := filepath.Join(t.TempDir(), "plain.db")
	if err := os.WriteFile(badMagicPath, []byte("SQLite format 3\x00not a vault file at all..................................."), 0o600); err != nil {
		t.Fatalf("write plain file: %v", err)
	}
	if _, err := openWithParams(badMagicPath, pass, false, testKDF); !errors.Is(err, errInvalidVaultFormat) {
		t.Fatalf("expected errInvalidVaultFormat, got %v", err)
	}
}

func TestVaultCRUDPersistenceAndSearch(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sks.db")
	pass := secret.NewString("vault-pass")
	defer pass.Destroy()

	v, err := initWithParams(dbPath, pass, testKDF)
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}

	// Create collection and bind alias.
	work, err := v.CreateCollection(ctx, "work", "Work", "primary")
	if err != nil {
		t.Fatalf("CreateCollection failed: %v", err)
	}
	if work.Label != "Work" {
		t.Fatalf("unexpected label %q", work.Label)
	}
	if target, err := v.GetAlias(ctx, "primary"); err != nil || target != "work" {
		t.Fatalf("expected alias primary -> work, got %q err=%v", target, err)
	}

	// Create items.
	s1 := secret.NewString("super-secret-token")
	defer s1.Destroy()
	item1, err := v.CreateItem(ctx, DefaultCollectionID, store.Item{
		Label:       "GitHub",
		Attributes:  map[string]string{"service": "github", "user": "alice"},
		ContentType: "text/plain",
		Secret:      s1,
	}, false)
	if err != nil {
		t.Fatalf("CreateItem failed: %v", err)
	}

	s2 := secret.NewString("work-secret")
	defer s2.Destroy()
	item2, err := v.CreateItem(ctx, "work", store.Item{
		Label:      "WorkAPI",
		Attributes: map[string]string{"service": "api", "env": "prod"},
		Secret:     s2,
	}, false)
	if err != nil {
		t.Fatalf("CreateItem in work failed: %v", err)
	}

	// Replace=true with exact attributes updates item1 in place.
	s1New := secret.NewString("rotated-token")
	defer s1New.Destroy()
	replaced, err := v.CreateItem(ctx, DefaultCollectionID, store.Item{
		Label:      "GitHub Rotated",
		Attributes: map[string]string{"service": "github", "user": "alice"},
		Secret:     s1New,
	}, true)
	if err != nil {
		t.Fatalf("CreateItem replace failed: %v", err)
	}
	if replaced.ID != item1.ID {
		t.Fatalf("expected replaced ID %d, got %d", item1.ID, replaced.ID)
	}
	replaced.Secret.Destroy()

	// Verify persistence across close and reopen without manually saving.
	if err := v.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	v2, err := openWithParams(dbPath, pass, false, testKDF)
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer v2.Close()

	// Ensure vault file does not contain plaintext secret.
	raw, _ := os.ReadFile(dbPath)
	if bytes.Contains(raw, []byte("rotated-token")) || bytes.Contains(raw, []byte("work-secret")) {
		t.Fatalf("plaintext secret leaked to vault file on disk")
	}

	// SearchItems subset matching across all collections.
	found, err := v2.SearchItems(ctx, "", map[string]string{"service": "github"})
	if err != nil || len(found) != 1 {
		t.Fatalf("expected 1 github item, got %d err=%v", len(found), err)
	}
	if found[0].Label != "GitHub Rotated" || found[0].Secret.StringValue() != "rotated-token" {
		t.Fatalf("unexpected item after reopen: %+v", found[0])
	}
	found[0].Secret.Destroy()

	// Lock/unlock prevents mutation when locked.
	if err := v2.SetItemLocked(ctx, "work", item2.ID, true); err != nil {
		t.Fatalf("SetItemLocked failed: %v", err)
	}
	if _, err := v2.UpdateItemLabel(ctx, "work", item2.ID, "Blocked"); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("expected ErrLocked, got %v", err)
	}
	if err := v2.SetItemLocked(ctx, "work", item2.ID, false); err != nil {
		t.Fatalf("SetItemLocked(false) failed: %v", err)
	}

	// Update label, attributes, and secret.
	s2New := secret.NewString("work-secret-2")
	defer s2New.Destroy()
	if _, err := v2.UpdateItemLabel(ctx, "work", item2.ID, "WorkAPI v2"); err != nil {
		t.Fatalf("UpdateItemLabel failed: %v", err)
	}
	if _, err := v2.UpdateItemAttributes(ctx, "work", item2.ID, map[string]string{"service": "api", "env": "staging"}); err != nil {
		t.Fatalf("UpdateItemAttributes failed: %v", err)
	}
	updated, err := v2.UpdateItemSecret(ctx, "work", item2.ID, "text/plain", s2New)
	if err != nil {
		t.Fatalf("UpdateItemSecret failed: %v", err)
	}
	if updated.Secret.StringValue() != "work-secret-2" {
		t.Fatalf("expected updated secret, got %q", updated.Secret.StringValue())
	}
	updated.Secret.Destroy()

	// Delete item & collection.
	if err := v2.DeleteItem(ctx, DefaultCollectionID, item1.ID); err != nil {
		t.Fatalf("DeleteItem failed: %v", err)
	}
	if err := v2.DeleteCollection(ctx, "work"); err != nil {
		t.Fatalf("DeleteCollection failed: %v", err)
	}
	if _, err := v2.GetAlias(ctx, "primary"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected alias cascade delete ErrNotFound, got %v", err)
	}
}

func TestVaultRekeyAndRecreate(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "sks.db")
	oldPass := secret.NewString("old-pass")
	defer oldPass.Destroy()
	newPass := secret.NewString("new-pass")
	defer newPass.Destroy()

	v, err := initWithParams(dbPath, oldPass, testKDF)
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}
	sec := secret.NewString("keep-me")
	defer sec.Destroy()
	if _, err := v.CreateItem(ctx, DefaultCollectionID, store.Item{
		Label:      "Persist",
		Attributes: map[string]string{"k": "v"},
		Secret:     sec,
	}, false); err != nil {
		t.Fatalf("CreateItem failed: %v", err)
	}

	if err := v.Rekey(ctx, newPass); err != nil {
		t.Fatalf("Rekey failed: %v", err)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if _, err := openWithParams(dbPath, oldPass, false, testKDF); !errors.Is(err, store.ErrBadKey) {
		t.Fatalf("expected old passphrase to fail after Rekey, got %v", err)
	}

	v2, err := openWithParams(dbPath, newPass, false, testKDF)
	if err != nil {
		t.Fatalf("open with new passphrase failed: %v", err)
	}
	items, err := v2.SearchItems(ctx, DefaultCollectionID, map[string]string{"k": "v"})
	if err != nil || len(items) != 1 || items[0].Secret.StringValue() != "keep-me" {
		t.Fatalf("expected preserved item after Rekey, got %+v err=%v", items, err)
	}
	items[0].Secret.Destroy()
	_ = v2.Close()

	// Recreate replaces the vault cleanly.
	v3, err := recreateWithParams(dbPath, oldPass, testKDF)
	if err != nil {
		t.Fatalf("recreate failed: %v", err)
	}
	defer v3.Close()
	items, err = v3.ListItems(ctx, DefaultCollectionID)
	if err != nil || len(items) != 0 {
		t.Fatalf("expected empty recreated vault, got %d err=%v", len(items), err)
	}
}
