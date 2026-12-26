package vaultmgr

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/debdutdeb/sks/internal/secret"
	"github.com/debdutdeb/sks/internal/store"
)

// OpenFunc opens (or creates) a backing store using the supplied passphrase.
type OpenFunc func(path string, passphrase *secret.Bytes, createIfMissing bool) (store.Store, error)

type passphraseVerifier interface {
	VerifyPassphrase(passphrase *secret.Bytes) bool
}

// Manager coordinates real vault locking and unlocking around a store.Store.
// When locked, the backing store is closed so key material and decrypted data are not held in memory.
type Manager struct {
	mu            sync.RWMutex
	path          string
	openFn        OpenFunc
	store         store.Store
	lastActivity  atomic.Int64 // UnixNano
	onStateChange func(locked bool)
}

// New returns a Manager that starts locked.
func New(path string, openFn OpenFunc) *Manager {
	m := &Manager{
		path:   path,
		openFn: openFn,
	}
	m.Touch()
	return m
}

// NewUnlocked returns a Manager initialized with an already-opened store.
func NewUnlocked(path string, openFn OpenFunc, st store.Store) *Manager {
	m := &Manager{
		path:   path,
		openFn: openFn,
		store:  st,
	}
	m.Touch()
	return m
}

// SetOnStateChange registers a callback invoked (without holding m.mu) whenever
// the lock state transitions between locked and unlocked.
func (m *Manager) SetOnStateChange(fn func(locked bool)) {
	m.mu.Lock()
	m.onStateChange = fn
	m.mu.Unlock()
}

// Path returns the vault file path.
func (m *Manager) Path() string {
	return m.path
}

// Exists reports whether the vault file exists on disk.
func (m *Manager) Exists() bool {
	_, err := os.Stat(m.path)
	return err == nil
}

// IsLocked reports whether the vault is currently locked.
func (m *Manager) IsLocked() bool {
	m.mu.RLock()
	locked := m.store == nil
	m.mu.RUnlock()
	return locked
}

// Touch updates the last activity timestamp for idle auto-lock tracking.
func (m *Manager) Touch() {
	m.lastActivity.Store(time.Now().UnixNano())
}

// LastActivity returns the timestamp of the most recent unlock or store operation.
func (m *Manager) LastActivity() time.Time {
	return time.Unix(0, m.lastActivity.Load())
}

// Unlock opens the vault using passphrase. If already unlocked, it verifies the
// passphrase (when supported by the backing store) and refreshes activity.
func (m *Manager) Unlock(passphrase *secret.Bytes, createIfMissing bool) error {
	m.mu.Lock()
	if m.store != nil {
		if verifier, ok := m.store.(passphraseVerifier); ok {
			if !verifier.VerifyPassphrase(passphrase) {
				m.mu.Unlock()
				return store.ErrBadKey
			}
		}
		m.Touch()
		m.mu.Unlock()
		return nil
	}
	st, err := m.openFn(m.path, passphrase, createIfMissing)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	m.store = st
	m.Touch()
	cb := m.onStateChange
	m.mu.Unlock()

	if cb != nil {
		cb(false)
	}
	return nil
}

// Lock closes the backing store so keys and decrypted data are cleared from memory.
func (m *Manager) Lock() error {
	m.mu.Lock()
	if m.store == nil {
		m.mu.Unlock()
		return nil
	}
	st := m.store
	m.store = nil
	cb := m.onStateChange
	m.mu.Unlock()

	err := st.Close()
	if cb != nil {
		cb(true)
	}
	return err
}

// Rekey rotates the vault passphrase either in place (when unlocked) or by
// temporarily opening and immediately closing the vault (when locked).
func (m *Manager) Rekey(ctx context.Context, oldPass, newPass *secret.Bytes) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.store != nil {
		if verifier, ok := m.store.(passphraseVerifier); ok {
			if !verifier.VerifyPassphrase(oldPass) {
				return store.ErrBadKey
			}
		}
		if err := m.store.Rekey(ctx, newPass); err != nil {
			return err
		}
		m.Touch()
		return nil
	}

	st, err := m.openFn(m.path, oldPass, false)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.Rekey(ctx, newPass)
}

// WithStore runs fn while holding a read lock on the unlocked store.
// Returns store.ErrLocked if the vault is currently locked.
func (m *Manager) WithStore(fn func(st store.Store) error) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.store == nil {
		return store.ErrLocked
	}
	m.Touch()
	return fn(m.store)
}

// Close locks and closes the backing store if unlocked.
func (m *Manager) Close() error {
	return m.Lock()
}
