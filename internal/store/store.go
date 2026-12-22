package store

import (
	"context"
	"errors"

	"github.com/debdutdeb/sks/internal/secret"
)

var (
	// ErrBadKey indicates the supplied passphrase cannot decrypt the keyring store.
	ErrBadKey = errors.New("encryption key is invalid, unable to decrypt keyring")
	// ErrNotFound indicates the requested collection, alias, or item does not exist.
	ErrNotFound = errors.New("not found")
	// ErrAlreadyExists indicates a store or object already exists.
	ErrAlreadyExists = errors.New("already exists")
	// ErrLocked indicates the requested operation requires an unlocked object.
	ErrLocked = errors.New("object is locked")
)

// Collection represents a keyring collection containing secret items.
type Collection struct {
	ID       string
	Label    string
	Locked   bool
	Created  int64 // Unix seconds
	Modified int64 // Unix seconds
}

// Item represents a secret stored together with lookup attributes and metadata.
type Item struct {
	ID           int64
	CollectionID string
	Label        string
	Attributes   map[string]string
	ContentType  string
	Secret       *secret.Bytes
	Locked       bool
	Created      int64 // Unix seconds
	Modified     int64 // Unix seconds
}

// Store defines the backend interface for keyring persistence.
// Implementations include the pure-Go encrypted SQLite vault and potential future CGO SQLCipher backends.
type Store interface {
	// Collections & aliases
	ListCollections(ctx context.Context) ([]Collection, error)
	GetCollection(ctx context.Context, id string) (*Collection, error)
	CreateCollection(ctx context.Context, id, label, alias string) (*Collection, error)
	UpdateCollectionLabel(ctx context.Context, id, label string) (*Collection, error)
	DeleteCollection(ctx context.Context, id string) error
	GetAlias(ctx context.Context, name string) (string, error)
	SetAlias(ctx context.Context, name, collectionID string) error
	ListAliases(ctx context.Context) (map[string]string, error)

	// Items
	ListItems(ctx context.Context, collectionID string) ([]Item, error)
	GetItem(ctx context.Context, collectionID string, itemID int64) (*Item, error)
	CreateItem(ctx context.Context, collectionID string, item Item, replace bool) (*Item, error)
	UpdateItemLabel(ctx context.Context, collectionID string, itemID int64, label string) (*Item, error)
	UpdateItemAttributes(ctx context.Context, collectionID string, itemID int64, attrs map[string]string) (*Item, error)
	UpdateItemSecret(ctx context.Context, collectionID string, itemID int64, contentType string, sec *secret.Bytes) (*Item, error)
	DeleteItem(ctx context.Context, collectionID string, itemID int64) error
	// SearchItems returns items matching all supplied attributes.
	// If collectionID is empty, all collections are searched.
	SearchItems(ctx context.Context, collectionID string, attrs map[string]string) ([]Item, error)

	// Locking & lifecycle
	SetCollectionLocked(ctx context.Context, id string, locked bool) error
	SetItemLocked(ctx context.Context, collectionID string, itemID int64, locked bool) error
	Rekey(ctx context.Context, newPassphrase *secret.Bytes) error
	Close() error
}
