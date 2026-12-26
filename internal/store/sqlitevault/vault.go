package sqlitevault

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/debdutdeb/sks/internal/secret"
	"github.com/debdutdeb/sks/internal/store"
)

const (
	DefaultCollectionID    = "default"
	DefaultCollectionLabel = "Default"
	DefaultAliasName       = "default"
	LoginAliasName         = "login"
	DefaultContentType     = "text/plain"
)

// sqliteSerializer matches the Serialize/Deserialize methods exposed by modernc.org/sqlite connections.
type sqliteSerializer interface {
	Serialize() ([]byte, error)
	Deserialize([]byte) error
}

// Vault implements store.Store using a pure-Go in-memory SQLite database
// persisted atomically as an Argon2id + AES-256-GCM encrypted file on every mutation.
type Vault struct {
	mu     sync.Mutex
	db     *sql.DB
	path   string
	key    *secret.Bytes
	salt   []byte
	params kdfParams
	closed bool
}

var _ store.Store = (*Vault)(nil)

// Open opens an existing encrypted vault at path, or creates one if createIfMissing is true.
func Open(path string, passphrase *secret.Bytes, createIfMissing bool) (*Vault, error) {
	return openWithParams(path, passphrase, createIfMissing, defaultKDFParams)
}

// Init creates a new encrypted vault at path and fails with store.ErrAlreadyExists if it already exists.
func Init(path string, passphrase *secret.Bytes) (*Vault, error) {
	return initWithParams(path, passphrase, defaultKDFParams)
}

// Recreate creates a fresh encrypted vault, atomically replacing any existing file at path.
func Recreate(path string, passphrase *secret.Bytes) (*Vault, error) {
	return recreateWithParams(path, passphrase, defaultKDFParams)
}

func validatePassphrase(passphrase *secret.Bytes) error {
	if passphrase == nil || passphrase.Len() == 0 {
		return errors.New("passphrase must not be empty")
	}
	return nil
}

func openMemoryDB() (*sql.DB, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, fmt.Errorf("open in-memory sqlite: %w", err)
	}
	// An in-memory SQLite database belongs strictly to a single physical connection.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db, nil
}

func deserializeInto(ctx context.Context, db *sql.DB, data []byte) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	return conn.Raw(func(driverConn any) error {
		s, ok := driverConn.(sqliteSerializer)
		if !ok {
			return errors.New("sqlite driver does not support Deserialize")
		}
		return s.Deserialize(data)
	})
}

func serializeFrom(ctx context.Context, db *sql.DB) ([]byte, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var data []byte
	err = conn.Raw(func(driverConn any) error {
		s, ok := driverConn.(sqliteSerializer)
		if !ok {
			return errors.New("sqlite driver does not support Serialize")
		}
		var serr error
		data, serr = s.Serialize()
		return serr
	})
	return data, err
}

func initWithParams(path string, passphrase *secret.Bytes, params kdfParams) (*Vault, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%w: %s", store.ErrAlreadyExists, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat vault path: %w", err)
	}
	return recreateWithParams(path, passphrase, params)
}

func recreateWithParams(path string, passphrase *secret.Bytes, params kdfParams) (*Vault, error) {
	if err := validatePassphrase(passphrase); err != nil {
		return nil, err
	}
	salt, err := randomBytes(saltLen)
	if err != nil {
		return nil, err
	}
	rawKey := deriveKey(passphrase.Bytes(), params, salt)
	key := secret.NewBytes(rawKey)
	clear(rawKey)

	db, err := openMemoryDB()
	if err != nil {
		key.Destroy()
		return nil, err
	}

	v := &Vault{
		db:     db,
		path:   path,
		key:    key,
		salt:   salt,
		params: params,
	}

	ctx := context.Background()
	if err := v.configureAndMigrateLocked(ctx); err != nil {
		_ = v.Close()
		return nil, err
	}
	if _, err := v.ensureDefaultCollectionLocked(ctx); err != nil {
		_ = v.Close()
		return nil, err
	}
	if err := v.persistLocked(ctx); err != nil {
		_ = v.Close()
		return nil, err
	}
	return v, nil
}

func openWithParams(path string, passphrase *secret.Bytes, createIfMissing bool, params kdfParams) (*Vault, error) {
	if err := validatePassphrase(passphrase); err != nil {
		return nil, err
	}

	blob, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !createIfMissing {
				return nil, fmt.Errorf("%w: %s", store.ErrNotFound, path)
			}
			return recreateWithParams(path, passphrase, params)
		}
		return nil, fmt.Errorf("read vault file: %w", err)
	}

	plaintext, rawKey, fileParams, salt, err := decryptVault(passphrase.Bytes(), blob)
	if err != nil {
		return nil, err
	}
	key := secret.NewBytes(rawKey)
	clear(rawKey)

	db, err := openMemoryDB()
	if err != nil {
		clear(plaintext)
		key.Destroy()
		return nil, err
	}

	ctx := context.Background()
	if err := deserializeInto(ctx, db, plaintext); err != nil {
		clear(plaintext)
		_ = db.Close()
		key.Destroy()
		return nil, fmt.Errorf("deserialize vault database: %w", err)
	}
	clear(plaintext)

	v := &Vault{
		db:     db,
		path:   path,
		key:    key,
		salt:   salt,
		params: fileParams,
	}

	if err := v.configureAndMigrateLocked(ctx); err != nil {
		_ = v.Close()
		return nil, err
	}
	created, err := v.ensureDefaultCollectionLocked(ctx)
	if err != nil {
		_ = v.Close()
		return nil, err
	}
	if created {
		if err := v.persistLocked(ctx); err != nil {
			_ = v.Close()
			return nil, err
		}
	}
	return v, nil
}

func (v *Vault) configureAndMigrateLocked(ctx context.Context) error {
	// Re-apply foreign_keys after Deserialize since a fresh pager is attached.
	if _, err := v.db.ExecContext(ctx, `PRAGMA foreign_keys = ON;`); err != nil {
		return fmt.Errorf("enable foreign keys: %w", err)
	}

	const schema = `
CREATE TABLE IF NOT EXISTS collections (
	id TEXT PRIMARY KEY,
	label TEXT NOT NULL,
	locked INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	modified_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS aliases (
	name TEXT PRIMARY KEY,
	collection_id TEXT NOT NULL REFERENCES collections(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS items (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	collection_id TEXT NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
	label TEXT NOT NULL,
	content_type TEXT NOT NULL,
	secret BLOB NOT NULL,
	locked INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	modified_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS item_attributes (
	item_id INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
	attr_key TEXT NOT NULL,
	attr_value TEXT NOT NULL,
	PRIMARY KEY (item_id, attr_key)
);

CREATE INDEX IF NOT EXISTS idx_item_attributes_kv ON item_attributes(attr_key, attr_value);
`
	if _, err := v.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	return nil
}

func (v *Vault) ensureDefaultCollectionLocked(ctx context.Context) (bool, error) {
	var count int
	if err := v.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM collections`).Scan(&count); err != nil {
		return false, fmt.Errorf("count collections: %w", err)
	}
	if count > 0 {
		return false, nil
	}
	now := time.Now().Unix()
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO collections (id, label, locked, created_at, modified_at) VALUES (?, ?, 0, ?, ?)`,
		DefaultCollectionID, DefaultCollectionLabel, now, now,
	); err != nil {
		return false, fmt.Errorf("insert default collection: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO aliases (name, collection_id) VALUES (?, ?)`,
		DefaultAliasName, DefaultCollectionID,
	); err != nil {
		return false, fmt.Errorf("insert default alias: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO aliases (name, collection_id) VALUES (?, ?)`,
		LoginAliasName, DefaultCollectionID,
	); err != nil {
		return false, fmt.Errorf("insert login alias: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (v *Vault) checkOpenLocked() error {
	if v.closed {
		return errors.New("vault is closed")
	}
	return nil
}

func (v *Vault) persistLocked(ctx context.Context) error {
	raw, err := serializeFrom(ctx, v.db)
	if err != nil {
		return fmt.Errorf("serialize vault database: %w", err)
	}
	defer clear(raw)

	encrypted, err := encryptVault(v.key.Bytes(), v.params, v.salt, raw)
	if err != nil {
		return fmt.Errorf("encrypt vault: %w", err)
	}

	dir := filepath.Dir(v.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".sks-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp vault file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp vault file: %w", err)
	}
	if _, err := tmp.Write(encrypted); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp vault file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp vault file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp vault file: %w", err)
	}
	if err := os.Rename(tmpPath, v.path); err != nil {
		return fmt.Errorf("replace vault file: %w", err)
	}
	cleanup = false
	return nil
}

// ListCollections returns all collections sorted by ID.
func (v *Vault) ListCollections(ctx context.Context) ([]store.Collection, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}

	rows, err := v.db.QueryContext(ctx,
		`SELECT id, label, locked, created_at, modified_at FROM collections ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []store.Collection
	for rows.Next() {
		var c store.Collection
		var locked int
		if err := rows.Scan(&c.ID, &c.Label, &locked, &c.Created, &c.Modified); err != nil {
			return nil, err
		}
		c.Locked = locked != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCollection returns a single collection by ID.
func (v *Vault) GetCollection(ctx context.Context, id string) (*store.Collection, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}
	return v.getCollectionTx(ctx, v.db, id)
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (v *Vault) getCollectionTx(ctx context.Context, q queryRower, id string) (*store.Collection, error) {
	var c store.Collection
	var locked int
	err := q.QueryRowContext(ctx,
		`SELECT id, label, locked, created_at, modified_at FROM collections WHERE id = ?`, id,
	).Scan(&c.ID, &c.Label, &locked, &c.Created, &c.Modified)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.Locked = locked != 0
	return &c, nil
}

// CreateCollection creates a new collection and optionally binds alias to it.
func (v *Vault) CreateCollection(ctx context.Context, id, label, alias string) (*store.Collection, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}

	if _, err := v.getCollectionTx(ctx, v.db, id); err == nil {
		return nil, store.ErrAlreadyExists
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}

	now := time.Now().Unix()
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO collections (id, label, locked, created_at, modified_at) VALUES (?, ?, 0, ?, ?)`,
		id, label, now, now,
	); err != nil {
		return nil, err
	}
	if alias != "" {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO aliases (name, collection_id) VALUES (?, ?)
			 ON CONFLICT(name) DO UPDATE SET collection_id = excluded.collection_id`,
			alias, id,
		); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if err := v.persistLocked(ctx); err != nil {
		return nil, err
	}
	return &store.Collection{
		ID:       id,
		Label:    label,
		Locked:   false,
		Created:  now,
		Modified: now,
	}, nil
}

// UpdateCollectionLabel updates the label of an existing collection.
func (v *Vault) UpdateCollectionLabel(ctx context.Context, id, label string) (*store.Collection, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	c, err := v.getCollectionTx(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE collections SET label = ?, modified_at = ? WHERE id = ?`,
		label, now, id,
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if err := v.persistLocked(ctx); err != nil {
		return nil, err
	}
	c.Label = label
	c.Modified = now
	return c, nil
}

// DeleteCollection removes a collection, its items, and any aliases referencing it.
func (v *Vault) DeleteCollection(ctx context.Context, id string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return err
	}

	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `DELETE FROM collections WHERE id = ?`, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return v.persistLocked(ctx)
}

// GetAlias returns the collection ID bound to name.
func (v *Vault) GetAlias(ctx context.Context, name string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return "", err
	}

	var collID string
	err := v.db.QueryRowContext(ctx, `SELECT collection_id FROM aliases WHERE name = ?`, name).Scan(&collID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", store.ErrNotFound
	}
	return collID, err
}

// SetAlias binds name to collectionID, or deletes the alias if collectionID is empty.
func (v *Vault) SetAlias(ctx context.Context, name, collectionID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return err
	}

	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if collectionID == "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM aliases WHERE name = ?`, name); err != nil {
			return err
		}
	} else {
		if _, err := v.getCollectionTx(ctx, tx, collectionID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO aliases (name, collection_id) VALUES (?, ?)
			 ON CONFLICT(name) DO UPDATE SET collection_id = excluded.collection_id`,
			name, collectionID,
		); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return v.persistLocked(ctx)
}

// ListAliases returns all alias -> collectionID mappings.
func (v *Vault) ListAliases(ctx context.Context) (map[string]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}

	rows, err := v.db.QueryContext(ctx, `SELECT name, collection_id FROM aliases`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]string)
	for rows.Next() {
		var name, collID string
		if err := rows.Scan(&name, &collID); err != nil {
			return nil, err
		}
		out[name] = collID
	}
	return out, rows.Err()
}

type queryer interface {
	queryRower
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func loadItemAttrsTx(ctx context.Context, q queryer, itemID int64) (map[string]string, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT attr_key, attr_value FROM item_attributes WHERE item_id = ?`, itemID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	attrs := make(map[string]string)
	for rows.Next() {
		var k, val string
		if err := rows.Scan(&k, &val); err != nil {
			return nil, err
		}
		attrs[k] = val
	}
	return attrs, rows.Err()
}

func (v *Vault) getItemTx(ctx context.Context, q queryer, collectionID string, itemID int64) (*store.Item, error) {
	var it store.Item
	var rawSecret []byte
	var locked int
	err := q.QueryRowContext(ctx,
		`SELECT id, collection_id, label, content_type, secret, locked, created_at, modified_at
		 FROM items WHERE collection_id = ? AND id = ?`,
		collectionID, itemID,
	).Scan(&it.ID, &it.CollectionID, &it.Label, &it.ContentType, &rawSecret, &locked, &it.Created, &it.Modified)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	it.Secret = secret.NewBytes(rawSecret)
	clear(rawSecret)
	it.Locked = locked != 0
	attrs, err := loadItemAttrsTx(ctx, q, it.ID)
	if err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	it.Attributes = attrs
	return &it, nil
}

func (v *Vault) listItemsTx(ctx context.Context, q queryer, collectionID string) ([]store.Item, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if collectionID != "" {
		rows, err = q.QueryContext(ctx,
			`SELECT id, collection_id, label, content_type, secret, locked, created_at, modified_at
			 FROM items WHERE collection_id = ? ORDER BY id`, collectionID)
	} else {
		rows, err = q.QueryContext(ctx,
			`SELECT id, collection_id, label, content_type, secret, locked, created_at, modified_at
			 FROM items ORDER BY collection_id, id`)
	}
	if err != nil {
		return nil, err
	}

	var items []store.Item
	for rows.Next() {
		var it store.Item
		var rawSecret []byte
		var locked int
		if err := rows.Scan(&it.ID, &it.CollectionID, &it.Label, &it.ContentType, &rawSecret, &locked, &it.Created, &it.Modified); err != nil {
			rows.Close()
			destroyItems(items)
			return nil, err
		}
		it.Secret = secret.NewBytes(rawSecret)
		clear(rawSecret)
		it.Locked = locked != 0
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		destroyItems(items)
		return nil, err
	}
	rows.Close()

	// Load attributes after closing the outer rows cursor because MaxOpenConns=1.
	for i := range items {
		attrs, err := loadItemAttrsTx(ctx, q, items[i].ID)
		if err != nil {
			destroyItems(items)
			return nil, err
		}
		items[i].Attributes = attrs
	}
	return items, nil
}

func destroyItems(items []store.Item) {
	for i := range items {
		items[i].Secret.Destroy()
	}
}

// ListItems returns all items in collectionID.
func (v *Vault) ListItems(ctx context.Context, collectionID string) ([]store.Item, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}
	if _, err := v.getCollectionTx(ctx, v.db, collectionID); err != nil {
		return nil, err
	}
	return v.listItemsTx(ctx, v.db, collectionID)
}

// GetItem returns a single item by collectionID and itemID.
func (v *Vault) GetItem(ctx context.Context, collectionID string, itemID int64) (*store.Item, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}
	return v.getItemTx(ctx, v.db, collectionID, itemID)
}

func attrsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

func attrsMatchSubset(have, want map[string]string) bool {
	for k, vw := range want {
		if vh, ok := have[k]; !ok || vh != vw {
			return false
		}
	}
	return true
}

// CreateItem creates an item in collectionID. When replace is true, an existing item
// in collectionID with the exact same attributes is updated in place.
func (v *Vault) CreateItem(ctx context.Context, collectionID string, item store.Item, replace bool) (*store.Item, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}

	contentType := item.ContentType
	if contentType == "" {
		contentType = DefaultContentType
	}
	var secBytes []byte
	if item.Secret != nil {
		secBytes = item.Secret.Bytes()
	}
	attrs := make(map[string]string, len(item.Attributes))
	maps.Copy(attrs, item.Attributes)

	now := time.Now().Unix()
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	coll, err := v.getCollectionTx(ctx, tx, collectionID)
	if err != nil {
		return nil, err
	}
	if coll.Locked {
		return nil, store.ErrLocked
	}

	var result *store.Item
	if replace {
		existing, err := v.listItemsTx(ctx, tx, collectionID)
		if err != nil {
			return nil, err
		}
		var match *store.Item
		for i := range existing {
			if attrsEqual(existing[i].Attributes, attrs) {
				cp := existing[i]
				match = &cp
				match.Secret = existing[i].Secret.Clone()
				break
			}
		}
		destroyItems(existing)
		if match != nil {
			if match.Locked {
				match.Secret.Destroy()
				return nil, store.ErrLocked
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE items SET label = ?, content_type = ?, secret = ?, modified_at = ? WHERE id = ?`,
				item.Label, contentType, secBytes, now, match.ID,
			); err != nil {
				match.Secret.Destroy()
				return nil, err
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE collections SET modified_at = ? WHERE id = ?`, now, collectionID,
			); err != nil {
				match.Secret.Destroy()
				return nil, err
			}
			match.Secret.Destroy()
			result = &store.Item{
				ID:           match.ID,
				CollectionID: collectionID,
				Label:        item.Label,
				Attributes:   attrs,
				ContentType:  contentType,
				Secret:       secret.NewBytes(secBytes),
				Locked:       false,
				Created:      match.Created,
				Modified:     now,
			}
		}
	}

	if result == nil {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO items (collection_id, label, content_type, secret, locked, created_at, modified_at)
			 VALUES (?, ?, ?, ?, 0, ?, ?)`,
			collectionID, item.Label, contentType, secBytes, now, now,
		)
		if err != nil {
			return nil, err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return nil, err
		}
		for k, val := range attrs {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO item_attributes (item_id, attr_key, attr_value) VALUES (?, ?, ?)`,
				id, k, val,
			); err != nil {
				return nil, err
			}
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE collections SET modified_at = ? WHERE id = ?`, now, collectionID,
		); err != nil {
			return nil, err
		}
		result = &store.Item{
			ID:           id,
			CollectionID: collectionID,
			Label:        item.Label,
			Attributes:   attrs,
			ContentType:  contentType,
			Secret:       secret.NewBytes(secBytes),
			Locked:       false,
			Created:      now,
			Modified:     now,
		}
	}

	if err := tx.Commit(); err != nil {
		result.Secret.Destroy()
		return nil, err
	}
	if err := v.persistLocked(ctx); err != nil {
		result.Secret.Destroy()
		return nil, err
	}
	return result, nil
}

// UpdateItemLabel updates an item's label.
func (v *Vault) UpdateItemLabel(ctx context.Context, collectionID string, itemID int64, label string) (*store.Item, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	coll, err := v.getCollectionTx(ctx, tx, collectionID)
	if err != nil {
		return nil, err
	}
	if coll.Locked {
		return nil, store.ErrLocked
	}
	it, err := v.getItemTx(ctx, tx, collectionID, itemID)
	if err != nil {
		return nil, err
	}
	if it.Locked {
		it.Secret.Destroy()
		return nil, store.ErrLocked
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE items SET label = ?, modified_at = ? WHERE id = ?`, label, now, itemID,
	); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE collections SET modified_at = ? WHERE id = ?`, now, collectionID,
	); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	if err := v.persistLocked(ctx); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	it.Label = label
	it.Modified = now
	return it, nil
}

// UpdateItemAttributes replaces an item's lookup attributes.
func (v *Vault) UpdateItemAttributes(ctx context.Context, collectionID string, itemID int64, attrs map[string]string) (*store.Item, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}

	newAttrs := make(map[string]string, len(attrs))
	maps.Copy(newAttrs, attrs)

	now := time.Now().Unix()
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	coll, err := v.getCollectionTx(ctx, tx, collectionID)
	if err != nil {
		return nil, err
	}
	if coll.Locked {
		return nil, store.ErrLocked
	}
	it, err := v.getItemTx(ctx, tx, collectionID, itemID)
	if err != nil {
		return nil, err
	}
	if it.Locked {
		it.Secret.Destroy()
		return nil, store.ErrLocked
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM item_attributes WHERE item_id = ?`, itemID); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	for k, val := range newAttrs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO item_attributes (item_id, attr_key, attr_value) VALUES (?, ?, ?)`,
			itemID, k, val,
		); err != nil {
			it.Secret.Destroy()
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE items SET modified_at = ? WHERE id = ?`, now, itemID,
	); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE collections SET modified_at = ? WHERE id = ?`, now, collectionID,
	); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	if err := v.persistLocked(ctx); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	it.Attributes = newAttrs
	it.Modified = now
	return it, nil
}

// UpdateItemSecret updates an item's secret payload and content type.
func (v *Vault) UpdateItemSecret(ctx context.Context, collectionID string, itemID int64, contentType string, sec *secret.Bytes) (*store.Item, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}

	if contentType == "" {
		contentType = DefaultContentType
	}
	var secBytes []byte
	if sec != nil {
		secBytes = sec.Bytes()
	}

	now := time.Now().Unix()
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	coll, err := v.getCollectionTx(ctx, tx, collectionID)
	if err != nil {
		return nil, err
	}
	if coll.Locked {
		return nil, store.ErrLocked
	}
	it, err := v.getItemTx(ctx, tx, collectionID, itemID)
	if err != nil {
		return nil, err
	}
	if it.Locked {
		it.Secret.Destroy()
		return nil, store.ErrLocked
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE items SET content_type = ?, secret = ?, modified_at = ? WHERE id = ?`,
		contentType, secBytes, now, itemID,
	); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE collections SET modified_at = ? WHERE id = ?`, now, collectionID,
	); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	if err := v.persistLocked(ctx); err != nil {
		it.Secret.Destroy()
		return nil, err
	}
	it.Secret.Destroy()
	it.ContentType = contentType
	it.Secret = secret.NewBytes(secBytes)
	it.Modified = now
	return it, nil
}

// DeleteItem deletes an item from collectionID.
func (v *Vault) DeleteItem(ctx context.Context, collectionID string, itemID int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return err
	}

	now := time.Now().Unix()
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`DELETE FROM items WHERE collection_id = ? AND id = ?`, collectionID, itemID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE collections SET modified_at = ? WHERE id = ?`, now, collectionID,
	); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return v.persistLocked(ctx)
}

// SearchItems returns items whose attributes contain all key/value pairs in attrs.
// If collectionID is empty, all collections are searched.
func (v *Vault) SearchItems(ctx context.Context, collectionID string, attrs map[string]string) ([]store.Item, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return nil, err
	}

	all, err := v.listItemsTx(ctx, v.db, collectionID)
	if err != nil {
		return nil, err
	}
	if len(attrs) == 0 {
		return all, nil
	}

	var matched []store.Item
	for i := range all {
		if attrsMatchSubset(all[i].Attributes, attrs) {
			matched = append(matched, all[i])
		} else {
			all[i].Secret.Destroy()
		}
	}
	return matched, nil
}

// SetCollectionLocked updates a collection's locked state and persists to disk.
func (v *Vault) SetCollectionLocked(ctx context.Context, id string, locked bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return err
	}

	val := 0
	if locked {
		val = 1
	}
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `UPDATE collections SET locked = ? WHERE id = ?`, val, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return v.persistLocked(ctx)
}

// SetItemLocked updates an item's locked state and persists to disk.
func (v *Vault) SetItemLocked(ctx context.Context, collectionID string, itemID int64, locked bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return err
	}

	val := 0
	if locked {
		val = 1
	}
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`UPDATE items SET locked = ? WHERE collection_id = ? AND id = ?`, val, collectionID, itemID)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return store.ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return v.persistLocked(ctx)
}

// VerifyPassphrase checks whether passphrase matches the currently unlocked vault key.
func (v *Vault) VerifyPassphrase(passphrase *secret.Bytes) bool {
	if passphrase == nil || passphrase.Len() == 0 {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || v.key == nil {
		return false
	}
	cand := deriveKey(passphrase.Bytes(), v.params, v.salt)
	defer clear(cand)
	return subtle.ConstantTimeCompare(cand, v.key.Bytes()) == 1
}

// Rekey re-encrypts the vault using a fresh salt and key derived from newPassphrase.
func (v *Vault) Rekey(ctx context.Context, newPassphrase *secret.Bytes) error {
	if err := validatePassphrase(newPassphrase); err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpenLocked(); err != nil {
		return err
	}

	newSalt, err := randomBytes(saltLen)
	if err != nil {
		return err
	}
	rawKey := deriveKey(newPassphrase.Bytes(), v.params, newSalt)
	newKey := secret.NewBytes(rawKey)
	clear(rawKey)

	oldKey := v.key
	oldSalt := v.salt
	v.key = newKey
	v.salt = newSalt

	if err := v.persistLocked(ctx); err != nil {
		v.key = oldKey
		v.salt = oldSalt
		newKey.Destroy()
		return err
	}
	oldKey.Destroy()
	clear(oldSalt)
	return nil
}

// Close zeroes key material and closes the in-memory SQLite database.
func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil
	}
	v.closed = true
	v.key.Destroy()
	clear(v.salt)
	v.salt = nil
	if v.db != nil {
		return v.db.Close()
	}
	return nil
}
