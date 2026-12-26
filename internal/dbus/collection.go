package dbus

import (
	"context"
	"errors"
	"fmt"

	"github.com/godbus/dbus/v5"

	"github.com/debdutdeb/sks/internal/store"
	"github.com/debdutdeb/sks/internal/store/sqlitevault"
)

type collectionObj struct {
	server *Server
	id     string
}

func (c *collectionObj) Delete() (dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()
	err := c.server.mgr.WithStore(func(st store.Store) error {
		return st.DeleteCollection(ctx, c.id)
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrLocked):
			return "", errIsLocked("vault is locked")
		case errors.Is(err, store.ErrNotFound):
			return "", errNoSuchObject(fmt.Sprintf("collection %s does not exist", c.id))
		default:
			return "", errFailed(err.Error())
		}
	}
	p := collectionPath(c.id)
	c.server.unexportCollection(c.id)
	c.server.refreshServiceCollectionsProp()
	_ = c.server.conn.Emit(ServicePath, IfaceService+".CollectionDeleted", p)
	return NoPrompt, nil
}

func (c *collectionObj) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()
	if c.server.mgr.IsLocked() && c.server.promptCfg.PromptOnSearch && c.server.prompter != nil {
		if _, err := c.server.unlockInteractive(ctx, ""); err != nil {
			c.server.logger.Warn("search unlock prompt failed", "error", err)
		}
	}

	var paths []dbus.ObjectPath
	err := c.server.mgr.WithStore(func(st store.Store) error {
		items, err := st.SearchItems(ctx, c.id, attributes)
		if err != nil {
			return err
		}
		paths = make([]dbus.ObjectPath, 0, len(items))
		for i := range items {
			items[i].Secret.Destroy()
			paths = append(paths, itemPath(c.id, items[i].ID))
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return make([]dbus.ObjectPath, 0), nil
		}
		return nil, errFailed(err.Error())
	}
	return paths, nil
}

func (c *collectionObj) CreateItem(properties map[string]dbus.Variant, secretVal DBusSecret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	sess, ok := c.server.getSession(secretVal.Session)
	if !ok {
		return "", "", errNoSession(fmt.Sprintf("session %s does not exist", secretVal.Session))
	}

	label, _, err := extractStringProp(properties, IfaceItem+".Label", "Label")
	if err != nil {
		return "", "", errInvalidArgs(err.Error())
	}
	attrs, _, err := extractAttrsProp(properties, IfaceItem+".Attributes", "Attributes")
	if err != nil {
		return "", "", errInvalidArgs(err.Error())
	}
	if attrs == nil {
		attrs = make(map[string]string)
	}

	sec, contentType, err := sess.decrypt(secretVal)
	if err != nil {
		return "", "", errInvalidArgs(fmt.Sprintf("decrypt secret: %v", err))
	}
	defer sec.Destroy()

	ctx := context.Background()
	var (
		created *store.Item
		existed bool
	)
	err = c.server.mgr.WithStore(func(st store.Store) error {
		beforeItems, lerr := st.ListItems(ctx, c.id)
		if lerr != nil {
			return lerr
		}
		beforeSet := make(map[int64]struct{}, len(beforeItems))
		for i := range beforeItems {
			beforeItems[i].Secret.Destroy()
			beforeSet[beforeItems[i].ID] = struct{}{}
		}
		it, cerr := st.CreateItem(ctx, c.id, store.Item{
			Label:       label,
			Attributes:  attrs,
			ContentType: contentType,
			Secret:      sec,
		}, replace)
		if cerr != nil {
			return cerr
		}
		it.Secret.Destroy()
		created = it
		_, existed = beforeSet[it.ID]
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return "", "", errNoSuchObject(fmt.Sprintf("collection %s does not exist", c.id))
		case errors.Is(err, store.ErrLocked):
			return "", "", errIsLocked("collection or item is locked")
		default:
			return "", "", errFailed(err.Error())
		}
	}
	return c.finishCreateItem(ctx, created, existed)
}

func (c *collectionObj) finishCreateItem(ctx context.Context, it *store.Item, existed bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	ip := itemPath(c.id, it.ID)
	cp := collectionPath(c.id)
	if !existed {
		if err := c.server.exportItem(c.id, it.ID); err != nil {
			return "", "", errFailed(err.Error())
		}
	} else {
		_ = c.server.conn.Emit(ip, IfaceProperties+".PropertiesChanged", IfaceItem, map[string]dbus.Variant{
			"Label":    dbus.MakeVariant(it.Label),
			"Modified": dbus.MakeVariant(uint64(it.Modified)),
		}, []string{})
	}

	itemPaths := c.listItemPaths(ctx)
	c.server.emitCollectionPropsChanged(c.id, map[string]dbus.Variant{
		"Items":    dbus.MakeVariant(itemPaths),
		"Modified": dbus.MakeVariant(uint64(it.Modified)),
	})
	if existed {
		_ = c.server.conn.Emit(cp, IfaceCollection+".ItemChanged", ip)
	} else {
		_ = c.server.conn.Emit(cp, IfaceCollection+".ItemCreated", ip)
	}
	_ = c.server.conn.Emit(ServicePath, IfaceService+".CollectionChanged", cp)
	return ip, NoPrompt, nil
}

func (c *collectionObj) listItemPaths(ctx context.Context) []dbus.ObjectPath {
	paths := make([]dbus.ObjectPath, 0)
	_ = c.server.mgr.WithStore(func(st store.Store) error {
		items, err := st.ListItems(ctx, c.id)
		if err != nil {
			return err
		}
		paths = make([]dbus.ObjectPath, 0, len(items))
		for i := range items {
			items[i].Secret.Destroy()
			paths = append(paths, itemPath(c.id, items[i].ID))
		}
		return nil
	})
	return paths
}

type collectionProps struct {
	server *Server
	id     string
}

func (p *collectionProps) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != IfaceCollection {
		return nil, dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", []any{"unknown interface " + iface})
	}
	ctx := context.Background()
	var res map[string]dbus.Variant
	err := p.server.mgr.WithStore(func(st store.Store) error {
		coll, err := st.GetCollection(ctx, p.id)
		if err != nil {
			return err
		}
		items, err := st.ListItems(ctx, p.id)
		if err != nil {
			return err
		}
		itemPaths := make([]dbus.ObjectPath, 0, len(items))
		for i := range items {
			items[i].Secret.Destroy()
			itemPaths = append(itemPaths, itemPath(p.id, items[i].ID))
		}
		res = map[string]dbus.Variant{
			"Items":    dbus.MakeVariant(itemPaths),
			"Label":    dbus.MakeVariant(coll.Label),
			"Locked":   dbus.MakeVariant(coll.Locked),
			"Created":  dbus.MakeVariant(uint64(coll.Created)),
			"Modified": dbus.MakeVariant(uint64(coll.Modified)),
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) && p.id == sqlitevault.DefaultCollectionID {
			return map[string]dbus.Variant{
				"Items":    dbus.MakeVariant(make([]dbus.ObjectPath, 0)),
				"Label":    dbus.MakeVariant(sqlitevault.DefaultCollectionLabel),
				"Locked":   dbus.MakeVariant(true),
				"Created":  dbus.MakeVariant(uint64(0)),
				"Modified": dbus.MakeVariant(uint64(0)),
			}, nil
		}
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrLocked) {
			return nil, errNoSuchObject("collection does not exist")
		}
		return nil, errFailed(err.Error())
	}
	return res, nil
}

func (p *collectionProps) Get(iface, property string) (dbus.Variant, *dbus.Error) {
	all, derr := p.GetAll(iface)
	if derr != nil {
		return dbus.Variant{}, derr
	}
	v, ok := all[property]
	if !ok {
		return dbus.Variant{}, dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", []any{"unknown property " + property})
	}
	return v, nil
}

func (p *collectionProps) Set(iface, property string, value dbus.Variant) *dbus.Error {
	if iface != IfaceCollection {
		return errInvalidArgs("unknown interface " + iface)
	}
	if property != "Label" {
		return dbus.NewError("org.freedesktop.DBus.Error.PropertyReadOnly", []any{"property is read-only: " + property})
	}
	label, ok := value.Value().(string)
	if !ok {
		return errInvalidArgs("Label must be a string")
	}
	var coll *store.Collection
	err := p.server.mgr.WithStore(func(st store.Store) error {
		c, err := st.UpdateCollectionLabel(context.Background(), p.id, label)
		if err != nil {
			return err
		}
		coll = c
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrLocked):
			return errIsLocked("vault is locked")
		case errors.Is(err, store.ErrNotFound):
			return errNoSuchObject("collection does not exist")
		default:
			return errFailed(err.Error())
		}
	}
	p.server.emitCollectionPropsChanged(p.id, map[string]dbus.Variant{
		"Label":    dbus.MakeVariant(coll.Label),
		"Modified": dbus.MakeVariant(uint64(coll.Modified)),
	})
	_ = p.server.conn.Emit(ServicePath, IfaceService+".CollectionChanged", collectionPath(p.id))
	return nil
}

func (s *Server) resolveAliasID(alias string) (string, *dbus.Error) {
	var collID string
	err := s.mgr.WithStore(func(st store.Store) error {
		id, err := st.GetAlias(context.Background(), alias)
		if err != nil {
			return err
		}
		collID = id
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) && (alias == sqlitevault.DefaultAliasName || alias == sqlitevault.LoginAliasName) {
			return sqlitevault.DefaultCollectionID, nil
		}
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrLocked) {
			return "", errNoSuchObject("alias does not exist: " + alias)
		}
		return "", errFailed(err.Error())
	}
	return collID, nil
}

// aliasCollectionObj forwards /org/freedesktop/secrets/aliases/<name> to the currently aliased collection.
type aliasCollectionObj struct {
	server *Server
	alias  string
}

func (a *aliasCollectionObj) resolve() (*collectionObj, *dbus.Error) {
	collID, derr := a.server.resolveAliasID(a.alias)
	if derr != nil {
		return nil, derr
	}
	return &collectionObj{server: a.server, id: collID}, nil
}

func (a *aliasCollectionObj) Delete() (dbus.ObjectPath, *dbus.Error) {
	c, derr := a.resolve()
	if derr != nil {
		return "", derr
	}
	return c.Delete()
}

func (a *aliasCollectionObj) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	c, derr := a.resolve()
	if derr != nil {
		return nil, derr
	}
	return c.SearchItems(attributes)
}

func (a *aliasCollectionObj) CreateItem(properties map[string]dbus.Variant, secretVal DBusSecret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	c, derr := a.resolve()
	if derr != nil {
		return "", "", derr
	}
	return c.CreateItem(properties, secretVal, replace)
}

type aliasCollectionProps struct {
	server *Server
	alias  string
}

func (a *aliasCollectionProps) resolve() (*collectionProps, *dbus.Error) {
	collID, derr := a.server.resolveAliasID(a.alias)
	if derr != nil {
		return nil, derr
	}
	return &collectionProps{server: a.server, id: collID}, nil
}

func (a *aliasCollectionProps) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	p, derr := a.resolve()
	if derr != nil {
		return nil, derr
	}
	return p.GetAll(iface)
}

func (a *aliasCollectionProps) Get(iface, property string) (dbus.Variant, *dbus.Error) {
	p, derr := a.resolve()
	if derr != nil {
		return dbus.Variant{}, derr
	}
	return p.Get(iface, property)
}

func (a *aliasCollectionProps) Set(iface, property string, value dbus.Variant) *dbus.Error {
	p, derr := a.resolve()
	if derr != nil {
		return derr
	}
	return p.Set(iface, property, value)
}
