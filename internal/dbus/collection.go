package dbus

import (
	"context"
	"errors"
	"fmt"

	"github.com/godbus/dbus/v5"

	"github.com/debdutdeb/sks/internal/store"
)

type collectionObj struct {
	server *Server
	id     string
}

func (c *collectionObj) Delete() (dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()
	if err := c.server.store.DeleteCollection(ctx, c.id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", errNoSuchObject(fmt.Sprintf("collection %s does not exist", c.id))
		}
		return "", errFailed(err.Error())
	}
	p := collectionPath(c.id)
	c.server.unexportCollection(c.id)
	c.server.refreshServiceCollectionsProp()
	_ = c.server.conn.Emit(ServicePath, IfaceService+".CollectionDeleted", p)
	return NoPrompt, nil
}

func (c *collectionObj) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	items, err := c.server.store.SearchItems(context.Background(), c.id, attributes)
	if err != nil {
		return nil, errFailed(err.Error())
	}
	paths := make([]dbus.ObjectPath, 0, len(items))
	for i := range items {
		items[i].Secret.Destroy()
		paths = append(paths, itemPath(c.id, items[i].ID))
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
	existed := false
	beforeItems, err := c.server.store.ListItems(ctx, c.id)
	if err == nil {
		beforeSet := make(map[int64]struct{}, len(beforeItems))
		for i := range beforeItems {
			beforeItems[i].Secret.Destroy()
			beforeSet[beforeItems[i].ID] = struct{}{}
		}
		created, cerr := c.server.store.CreateItem(ctx, c.id, store.Item{
			Label:       label,
			Attributes:  attrs,
			ContentType: contentType,
			Secret:      sec,
		}, replace)
		if cerr != nil {
			switch {
			case errors.Is(cerr, store.ErrNotFound):
				return "", "", errNoSuchObject(fmt.Sprintf("collection %s does not exist", c.id))
			case errors.Is(cerr, store.ErrLocked):
				return "", "", errIsLocked("collection or item is locked")
			default:
				return "", "", errFailed(cerr.Error())
			}
		}
		created.Secret.Destroy()
		_, existed = beforeSet[created.ID]
		return c.finishCreateItem(ctx, created, existed)
	}
	return "", "", errFailed(err.Error())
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
	items, err := c.server.store.ListItems(ctx, c.id)
	if err != nil {
		return make([]dbus.ObjectPath, 0)
	}
	paths := make([]dbus.ObjectPath, 0, len(items))
	for i := range items {
		items[i].Secret.Destroy()
		paths = append(paths, itemPath(c.id, items[i].ID))
	}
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
	coll, err := p.server.store.GetCollection(ctx, p.id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errNoSuchObject("collection does not exist")
		}
		return nil, errFailed(err.Error())
	}
	items, err := p.server.store.ListItems(ctx, p.id)
	if err != nil {
		return nil, errFailed(err.Error())
	}
	itemPaths := make([]dbus.ObjectPath, 0, len(items))
	for i := range items {
		items[i].Secret.Destroy()
		itemPaths = append(itemPaths, itemPath(p.id, items[i].ID))
	}
	return map[string]dbus.Variant{
		"Items":    dbus.MakeVariant(itemPaths),
		"Label":    dbus.MakeVariant(coll.Label),
		"Locked":   dbus.MakeVariant(coll.Locked),
		"Created":  dbus.MakeVariant(uint64(coll.Created)),
		"Modified": dbus.MakeVariant(uint64(coll.Modified)),
	}, nil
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
	coll, err := p.server.store.UpdateCollectionLabel(context.Background(), p.id, label)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errNoSuchObject("collection does not exist")
		}
		return errFailed(err.Error())
	}
	p.server.emitCollectionPropsChanged(p.id, map[string]dbus.Variant{
		"Label":    dbus.MakeVariant(coll.Label),
		"Modified": dbus.MakeVariant(uint64(coll.Modified)),
	})
	_ = p.server.conn.Emit(ServicePath, IfaceService+".CollectionChanged", collectionPath(p.id))
	return nil
}

// aliasCollectionObj forwards /org/freedesktop/secrets/aliases/<name> to the currently aliased collection.
type aliasCollectionObj struct {
	server *Server
	alias  string
}

func (a *aliasCollectionObj) resolve() (*collectionObj, *dbus.Error) {
	collID, err := a.server.store.GetAlias(context.Background(), a.alias)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errNoSuchObject("alias does not exist: " + a.alias)
		}
		return nil, errFailed(err.Error())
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
	collID, err := a.server.store.GetAlias(context.Background(), a.alias)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errNoSuchObject("alias does not exist: " + a.alias)
		}
		return nil, errFailed(err.Error())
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
