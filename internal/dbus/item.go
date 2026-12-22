package dbus

import (
	"context"
	"errors"
	"fmt"

	"github.com/godbus/dbus/v5"

	"github.com/debdutdeb/sks/internal/store"
)

type itemObj struct {
	server *Server
	collID string
	itemID int64
}

func (it *itemObj) Delete() (dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()
	if err := it.server.store.DeleteItem(ctx, it.collID, it.itemID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", errNoSuchObject("item does not exist")
		}
		return "", errFailed(err.Error())
	}
	ip := itemPath(it.collID, it.itemID)
	cp := collectionPath(it.collID)
	it.server.unexportItem(it.collID, it.itemID)

	items := (&collectionObj{server: it.server, id: it.collID}).listItemPaths(ctx)
	var mod uint64
	if coll, err := it.server.store.GetCollection(ctx, it.collID); err == nil {
		mod = uint64(coll.Modified)
	}
	it.server.emitCollectionPropsChanged(it.collID, map[string]dbus.Variant{
		"Items":    dbus.MakeVariant(items),
		"Modified": dbus.MakeVariant(mod),
	})
	_ = it.server.conn.Emit(cp, IfaceCollection+".ItemDeleted", ip)
	_ = it.server.conn.Emit(ServicePath, IfaceService+".CollectionChanged", cp)
	return NoPrompt, nil
}

func (it *itemObj) GetSecret(session dbus.ObjectPath) (DBusSecret, *dbus.Error) {
	sess, ok := it.server.getSession(session)
	if !ok {
		return DBusSecret{}, errNoSession(fmt.Sprintf("session %s does not exist", session))
	}
	ctx := context.Background()
	coll, err := it.server.store.GetCollection(ctx, it.collID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return DBusSecret{}, errNoSuchObject("collection does not exist")
		}
		return DBusSecret{}, errFailed(err.Error())
	}
	if coll.Locked {
		return DBusSecret{}, errIsLocked("collection is locked")
	}
	item, err := it.server.store.GetItem(ctx, it.collID, it.itemID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return DBusSecret{}, errNoSuchObject("item does not exist")
		}
		return DBusSecret{}, errFailed(err.Error())
	}
	defer item.Secret.Destroy()
	if item.Locked {
		return DBusSecret{}, errIsLocked("item is locked")
	}
	ds, err := sess.encrypt(item.Secret, item.ContentType)
	if err != nil {
		return DBusSecret{}, errFailed(err.Error())
	}
	return ds, nil
}

func (it *itemObj) SetSecret(secretVal DBusSecret) *dbus.Error {
	sess, ok := it.server.getSession(secretVal.Session)
	if !ok {
		return errNoSession(fmt.Sprintf("session %s does not exist", secretVal.Session))
	}
	sec, contentType, err := sess.decrypt(secretVal)
	if err != nil {
		return errInvalidArgs(fmt.Sprintf("decrypt secret: %v", err))
	}
	defer sec.Destroy()

	updated, err := it.server.store.UpdateItemSecret(context.Background(), it.collID, it.itemID, contentType, sec)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return errNoSuchObject("item does not exist")
		case errors.Is(err, store.ErrLocked):
			return errIsLocked("collection or item is locked")
		default:
			return errFailed(err.Error())
		}
	}
	updated.Secret.Destroy()

	ip := itemPath(it.collID, it.itemID)
	_ = it.server.conn.Emit(ip, IfaceProperties+".PropertiesChanged", IfaceItem, map[string]dbus.Variant{
		"Modified": dbus.MakeVariant(uint64(updated.Modified)),
	}, []string{})
	_ = it.server.conn.Emit(collectionPath(it.collID), IfaceCollection+".ItemChanged", ip)
	return nil
}

type itemProps struct {
	server *Server
	collID string
	itemID int64
}

func (p *itemProps) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != IfaceItem {
		return nil, errInvalidArgs("unknown interface " + iface)
	}
	ctx := context.Background()
	coll, err := p.server.store.GetCollection(ctx, p.collID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errNoSuchObject("collection does not exist")
		}
		return nil, errFailed(err.Error())
	}
	it, err := p.server.store.GetItem(ctx, p.collID, p.itemID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errNoSuchObject("item does not exist")
		}
		return nil, errFailed(err.Error())
	}
	it.Secret.Destroy()
	attrs := it.Attributes
	if attrs == nil {
		attrs = make(map[string]string)
	}
	return map[string]dbus.Variant{
		"Locked":     dbus.MakeVariant(it.Locked || coll.Locked),
		"Attributes": dbus.MakeVariant(attrs),
		"Label":      dbus.MakeVariant(it.Label),
		"Created":    dbus.MakeVariant(uint64(it.Created)),
		"Modified":   dbus.MakeVariant(uint64(it.Modified)),
	}, nil
}

func (p *itemProps) Get(iface, property string) (dbus.Variant, *dbus.Error) {
	all, derr := p.GetAll(iface)
	if derr != nil {
		return dbus.Variant{}, derr
	}
	v, ok := all[property]
	if !ok {
		return dbus.Variant{}, errInvalidArgs("unknown property " + property)
	}
	return v, nil
}

func (p *itemProps) Set(iface, property string, value dbus.Variant) *dbus.Error {
	if iface != IfaceItem {
		return errInvalidArgs("unknown interface " + iface)
	}
	ctx := context.Background()
	var (
		updated *store.Item
		err     error
		changed map[string]dbus.Variant
	)
	switch property {
	case "Label":
		label, ok := value.Value().(string)
		if !ok {
			return errInvalidArgs("Label must be a string")
		}
		updated, err = p.server.store.UpdateItemLabel(ctx, p.collID, p.itemID, label)
		if err == nil {
			changed = map[string]dbus.Variant{
				"Label":    dbus.MakeVariant(updated.Label),
				"Modified": dbus.MakeVariant(uint64(updated.Modified)),
			}
		}
	case "Attributes":
		attrs, ok := value.Value().(map[string]string)
		if !ok {
			return errInvalidArgs("Attributes must be a{ss}")
		}
		updated, err = p.server.store.UpdateItemAttributes(ctx, p.collID, p.itemID, attrs)
		if err == nil {
			changed = map[string]dbus.Variant{
				"Attributes": dbus.MakeVariant(updated.Attributes),
				"Modified":   dbus.MakeVariant(uint64(updated.Modified)),
			}
		}
	default:
		return dbus.NewError("org.freedesktop.DBus.Error.PropertyReadOnly", []any{"property is read-only: " + property})
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return errNoSuchObject("item does not exist")
		case errors.Is(err, store.ErrLocked):
			return errIsLocked("collection or item is locked")
		default:
			return errFailed(err.Error())
		}
	}
	updated.Secret.Destroy()

	ip := itemPath(p.collID, p.itemID)
	_ = p.server.conn.Emit(ip, IfaceProperties+".PropertiesChanged", IfaceItem, changed, []string{})
	_ = p.server.conn.Emit(collectionPath(p.collID), IfaceCollection+".ItemChanged", ip)
	return nil
}
