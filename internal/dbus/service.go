package dbus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"

	"github.com/debdutdeb/sks/internal/store"
)

// Server exposes store.Store over D-Bus implementing the FreeDesktop Secret Service API.
type Server struct {
	conn   *dbus.Conn
	store  store.Store
	logger *slog.Logger

	mu           sync.Mutex
	exportMu     sync.Mutex
	serviceProps *prop.Properties
	collections  map[string]*collectionObj
	items        map[dbus.ObjectPath]*itemObj
	aliases      map[string]string // alias name -> collection ID
	sessions     map[dbus.ObjectPath]*sessionObj
	prompts      map[dbus.ObjectPath]*promptObj
	nextSessID   uint64
	nextPromptID uint64
}

// NewServer claims org.freedesktop.secrets on conn and exports the Secret Service hierarchy.
func NewServer(conn *dbus.Conn, st store.Store, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		conn:        conn,
		store:       st,
		logger:      logger,
		collections: make(map[string]*collectionObj),
		items:       make(map[dbus.ObjectPath]*itemObj),
		aliases:     make(map[string]string),
		sessions:    make(map[dbus.ObjectPath]*sessionObj),
		prompts:     make(map[dbus.ObjectPath]*promptObj),
	}

	reply, err := conn.RequestName(BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return nil, fmt.Errorf("request dbus name %s: %w", BusName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return nil, fmt.Errorf("dbus name %s is already owned (reply=%d)", BusName, reply)
	}

	if err := s.exportContainers(); err != nil {
		return nil, err
	}

	if err := s.export(s, ServicePath, IfaceService); err != nil {
		return nil, fmt.Errorf("export service interface: %w", err)
	}
	propsSpec := prop.Map{
		IfaceService: {
			"Collections": {
				Value:    make([]dbus.ObjectPath, 0),
				Writable: false,
				Emit:     prop.EmitTrue,
			},
		},
	}
	s.exportMu.Lock()
	props, err := prop.Export(conn, ServicePath, propsSpec)
	s.exportMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("export service properties: %w", err)
	}
	s.serviceProps = props
	if err := s.export(dynamicIntrospectable(func() string {
		return marshalNode(serviceIntrospectNode())
	}), ServicePath, IfaceIntrospect); err != nil {
		return nil, fmt.Errorf("export service introspectable: %w", err)
	}

	if err := s.loadExisting(context.Background()); err != nil {
		return nil, err
	}
	s.logger.Info("sks listening on dbus", "name", BusName, "path", ServicePath)
	return s, nil
}

func (s *Server) export(v any, path dbus.ObjectPath, iface string) error {
	s.exportMu.Lock()
	defer s.exportMu.Unlock()
	return s.conn.Export(v, path, iface)
}

func (s *Server) exportContainers() error {
	exports := []struct {
		path dbus.ObjectPath
		fn   dynamicIntrospectable
	}{
		{"/", staticChildrenIntrospect("org")},
		{"/org", staticChildrenIntrospect("freedesktop")},
		{"/org/freedesktop", staticChildrenIntrospect("secrets")},
		{CollectionRoot, s.introspectCollectionsRoot},
		{AliasRoot, s.introspectAliasesRoot},
		{SessionRoot, s.introspectSessionsRoot},
		{PromptRoot, s.introspectPromptsRoot},
	}
	for _, e := range exports {
		if err := s.export(e.fn, e.path, IfaceIntrospect); err != nil {
			return fmt.Errorf("export introspectable at %s: %w", e.path, err)
		}
	}
	return nil
}

func (s *Server) introspectCollectionsRoot() string {
	s.mu.Lock()
	names := make([]string, 0, len(s.collections))
	for id := range s.collections {
		names = append(names, id)
	}
	s.mu.Unlock()
	sort.Strings(names)
	return staticChildrenIntrospect(names...)()
}

func (s *Server) introspectAliasesRoot() string {
	s.mu.Lock()
	names := make([]string, 0, len(s.aliases))
	for name := range s.aliases {
		names = append(names, name)
	}
	s.mu.Unlock()
	sort.Strings(names)
	return staticChildrenIntrospect(names...)()
}

func (s *Server) introspectSessionsRoot() string {
	s.mu.Lock()
	names := make([]string, 0, len(s.sessions))
	for p := range s.sessions {
		names = append(names, string(p)[len(SessionPrefix):])
	}
	s.mu.Unlock()
	sort.Strings(names)
	return staticChildrenIntrospect(names...)()
}

func (s *Server) introspectPromptsRoot() string {
	s.mu.Lock()
	names := make([]string, 0, len(s.prompts))
	for p := range s.prompts {
		names = append(names, string(p)[len(PromptPrefix):])
	}
	s.mu.Unlock()
	sort.Strings(names)
	return staticChildrenIntrospect(names...)()
}

func (s *Server) loadExisting(ctx context.Context) error {
	colls, err := s.store.ListCollections(ctx)
	if err != nil {
		return fmt.Errorf("list collections: %w", err)
	}
	for _, c := range colls {
		if err := s.exportCollection(c.ID); err != nil {
			return err
		}
		items, err := s.store.ListItems(ctx, c.ID)
		if err != nil {
			return fmt.Errorf("list items for collection %s: %w", c.ID, err)
		}
		for i := range items {
			items[i].Secret.Destroy()
			if err := s.exportItem(c.ID, items[i].ID); err != nil {
				return err
			}
		}
	}
	aliases, err := s.store.ListAliases(ctx)
	if err != nil {
		return fmt.Errorf("list aliases: %w", err)
	}
	for name, collID := range aliases {
		if err := s.exportAlias(name, collID); err != nil {
			return err
		}
	}
	s.refreshServiceCollectionsProp()
	return nil
}

// Close destroys active session keys and releases the D-Bus name.
func (s *Server) Close() error {
	s.mu.Lock()
	sessions := make([]*sessionObj, 0, len(s.sessions))
	for p, sess := range s.sessions {
		sessions = append(sessions, sess)
		delete(s.sessions, p)
	}
	s.mu.Unlock()

	for _, sess := range sessions {
		sess.destroy()
		_ = s.export(nil, sess.path, IfaceSession)
		_ = s.export(nil, sess.path, IfaceIntrospect)
	}
	_, err := s.conn.ReleaseName(BusName)
	return err
}

func (s *Server) refreshServiceCollectionsProp() {
	s.mu.Lock()
	ids := make([]string, 0, len(s.collections))
	for id := range s.collections {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	sort.Strings(ids)
	paths := make([]dbus.ObjectPath, 0, len(ids))
	for _, id := range ids {
		paths = append(paths, collectionPath(id))
	}
	s.serviceProps.SetMust(IfaceService, "Collections", paths)
}

func (s *Server) exportCollection(id string) error {
	p := collectionPath(id)
	obj := &collectionObj{server: s, id: id}
	props := &collectionProps{server: s, id: id}

	if err := s.export(obj, p, IfaceCollection); err != nil {
		return fmt.Errorf("export collection %s: %w", id, err)
	}
	if err := s.export(props, p, IfaceProperties); err != nil {
		return fmt.Errorf("export collection props %s: %w", id, err)
	}
	if err := s.export(dynamicIntrospectable(func() string {
		items, err := s.store.ListItems(context.Background(), id)
		var children []string
		if err == nil {
			children = make([]string, 0, len(items))
			for i := range items {
				items[i].Secret.Destroy()
				children = append(children, strconv.FormatInt(items[i].ID, 10))
			}
		}
		return marshalNode(collectionIntrospectNode(p, children))
	}), p, IfaceIntrospect); err != nil {
		return fmt.Errorf("export collection introspect %s: %w", id, err)
	}

	s.mu.Lock()
	s.collections[id] = obj
	s.mu.Unlock()
	return nil
}

func (s *Server) unexportCollection(id string) {
	p := collectionPath(id)
	_ = s.export(nil, p, IfaceCollection)
	_ = s.export(nil, p, IfaceProperties)
	_ = s.export(nil, p, IfaceIntrospect)

	s.mu.Lock()
	delete(s.collections, id)
	var itemPaths []dbus.ObjectPath
	for ip, it := range s.items {
		if it.collID == id {
			itemPaths = append(itemPaths, ip)
			delete(s.items, ip)
		}
	}
	var removeAliases []string
	for name, target := range s.aliases {
		if target == id {
			removeAliases = append(removeAliases, name)
			delete(s.aliases, name)
		}
	}
	s.mu.Unlock()

	for _, ip := range itemPaths {
		_ = s.export(nil, ip, IfaceItem)
		_ = s.export(nil, ip, IfaceProperties)
		_ = s.export(nil, ip, IfaceIntrospect)
	}
	for _, name := range removeAliases {
		ap := aliasPath(name)
		_ = s.export(nil, ap, IfaceCollection)
		_ = s.export(nil, ap, IfaceProperties)
		_ = s.export(nil, ap, IfaceIntrospect)
	}
}

func (s *Server) exportAlias(name, collID string) error {
	ap := aliasPath(name)
	obj := &aliasCollectionObj{server: s, alias: name}
	props := &aliasCollectionProps{server: s, alias: name}

	if err := s.export(obj, ap, IfaceCollection); err != nil {
		return fmt.Errorf("export alias %s: %w", name, err)
	}
	if err := s.export(props, ap, IfaceProperties); err != nil {
		return fmt.Errorf("export alias props %s: %w", name, err)
	}
	if err := s.export(dynamicIntrospectable(func() string {
		return marshalNode(collectionIntrospectNode(ap, nil))
	}), ap, IfaceIntrospect); err != nil {
		return fmt.Errorf("export alias introspect %s: %w", name, err)
	}

	s.mu.Lock()
	s.aliases[name] = collID
	s.mu.Unlock()
	return nil
}

func (s *Server) unexportAlias(name string) {
	ap := aliasPath(name)
	_ = s.export(nil, ap, IfaceCollection)
	_ = s.export(nil, ap, IfaceProperties)
	_ = s.export(nil, ap, IfaceIntrospect)

	s.mu.Lock()
	delete(s.aliases, name)
	s.mu.Unlock()
}

func (s *Server) aliasesForCollection(collID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for name, target := range s.aliases {
		if target == collID {
			out = append(out, name)
		}
	}
	return out
}

func (s *Server) emitCollectionPropsChanged(collID string, changed map[string]dbus.Variant) {
	_ = s.conn.Emit(collectionPath(collID), IfaceProperties+".PropertiesChanged", IfaceCollection, changed, []string{})
	for _, name := range s.aliasesForCollection(collID) {
		_ = s.conn.Emit(aliasPath(name), IfaceProperties+".PropertiesChanged", IfaceCollection, changed, []string{})
	}
}

func (s *Server) exportItem(collID string, itemID int64) error {
	p := itemPath(collID, itemID)
	obj := &itemObj{server: s, collID: collID, itemID: itemID}
	props := &itemProps{server: s, collID: collID, itemID: itemID}

	if err := s.export(obj, p, IfaceItem); err != nil {
		return fmt.Errorf("export item %s: %w", p, err)
	}
	if err := s.export(props, p, IfaceProperties); err != nil {
		return fmt.Errorf("export item props %s: %w", p, err)
	}
	if err := s.export(dynamicIntrospectable(func() string {
		return marshalNode(itemIntrospectNode(p))
	}), p, IfaceIntrospect); err != nil {
		return fmt.Errorf("export item introspect %s: %w", p, err)
	}

	s.mu.Lock()
	s.items[p] = obj
	s.mu.Unlock()
	return nil
}

func (s *Server) unexportItem(collID string, itemID int64) {
	p := itemPath(collID, itemID)
	_ = s.export(nil, p, IfaceItem)
	_ = s.export(nil, p, IfaceProperties)
	_ = s.export(nil, p, IfaceIntrospect)

	s.mu.Lock()
	delete(s.items, p)
	s.mu.Unlock()
}

func (s *Server) getSession(p dbus.ObjectPath) (*sessionObj, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[p]
	return sess, ok
}

func (s *Server) closeSession(p dbus.ObjectPath) {
	s.mu.Lock()
	sess, ok := s.sessions[p]
	if ok {
		delete(s.sessions, p)
	}
	s.mu.Unlock()
	if !ok {
		return
	}
	sess.destroy()
	_ = s.export(nil, p, IfaceSession)
	_ = s.export(nil, p, IfaceIntrospect)
	s.logger.Debug("closed session", "path", p)
}

func (s *Server) removePrompt(p dbus.ObjectPath) {
	s.mu.Lock()
	delete(s.prompts, p)
	s.mu.Unlock()
}

// OpenSession implements org.freedesktop.Secret.Service.OpenSession.
func (s *Server) OpenSession(algorithm string, input dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	var (
		outVar dbus.Variant
		sess   *sessionObj
	)

	s.mu.Lock()
	s.nextSessID++
	sessPath := dbus.ObjectPath(fmt.Sprintf("%ss%d", SessionPrefix, s.nextSessID))
	s.mu.Unlock()

	switch algorithm {
	case AlgorithmPlain:
		outVar = dbus.MakeVariant("")
		sess = &sessionObj{
			server:    s,
			path:      sessPath,
			algorithm: AlgorithmPlain,
		}
	case AlgorithmDH:
		clientPub, ok := input.Value().([]byte)
		if !ok {
			return dbus.Variant{}, "", errInvalidArgs("DH input must be byte array (ay)")
		}
		serverPub, aesKey, err := newDHSession(clientPub)
		if err != nil {
			return dbus.Variant{}, "", errInvalidArgs(err.Error())
		}
		outVar = dbus.MakeVariant(serverPub)
		sess = &sessionObj{
			server:    s,
			path:      sessPath,
			algorithm: AlgorithmDH,
			aesKey:    aesKey,
		}
	default:
		return dbus.Variant{}, "", errNotSupported(fmt.Sprintf("unsupported session algorithm %q", algorithm))
	}

	if err := s.export(sess, sessPath, IfaceSession); err != nil {
		sess.destroy()
		return dbus.Variant{}, "", errFailed(err.Error())
	}
	if err := s.export(dynamicIntrospectable(func() string {
		return marshalNode(sessionIntrospectNode(sessPath))
	}), sessPath, IfaceIntrospect); err != nil {
		_ = s.export(nil, sessPath, IfaceSession)
		sess.destroy()
		return dbus.Variant{}, "", errFailed(err.Error())
	}

	s.mu.Lock()
	s.sessions[sessPath] = sess
	s.mu.Unlock()

	s.logger.Debug("opened session", "algorithm", algorithm, "path", sessPath)
	return outVar, sessPath, nil
}

// CreateCollection implements org.freedesktop.Secret.Service.CreateCollection.
func (s *Server) CreateCollection(properties map[string]dbus.Variant, alias string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	label, _, err := extractStringProp(properties, IfaceCollection+".Label", "Label")
	if err != nil {
		return "", "", errInvalidArgs(err.Error())
	}

	ctx := context.Background()
	baseID := sanitizeDBusElement(label)
	collID := baseID
	for i := 2; ; i++ {
		if _, err := s.store.GetCollection(ctx, collID); errors.Is(err, store.ErrNotFound) {
			break
		} else if err != nil {
			return "", "", errFailed(err.Error())
		}
		collID = fmt.Sprintf("%s_%d", baseID, i)
	}

	if _, err := s.store.CreateCollection(ctx, collID, label, alias); err != nil {
		return "", "", errFailed(err.Error())
	}
	if err := s.exportCollection(collID); err != nil {
		return "", "", errFailed(err.Error())
	}
	if alias != "" {
		if err := s.exportAlias(alias, collID); err != nil {
			return "", "", errFailed(err.Error())
		}
	}
	s.refreshServiceCollectionsProp()
	p := collectionPath(collID)
	_ = s.conn.Emit(ServicePath, IfaceService+".CollectionCreated", p)
	s.logger.Info("created collection", "id", collID, "alias", alias)
	return p, NoPrompt, nil
}

// SearchItems implements org.freedesktop.Secret.Service.SearchItems.
func (s *Server) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, []dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()
	items, err := s.store.SearchItems(ctx, "", attributes)
	if err != nil {
		return nil, nil, errFailed(err.Error())
	}
	defer func() {
		for i := range items {
			items[i].Secret.Destroy()
		}
	}()

	unlocked := make([]dbus.ObjectPath, 0)
	locked := make([]dbus.ObjectPath, 0)
	collLocked := make(map[string]bool)
	for i := range items {
		cLocked, ok := collLocked[items[i].CollectionID]
		if !ok {
			if c, err := s.store.GetCollection(ctx, items[i].CollectionID); err == nil {
				cLocked = c.Locked
			}
			collLocked[items[i].CollectionID] = cLocked
		}
		p := itemPath(items[i].CollectionID, items[i].ID)
		if items[i].Locked || cLocked {
			locked = append(locked, p)
		} else {
			unlocked = append(unlocked, p)
		}
	}
	return unlocked, locked, nil
}

func (s *Server) setLockState(objects []dbus.ObjectPath, locked bool) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	ctx := context.Background()
	changed := make([]dbus.ObjectPath, 0, len(objects))
	for _, obj := range objects {
		if alias, ok := parseAliasName(obj); ok {
			collID, err := s.store.GetAlias(ctx, alias)
			if err != nil {
				continue
			}
			if err := s.store.SetCollectionLocked(ctx, collID, locked); err != nil {
				continue
			}
			s.emitCollectionPropsChanged(collID, map[string]dbus.Variant{
				"Locked": dbus.MakeVariant(locked),
			})
			_ = s.conn.Emit(ServicePath, IfaceService+".CollectionChanged", collectionPath(collID))
			changed = append(changed, collectionPath(collID))
			continue
		}
		if collID, ok := parseCollectionID(obj); ok {
			if err := s.store.SetCollectionLocked(ctx, collID, locked); err != nil {
				continue
			}
			s.emitCollectionPropsChanged(collID, map[string]dbus.Variant{
				"Locked": dbus.MakeVariant(locked),
			})
			_ = s.conn.Emit(ServicePath, IfaceService+".CollectionChanged", obj)
			changed = append(changed, obj)
			continue
		}
		if collID, itemID, ok := parseItemPath(obj); ok {
			if err := s.store.SetItemLocked(ctx, collID, itemID, locked); err != nil {
				continue
			}
			_ = s.conn.Emit(obj, IfaceProperties+".PropertiesChanged", IfaceItem, map[string]dbus.Variant{
				"Locked": dbus.MakeVariant(locked),
			}, []string{})
			_ = s.conn.Emit(collectionPath(collID), IfaceCollection+".ItemChanged", obj)
			changed = append(changed, obj)
		}
	}
	return changed, NoPrompt, nil
}

// Unlock implements org.freedesktop.Secret.Service.Unlock.
func (s *Server) Unlock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return s.setLockState(objects, false)
}

// Lock implements org.freedesktop.Secret.Service.Lock.
func (s *Server) Lock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return s.setLockState(objects, true)
}

// GetSecrets implements org.freedesktop.Secret.Service.GetSecrets.
func (s *Server) GetSecrets(items []dbus.ObjectPath, session dbus.ObjectPath) (map[dbus.ObjectPath]DBusSecret, *dbus.Error) {
	sess, ok := s.getSession(session)
	if !ok {
		return nil, errNoSession(fmt.Sprintf("session %s does not exist", session))
	}

	ctx := context.Background()
	out := make(map[dbus.ObjectPath]DBusSecret, len(items))
	for _, p := range items {
		collID, itemID, ok := parseItemPath(p)
		if !ok {
			continue
		}
		coll, err := s.store.GetCollection(ctx, collID)
		if err != nil || coll.Locked {
			continue
		}
		it, err := s.store.GetItem(ctx, collID, itemID)
		if err != nil {
			continue
		}
		if it.Locked {
			it.Secret.Destroy()
			continue
		}
		ds, err := sess.encrypt(it.Secret, it.ContentType)
		it.Secret.Destroy()
		if err != nil {
			return nil, errFailed(err.Error())
		}
		out[p] = ds
	}
	return out, nil
}

// ReadAlias implements org.freedesktop.Secret.Service.ReadAlias.
func (s *Server) ReadAlias(name string) (dbus.ObjectPath, *dbus.Error) {
	collID, err := s.store.GetAlias(context.Background(), name)
	if errors.Is(err, store.ErrNotFound) {
		return NoPrompt, nil
	}
	if err != nil {
		return "", errFailed(err.Error())
	}
	return collectionPath(collID), nil
}

// SetAlias implements org.freedesktop.Secret.Service.SetAlias.
func (s *Server) SetAlias(name string, collection dbus.ObjectPath) *dbus.Error {
	ctx := context.Background()
	if collection == NoPrompt || collection == "" {
		if err := s.store.SetAlias(ctx, name, ""); err != nil {
			return errFailed(err.Error())
		}
		s.unexportAlias(name)
		return nil
	}
	collID, ok := parseCollectionID(collection)
	if !ok {
		return errInvalidArgs(fmt.Sprintf("invalid collection path %q", collection))
	}
	if err := s.store.SetAlias(ctx, name, collID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errNoSuchObject(fmt.Sprintf("collection %s does not exist", collection))
		}
		return errFailed(err.Error())
	}
	if err := s.exportAlias(name, collID); err != nil {
		return errFailed(err.Error())
	}
	return nil
}
