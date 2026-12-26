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

	"github.com/debdutdeb/sks/internal/config"
	"github.com/debdutdeb/sks/internal/prompt"
	"github.com/debdutdeb/sks/internal/store"
	"github.com/debdutdeb/sks/internal/store/sqlitevault"
	"github.com/debdutdeb/sks/internal/store/vaultmgr"
)

type unlockFlight struct {
	done     chan struct{}
	unlocked bool
	err      error
}

// Server exposes a lockable VaultManager over D-Bus implementing the FreeDesktop Secret Service API.
type Server struct {
	conn      *dbus.Conn
	mgr       *vaultmgr.Manager
	prompter  prompt.Prompter
	promptCfg config.PromptConfig
	logger    *slog.Logger

	syncMu       sync.Mutex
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
	flight       *unlockFlight

	sigCh   chan *dbus.Signal
	stopCh  chan struct{}
	watchWG sync.WaitGroup
}

// NewServer claims org.freedesktop.secrets on conn and exports the Secret Service hierarchy.
func NewServer(conn *dbus.Conn, mgr *vaultmgr.Manager, prompter prompt.Prompter, promptCfg config.PromptConfig, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if promptCfg.MaxAttempts <= 0 {
		promptCfg.MaxAttempts = 3
	}
	s := &Server{
		conn:        conn,
		mgr:         mgr,
		prompter:    prompter,
		promptCfg:   promptCfg,
		logger:      logger,
		collections: make(map[string]*collectionObj),
		items:       make(map[dbus.ObjectPath]*itemObj),
		aliases:     make(map[string]string),
		sessions:    make(map[dbus.ObjectPath]*sessionObj),
		prompts:     make(map[dbus.ObjectPath]*promptObj),
		sigCh:       make(chan *dbus.Signal, 32),
		stopCh:      make(chan struct{}),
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

	if mgr.IsLocked() {
		if err := s.syncLocked(); err != nil {
			return nil, err
		}
	} else {
		if err := s.syncUnlocked(); err != nil {
			return nil, err
		}
	}

	mgr.SetOnStateChange(s.onVaultStateChange)
	s.startNameOwnerWatcher()

	s.logger.Info("sks listening on dbus", "name", BusName, "path", ServicePath, "locked", mgr.IsLocked())
	return s, nil
}

func (s *Server) onVaultStateChange(locked bool) {
	if locked {
		if err := s.syncLocked(); err != nil {
			s.logger.Warn("failed to sync locked dbus state", "error", err)
		}
		return
	}
	if err := s.syncUnlocked(); err != nil {
		s.logger.Warn("failed to sync unlocked dbus state", "error", err)
	}
}

func (s *Server) startNameOwnerWatcher() {
	if err := s.conn.AddMatchSignal(
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"),
	); err != nil {
		s.logger.Warn("failed to watch NameOwnerChanged", "error", err)
		return
	}
	s.conn.Signal(s.sigCh)
	s.watchWG.Add(1)
	go func() {
		defer s.watchWG.Done()
		for {
			select {
			case <-s.stopCh:
				return
			case sig, ok := <-s.sigCh:
				if !ok {
					return
				}
				if sig.Name != "org.freedesktop.DBus.NameOwnerChanged" || len(sig.Body) != 3 {
					continue
				}
				name, _ := sig.Body[0].(string)
				oldOwner, _ := sig.Body[1].(string)
				newOwner, _ := sig.Body[2].(string)
				if newOwner == "" && oldOwner != "" {
					s.closeSessionsForOwner(dbus.Sender(name), dbus.Sender(oldOwner))
				}
			}
		}
	}()
}

func (s *Server) closeSessionsForOwner(name, oldOwner dbus.Sender) {
	s.mu.Lock()
	var victimPaths []dbus.ObjectPath
	for p, sess := range s.sessions {
		if sess.owner != "" && (sess.owner == name || sess.owner == oldOwner) {
			victimPaths = append(victimPaths, p)
		}
	}
	s.mu.Unlock()
	for _, p := range victimPaths {
		s.logger.Debug("closing orphaned session after client disconnect", "path", p, "owner", oldOwner)
		s.closeSession(p)
	}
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

func (s *Server) syncLocked() error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	s.mu.Lock()
	var itemPaths []dbus.ObjectPath
	for ip := range s.items {
		itemPaths = append(itemPaths, ip)
		delete(s.items, ip)
	}
	var extraColls []string
	for id := range s.collections {
		if id != sqlitevault.DefaultCollectionID {
			extraColls = append(extraColls, id)
			delete(s.collections, id)
		}
	}
	var extraAliases []string
	for name := range s.aliases {
		if name != sqlitevault.DefaultAliasName && name != sqlitevault.LoginAliasName {
			extraAliases = append(extraAliases, name)
			delete(s.aliases, name)
		}
	}
	_, hasDefault := s.collections[sqlitevault.DefaultCollectionID]
	_, hasDefaultAlias := s.aliases[sqlitevault.DefaultAliasName]
	_, hasLoginAlias := s.aliases[sqlitevault.LoginAliasName]
	s.mu.Unlock()

	for _, ip := range itemPaths {
		_ = s.export(nil, ip, IfaceItem)
		_ = s.export(nil, ip, IfaceProperties)
		_ = s.export(nil, ip, IfaceIntrospect)
	}
	for _, id := range extraColls {
		p := collectionPath(id)
		_ = s.export(nil, p, IfaceCollection)
		_ = s.export(nil, p, IfaceProperties)
		_ = s.export(nil, p, IfaceIntrospect)
	}
	for _, name := range extraAliases {
		ap := aliasPath(name)
		_ = s.export(nil, ap, IfaceCollection)
		_ = s.export(nil, ap, IfaceProperties)
		_ = s.export(nil, ap, IfaceIntrospect)
	}

	if !hasDefault {
		if err := s.exportCollection(sqlitevault.DefaultCollectionID); err != nil {
			return err
		}
	}
	if !hasDefaultAlias {
		if err := s.exportAlias(sqlitevault.DefaultAliasName, sqlitevault.DefaultCollectionID); err != nil {
			return err
		}
	}
	if !hasLoginAlias {
		if err := s.exportAlias(sqlitevault.LoginAliasName, sqlitevault.DefaultCollectionID); err != nil {
			return err
		}
	}

	s.refreshServiceCollectionsProp()
	s.emitCollectionPropsChanged(sqlitevault.DefaultCollectionID, map[string]dbus.Variant{
		"Locked": dbus.MakeVariant(true),
		"Items":  dbus.MakeVariant(make([]dbus.ObjectPath, 0)),
	})
	_ = s.conn.Emit(ServicePath, IfaceService+".CollectionChanged", collectionPath(sqlitevault.DefaultCollectionID))
	return nil
}

func (s *Server) syncUnlocked() error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	ctx := context.Background()
	var (
		colls     []store.Collection
		collItems map[string][]int64
		aliases   map[string]string
	)
	err := s.mgr.WithStore(func(st store.Store) error {
		var lerr error
		colls, lerr = st.ListCollections(ctx)
		if lerr != nil {
			return fmt.Errorf("list collections: %w", lerr)
		}
		collItems = make(map[string][]int64, len(colls))
		for _, c := range colls {
			items, ierr := st.ListItems(ctx, c.ID)
			if ierr != nil {
				return fmt.Errorf("list items for collection %s: %w", c.ID, ierr)
			}
			ids := make([]int64, 0, len(items))
			for i := range items {
				items[i].Secret.Destroy()
				ids = append(ids, items[i].ID)
			}
			collItems[c.ID] = ids
		}
		aliases, lerr = st.ListAliases(ctx)
		if lerr != nil {
			return fmt.Errorf("list aliases: %w", lerr)
		}
		return nil
	})
	if err != nil {
		return err
	}

	for _, c := range colls {
		s.mu.Lock()
		_, exists := s.collections[c.ID]
		s.mu.Unlock()
		if !exists {
			if err := s.exportCollection(c.ID); err != nil {
				return err
			}
		}
		ids := collItems[c.ID]
		itemPaths := make([]dbus.ObjectPath, 0, len(ids))
		for _, id := range ids {
			ip := itemPath(c.ID, id)
			itemPaths = append(itemPaths, ip)
			s.mu.Lock()
			_, iexists := s.items[ip]
			s.mu.Unlock()
			if !iexists {
				if err := s.exportItem(c.ID, id); err != nil {
					return err
				}
			}
		}
		s.emitCollectionPropsChanged(c.ID, map[string]dbus.Variant{
			"Locked":   dbus.MakeVariant(c.Locked),
			"Label":    dbus.MakeVariant(c.Label),
			"Items":    dbus.MakeVariant(itemPaths),
			"Modified": dbus.MakeVariant(uint64(c.Modified)),
		})
		_ = s.conn.Emit(ServicePath, IfaceService+".CollectionChanged", collectionPath(c.ID))
	}
	for name, collID := range aliases {
		if err := s.exportAlias(name, collID); err != nil {
			return err
		}
	}
	s.refreshServiceCollectionsProp()
	return nil
}

// Close destroys active session keys, stops watchers, and releases the D-Bus name.
func (s *Server) Close() error {
	s.mgr.SetOnStateChange(nil)
	select {
	case <-s.stopCh:
	default:
		close(s.stopCh)
	}
	s.conn.RemoveSignal(s.sigCh)
	_ = s.conn.RemoveMatchSignal(
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"),
	)
	s.watchWG.Wait()

	s.mu.Lock()
	sessions := make([]*sessionObj, 0, len(s.sessions))
	for p, sess := range s.sessions {
		sessions = append(sessions, sess)
		delete(s.sessions, p)
	}
	prompts := make([]*promptObj, 0, len(s.prompts))
	for p, pr := range s.prompts {
		prompts = append(prompts, pr)
		delete(s.prompts, p)
	}
	s.mu.Unlock()

	for _, pr := range prompts {
		pr.Dismiss()
	}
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
		var children []string
		_ = s.mgr.WithStore(func(st store.Store) error {
			items, err := st.ListItems(context.Background(), id)
			if err != nil {
				return err
			}
			children = make([]string, 0, len(items))
			for i := range items {
				items[i].Secret.Destroy()
				children = append(children, strconv.FormatInt(items[i].ID, 10))
			}
			return nil
		})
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

func (s *Server) unlockInteractive(ctx context.Context, windowID string) (bool, error) {
	if !s.mgr.IsLocked() {
		return true, nil
	}
	if s.prompter == nil {
		return false, nil
	}

	s.mu.Lock()
	if f := s.flight; f != nil {
		s.mu.Unlock()
		select {
		case <-f.done:
			return f.unlocked, f.err
		case <-ctx.Done():
			return false, nil
		}
	}
	f := &unlockFlight{done: make(chan struct{})}
	s.flight = f
	s.mu.Unlock()

	var (
		unlocked bool
		finalErr error
	)
	req := prompt.Request{
		Title:       "Unlock sks",
		Description: "Enter passphrase to unlock keyring",
		Prompt:      "Passphrase:",
		WindowID:    windowID,
	}
	maxAttempts := s.promptCfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		pass, err := s.prompter.Prompt(ctx, req)
		if err != nil {
			if errors.Is(err, prompt.ErrCancelled) {
				unlocked = false
				finalErr = nil
				break
			}
			finalErr = err
			break
		}
		uerr := s.mgr.Unlock(pass, false)
		pass.Destroy()
		if uerr == nil {
			unlocked = true
			finalErr = nil
			break
		}
		if errors.Is(uerr, store.ErrBadKey) {
			req.Error = "Incorrect passphrase, try again."
			continue
		}
		finalErr = uerr
		break
	}

	s.mu.Lock()
	f.unlocked = unlocked
	f.err = finalErr
	s.flight = nil
	close(f.done)
	s.mu.Unlock()

	return unlocked, finalErr
}

// OpenSession implements org.freedesktop.Secret.Service.OpenSession.
// The trailing dbus.Sender parameter is injected by godbus and is not part of the D-Bus signature.
func (s *Server) OpenSession(algorithm string, input dbus.Variant, sender dbus.Sender) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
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
			owner:     sender,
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
			owner:     sender,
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

	s.logger.Debug("opened session", "algorithm", algorithm, "path", sessPath, "owner", sender)
	return outVar, sessPath, nil
}

// CreateCollection implements org.freedesktop.Secret.Service.CreateCollection.
func (s *Server) CreateCollection(properties map[string]dbus.Variant, alias string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	label, _, err := extractStringProp(properties, IfaceCollection+".Label", "Label")
	if err != nil {
		return "", "", errInvalidArgs(err.Error())
	}

	ctx := context.Background()
	var collID string
	err = s.mgr.WithStore(func(st store.Store) error {
		baseID := sanitizeDBusElement(label)
		collID = baseID
		for i := 2; ; i++ {
			if _, gerr := st.GetCollection(ctx, collID); errors.Is(gerr, store.ErrNotFound) {
				break
			} else if gerr != nil {
				return gerr
			}
			collID = fmt.Sprintf("%s_%d", baseID, i)
		}
		_, cerr := st.CreateCollection(ctx, collID, label, alias)
		return cerr
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return "", "", errIsLocked("vault is locked")
		}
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
	if s.mgr.IsLocked() && s.promptCfg.PromptOnSearch && s.prompter != nil {
		if _, err := s.unlockInteractive(ctx, ""); err != nil {
			s.logger.Warn("search unlock prompt failed", "error", err)
		}
	}

	unlocked := make([]dbus.ObjectPath, 0)
	locked := make([]dbus.ObjectPath, 0)
	err := s.mgr.WithStore(func(st store.Store) error {
		items, err := st.SearchItems(ctx, "", attributes)
		if err != nil {
			return err
		}
		defer func() {
			for i := range items {
				items[i].Secret.Destroy()
			}
		}()

		collLocked := make(map[string]bool)
		for i := range items {
			cLocked, ok := collLocked[items[i].CollectionID]
			if !ok {
				if c, err := st.GetCollection(ctx, items[i].CollectionID); err == nil {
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
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return unlocked, locked, nil
		}
		return nil, nil, errFailed(err.Error())
	}
	return unlocked, locked, nil
}

func (s *Server) resolveAndUnlockObjects(objects []dbus.ObjectPath) []dbus.ObjectPath {
	ctx := context.Background()
	changed := make([]dbus.ObjectPath, 0, len(objects))
	_ = s.mgr.WithStore(func(st store.Store) error {
		for _, obj := range objects {
			if alias, ok := parseAliasName(obj); ok {
				collID, err := st.GetAlias(ctx, alias)
				if err != nil {
					continue
				}
				_ = st.SetCollectionLocked(ctx, collID, false)
				cp := collectionPath(collID)
				s.emitCollectionPropsChanged(collID, map[string]dbus.Variant{
					"Locked": dbus.MakeVariant(false),
				})
				_ = s.conn.Emit(ServicePath, IfaceService+".CollectionChanged", cp)
				changed = append(changed, cp)
				continue
			}
			if collID, ok := parseCollectionID(obj); ok {
				if err := st.SetCollectionLocked(ctx, collID, false); err != nil {
					continue
				}
				s.emitCollectionPropsChanged(collID, map[string]dbus.Variant{
					"Locked": dbus.MakeVariant(false),
				})
				_ = s.conn.Emit(ServicePath, IfaceService+".CollectionChanged", obj)
				changed = append(changed, obj)
				continue
			}
			if collID, itemID, ok := parseItemPath(obj); ok {
				if err := st.SetItemLocked(ctx, collID, itemID, false); err != nil {
					continue
				}
				_ = s.conn.Emit(obj, IfaceProperties+".PropertiesChanged", IfaceItem, map[string]dbus.Variant{
					"Locked": dbus.MakeVariant(false),
				}, []string{})
				_ = s.conn.Emit(collectionPath(collID), IfaceCollection+".ItemChanged", obj)
				changed = append(changed, obj)
			}
		}
		return nil
	})
	return changed
}

// Unlock implements org.freedesktop.Secret.Service.Unlock.
func (s *Server) Unlock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	if s.mgr.IsLocked() {
		if s.prompter == nil {
			return make([]dbus.ObjectPath, 0), NoPrompt, nil
		}
		cp := make([]dbus.ObjectPath, len(objects))
		copy(cp, objects)

		s.mu.Lock()
		s.nextPromptID++
		promptPath := dbus.ObjectPath(fmt.Sprintf("%sp%d", PromptPrefix, s.nextPromptID))
		pr := &promptObj{
			server:  s,
			path:    promptPath,
			objects: cp,
		}
		s.prompts[promptPath] = pr
		s.mu.Unlock()

		if err := s.export(pr, promptPath, IfacePrompt); err != nil {
			s.removePrompt(promptPath)
			return nil, "", errFailed(err.Error())
		}
		if err := s.export(dynamicIntrospectable(func() string {
			return marshalNode(promptIntrospectNode(promptPath))
		}), promptPath, IfaceIntrospect); err != nil {
			_ = s.export(nil, promptPath, IfacePrompt)
			s.removePrompt(promptPath)
			return nil, "", errFailed(err.Error())
		}
		return make([]dbus.ObjectPath, 0), promptPath, nil
	}

	return s.resolveAndUnlockObjects(objects), NoPrompt, nil
}

// Lock implements org.freedesktop.Secret.Service.Lock.
// Locking any collection or alias performs a real vault lock (zeroing the key and closing the DB).
func (s *Server) Lock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	lockVault := false
	for _, obj := range objects {
		if _, ok := parseAliasName(obj); ok {
			lockVault = true
			break
		}
		if _, ok := parseCollectionID(obj); ok {
			lockVault = true
			break
		}
	}
	if lockVault {
		if err := s.mgr.Lock(); err != nil {
			return nil, "", errFailed(err.Error())
		}
		return []dbus.ObjectPath{collectionPath(sqlitevault.DefaultCollectionID)}, NoPrompt, nil
	}

	ctx := context.Background()
	changed := make([]dbus.ObjectPath, 0, len(objects))
	_ = s.mgr.WithStore(func(st store.Store) error {
		for _, obj := range objects {
			if collID, itemID, ok := parseItemPath(obj); ok {
				if err := st.SetItemLocked(ctx, collID, itemID, true); err != nil {
					continue
				}
				_ = s.conn.Emit(obj, IfaceProperties+".PropertiesChanged", IfaceItem, map[string]dbus.Variant{
					"Locked": dbus.MakeVariant(true),
				}, []string{})
				_ = s.conn.Emit(collectionPath(collID), IfaceCollection+".ItemChanged", obj)
				changed = append(changed, obj)
			}
		}
		return nil
	})
	return changed, NoPrompt, nil
}

// GetSecrets implements org.freedesktop.Secret.Service.GetSecrets.
func (s *Server) GetSecrets(items []dbus.ObjectPath, session dbus.ObjectPath) (map[dbus.ObjectPath]DBusSecret, *dbus.Error) {
	sess, ok := s.getSession(session)
	if !ok {
		return nil, errNoSession(fmt.Sprintf("session %s does not exist", session))
	}

	ctx := context.Background()
	out := make(map[dbus.ObjectPath]DBusSecret, len(items))
	err := s.mgr.WithStore(func(st store.Store) error {
		for _, p := range items {
			collID, itemID, ok := parseItemPath(p)
			if !ok {
				continue
			}
			coll, err := st.GetCollection(ctx, collID)
			if err != nil || coll.Locked {
				continue
			}
			it, err := st.GetItem(ctx, collID, itemID)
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
				return err
			}
			out[p] = ds
		}
		return nil
	})
	if err != nil && !errors.Is(err, store.ErrLocked) {
		return nil, errFailed(err.Error())
	}
	return out, nil
}

// ReadAlias implements org.freedesktop.Secret.Service.ReadAlias.
func (s *Server) ReadAlias(name string) (dbus.ObjectPath, *dbus.Error) {
	var collID string
	err := s.mgr.WithStore(func(st store.Store) error {
		id, err := st.GetAlias(context.Background(), name)
		if err != nil {
			return err
		}
		collID = id
		return nil
	})
	if errors.Is(err, store.ErrLocked) {
		if name == sqlitevault.DefaultAliasName || name == sqlitevault.LoginAliasName {
			return collectionPath(sqlitevault.DefaultCollectionID), nil
		}
		return NoPrompt, nil
	}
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
		err := s.mgr.WithStore(func(st store.Store) error {
			return st.SetAlias(ctx, name, "")
		})
		if err != nil {
			if errors.Is(err, store.ErrLocked) {
				return errIsLocked("vault is locked")
			}
			return errFailed(err.Error())
		}
		s.unexportAlias(name)
		return nil
	}
	collID, ok := parseCollectionID(collection)
	if !ok {
		return errInvalidArgs(fmt.Sprintf("invalid collection path %q", collection))
	}
	err := s.mgr.WithStore(func(st store.Store) error {
		return st.SetAlias(ctx, name, collID)
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrLocked):
			return errIsLocked("vault is locked")
		case errors.Is(err, store.ErrNotFound):
			return errNoSuchObject(fmt.Sprintf("collection %s does not exist", collection))
		default:
			return errFailed(err.Error())
		}
	}
	if err := s.exportAlias(name, collID); err != nil {
		return errFailed(err.Error())
	}
	return nil
}
