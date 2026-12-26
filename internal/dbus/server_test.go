package dbus

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"math/big"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/debdutdeb/sks/internal/config"
	"github.com/debdutdeb/sks/internal/prompt"
	"github.com/debdutdeb/sks/internal/secret"
	"github.com/debdutdeb/sks/internal/store"
	"github.com/debdutdeb/sks/internal/store/sqlitevault"
	"github.com/debdutdeb/sks/internal/store/vaultmgr"
)

func startPrivateDBus(t *testing.T) string {
	t.Helper()
	dbusDaemon, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon not installed")
	}
	cmd := exec.Command(dbusDaemon, "--session", "--nofork", "--print-address")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dbus-daemon: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil && err != io.EOF {
		t.Fatalf("read dbus address: %v", err)
	}
	return stringsTrimSpace(line)
}

func stringsTrimSpace(s string) string {
	return string(bytes.TrimSpace([]byte(s)))
}

func dialAuthHello(t *testing.T, addr string) *dbus.Conn {
	t.Helper()
	conn, err := dbus.Dial(addr)
	if err != nil {
		t.Fatalf("dial dbus: %v", err)
	}
	if err := conn.Auth(nil); err != nil {
		_ = conn.Close()
		t.Fatalf("auth dbus: %v", err)
	}
	if err := conn.Hello(); err != nil {
		_ = conn.Close()
		t.Fatalf("hello dbus: %v", err)
	}
	return conn
}

func openVaultStore(path string, pass *secret.Bytes, createIfMissing bool) (store.Store, error) {
	return sqlitevault.Open(path, pass, createIfMissing)
}

type mockPrompter struct {
	mu      sync.Mutex
	calls   atomic.Int32
	results []string
	delay   time.Duration
	errors  []string
}

func (m *mockPrompter) reset(results []string, delay time.Duration) {
	m.mu.Lock()
	m.results = results
	m.delay = delay
	m.errors = nil
	m.calls.Store(0)
	m.mu.Unlock()
}

func (m *mockPrompter) Prompt(ctx context.Context, req prompt.Request) (*secret.Bytes, error) {
	m.mu.Lock()
	delay := m.delay
	m.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, prompt.ErrCancelled
		}
	}
	idx := int(m.calls.Add(1)) - 1
	m.mu.Lock()
	m.errors = append(m.errors, req.Error)
	var val string
	hasVal := idx < len(m.results)
	if hasVal {
		val = m.results[idx]
	}
	m.mu.Unlock()
	if !hasVal {
		return nil, prompt.ErrCancelled
	}
	return secret.NewString(val), nil
}

func TestSecretServiceEndToEnd(t *testing.T) {
	addr := startPrivateDBus(t)

	srvConn := dialAuthHello(t, addr)
	defer srvConn.Close()

	dbPath := filepath.Join(t.TempDir(), "sks.db")
	pass := secret.NewString("test-pass")
	defer pass.Destroy()
	vault, err := sqlitevault.Init(dbPath, pass)
	if err != nil {
		t.Fatalf("init vault: %v", err)
	}
	mgr := vaultmgr.NewUnlocked(dbPath, openVaultStore, vault)
	defer mgr.Close()

	srv, err := NewServer(srvConn, mgr, nil, config.DefaultConfig().Prompt, nil)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer srv.Close()

	cliConn := dialAuthHello(t, addr)
	defer cliConn.Close()

	svc := cliConn.Object(BusName, ServicePath)

	// Unsupported algorithm must return NotSupported.
	var dummyOut dbus.Variant
	var dummySess dbus.ObjectPath
	if err := svc.Call(IfaceService+".OpenSession", 0, "bogus", dbus.MakeVariant("")).Store(&dummyOut, &dummySess); err == nil {
		t.Fatalf("expected NotSupported for bogus algorithm")
	}

	// ReadAlias("default") and ReadAlias("login") must point to /org/freedesktop/secrets/collection/default.
	for _, alias := range []string{"default", "login"} {
		var p dbus.ObjectPath
		if err := svc.Call(IfaceService+".ReadAlias", 0, alias).Store(&p); err != nil {
			t.Fatalf("ReadAlias(%s) failed: %v", alias, err)
		}
		if p != collectionPath("default") {
			t.Fatalf("expected %s -> default collection path, got %s", alias, p)
		}
	}

	// Test DH session end-to-end.
	clientPriv, clientPub, err := generateDHKeyPair()
	if err != nil {
		t.Fatalf("generateDHKeyPair: %v", err)
	}
	var dhOut dbus.Variant
	var dhSessPath dbus.ObjectPath
	if err := svc.Call(IfaceService+".OpenSession", 0, AlgorithmDH, dbus.MakeVariant(clientPub)).Store(&dhOut, &dhSessPath); err != nil {
		t.Fatalf("OpenSession DH failed: %v", err)
	}
	serverPubBytes := dhOut.Value().([]byte)
	shared := new(big.Int).Exp(new(big.Int).SetBytes(serverPubBytes), clientPriv, dhPrime)
	aesKey, err := deriveDHKey(shared)
	if err != nil {
		t.Fatalf("deriveDHKey: %v", err)
	}
	defer aesKey.Destroy()

	// CreateItem directly on /org/freedesktop/secrets/aliases/default (just like libsecret).
	iv, ct, err := encryptAES128CBCPKCS7(aesKey.Bytes(), []byte("dh-secret-value"))
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	aliasObj := cliConn.Object(BusName, aliasPath("default"))
	var itemP, promptP dbus.ObjectPath
	err = aliasObj.Call(
		IfaceCollection+".CreateItem", 0,
		map[string]dbus.Variant{
			IfaceItem + ".Label":      dbus.MakeVariant("DH Item"),
			IfaceItem + ".Attributes": dbus.MakeVariant(map[string]string{"service": "demo", "user": "bob"}),
		},
		DBusSecret{
			Session:     dhSessPath,
			Parameters:  iv,
			Value:       ct,
			ContentType: "text/plain",
		},
		true,
	).Store(&itemP, &promptP)
	if err != nil {
		t.Fatalf("CreateItem via alias failed: %v", err)
	}
	if promptP != NoPrompt {
		t.Fatalf("expected NoPrompt, got %s", promptP)
	}

	// Verify Created/Modified properties have uint64 signature ("t").
	var createdVar dbus.Variant
	if err := cliConn.Object(BusName, itemP).Call(IfaceProperties+".Get", 0, IfaceItem, "Created").Store(&createdVar); err != nil {
		t.Fatalf("Get Created failed: %v", err)
	}
	if createdVar.Signature().String() != "t" {
		t.Fatalf("expected Created signature 't', got %q", createdVar.Signature().String())
	}

	// SearchItems via service.
	var unlocked, locked []dbus.ObjectPath
	if err := svc.Call(IfaceService+".SearchItems", 0, map[string]string{"service": "demo"}).Store(&unlocked, &locked); err != nil {
		t.Fatalf("SearchItems failed: %v", err)
	}
	if len(unlocked) != 1 || unlocked[0] != itemP || len(locked) != 0 {
		t.Fatalf("unexpected SearchItems result: unlocked=%v locked=%v", unlocked, locked)
	}

	// GetSecrets via DH session and decrypt.
	var secrets map[dbus.ObjectPath]DBusSecret
	if err := svc.Call(IfaceService+".GetSecrets", 0, []dbus.ObjectPath{itemP}, dhSessPath).Store(&secrets); err != nil {
		t.Fatalf("GetSecrets failed: %v", err)
	}
	gotDS, ok := secrets[itemP]
	if !ok {
		t.Fatalf("missing secret for %s", itemP)
	}
	plain, err := decryptAES128CBCPKCS7(aesKey.Bytes(), gotDS.Parameters, gotDS.Value)
	if err != nil {
		t.Fatalf("decrypt returned secret failed: %v", err)
	}
	if !bytes.Equal(plain, []byte("dh-secret-value")) {
		t.Fatalf("unexpected secret %q", plain)
	}

	// Plain session + SetSecret + GetSecret.
	var plainOut dbus.Variant
	var plainSessPath dbus.ObjectPath
	if err := svc.Call(IfaceService+".OpenSession", 0, AlgorithmPlain, dbus.MakeVariant("")).Store(&plainOut, &plainSessPath); err != nil {
		t.Fatalf("OpenSession plain failed: %v", err)
	}
	itemObj := cliConn.Object(BusName, itemP)
	if err := itemObj.Call(IfaceItem+".SetSecret", 0, DBusSecret{
		Session:     plainSessPath,
		Parameters:  []byte{},
		Value:       []byte("updated-plain"),
		ContentType: "text/plain",
	}).Store(); err != nil {
		t.Fatalf("SetSecret failed: %v", err)
	}
	var gotPlain DBusSecret
	if err := itemObj.Call(IfaceItem+".GetSecret", 0, plainSessPath).Store(&gotPlain); err != nil {
		t.Fatalf("GetSecret failed: %v", err)
	}
	if string(gotPlain.Value) != "updated-plain" {
		t.Fatalf("expected updated-plain, got %q", gotPlain.Value)
	}

	// Update item Label via Properties.Set (verifies no deadlock!).
	if err := itemObj.Call(IfaceProperties+".Set", 0, IfaceItem, "Label", dbus.MakeVariant("Renamed Item")).Store(); err != nil {
		t.Fatalf("Properties.Set Label failed: %v", err)
	}
	var labelVar dbus.Variant
	if err := itemObj.Call(IfaceProperties+".Get", 0, IfaceItem, "Label").Store(&labelVar); err != nil {
		t.Fatalf("Properties.Get Label failed: %v", err)
	}
	if labelVar.Value().(string) != "Renamed Item" {
		t.Fatalf("expected Renamed Item, got %v", labelVar.Value())
	}

	// Lock & Unlock item.
	var changed []dbus.ObjectPath
	if err := svc.Call(IfaceService+".Lock", 0, []dbus.ObjectPath{itemP}).Store(&changed, &promptP); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	if err := itemObj.Call(IfaceItem+".GetSecret", 0, plainSessPath).Store(&gotPlain); err == nil {
		t.Fatalf("expected IsLocked error on GetSecret")
	}
	if err := svc.Call(IfaceService+".Unlock", 0, []dbus.ObjectPath{itemP}).Store(&changed, &promptP); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}

	// Delete item.
	if err := itemObj.Call(IfaceItem+".Delete", 0).Store(&promptP); err != nil {
		t.Fatalf("Item.Delete failed: %v", err)
	}

	// Create and delete a new collection.
	var workPath dbus.ObjectPath
	if err := svc.Call(IfaceService+".CreateCollection", 0, map[string]dbus.Variant{
		IfaceCollection + ".Label": dbus.MakeVariant("Work Keys"),
	}, "work").Store(&workPath, &promptP); err != nil {
		t.Fatalf("CreateCollection failed: %v", err)
	}
	var readWork dbus.ObjectPath
	if err := svc.Call(IfaceService+".ReadAlias", 0, "work").Store(&readWork); err != nil || readWork != workPath {
		t.Fatalf("expected work alias -> %s, got %s err=%v", workPath, readWork, err)
	}
	if err := cliConn.Object(BusName, workPath).Call(IfaceCollection+".Delete", 0).Store(&promptP); err != nil {
		t.Fatalf("Collection.Delete failed: %v", err)
	}

	// Close session.
	if err := cliConn.Object(BusName, dhSessPath).Call(IfaceSession+".Close", 0).Store(); err != nil {
		t.Fatalf("Session.Close failed: %v", err)
	}
}

func TestLockedModePromptRetryDedupAndLock(t *testing.T) {
	addr := startPrivateDBus(t)

	dbPath := filepath.Join(t.TempDir(), "sks.db")
	pass := secret.NewString("correct-pass")
	defer pass.Destroy()

	v, err := sqlitevault.Init(dbPath, pass)
	if err != nil {
		t.Fatalf("init vault: %v", err)
	}
	sec := secret.NewString("stored-secret")
	defer sec.Destroy()
	if _, err := v.CreateItem(context.Background(), sqlitevault.DefaultCollectionID, store.Item{
		Label:      "Saved",
		Attributes: map[string]string{"app": "prompt-test"},
		Secret:     sec,
	}, false); err != nil {
		t.Fatalf("CreateItem failed: %v", err)
	}
	_ = v.Close()

	srvConn := dialAuthHello(t, addr)
	defer srvConn.Close()

	// First attempt returns wrong passphrase, second succeeds.
	mp := &mockPrompter{results: []string{"wrong-pass", "correct-pass"}, delay: 20 * time.Millisecond}
	mgr := vaultmgr.New(dbPath, openVaultStore)
	defer mgr.Close()

	pCfg := config.DefaultConfig().Prompt
	srv, err := NewServer(srvConn, mgr, mp, pCfg, nil)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer srv.Close()

	cliConn := dialAuthHello(t, addr)
	defer cliConn.Close()

	svc := cliConn.Object(BusName, ServicePath)

	// Default collection reports Locked=true while vault is locked.
	var lockedVar dbus.Variant
	if err := cliConn.Object(BusName, aliasPath("default")).Call(IfaceProperties+".Get", 0, IfaceCollection, "Locked").Store(&lockedVar); err != nil {
		t.Fatalf("Get Locked failed: %v", err)
	}
	if !lockedVar.Value().(bool) {
		t.Fatalf("expected default collection to be locked")
	}

	// Listen for Prompt.Completed signal.
	sigCh := make(chan *dbus.Signal, 4)
	cliConn.Signal(sigCh)
	if err := cliConn.AddMatchSignal(dbus.WithMatchInterface(IfacePrompt), dbus.WithMatchMember("Completed")); err != nil {
		t.Fatalf("AddMatchSignal failed: %v", err)
	}

	// Request Unlock on default collection -> receives prompt path.
	var unlocked []dbus.ObjectPath
	var promptPath dbus.ObjectPath
	if err := svc.Call(IfaceService+".Unlock", 0, []dbus.ObjectPath{aliasPath("default")}).Store(&unlocked, &promptPath); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	if promptPath == NoPrompt {
		t.Fatalf("expected real prompt object path")
	}

	// Fire Prompt() and verify non-blocking return + retry + Completed(false, [default]).
	if err := cliConn.Object(BusName, promptPath).Call(IfacePrompt+".Prompt", 0, "").Store(); err != nil {
		t.Fatalf("Prompt.Prompt failed: %v", err)
	}
	select {
	case sig := <-sigCh:
		if dismissed := sig.Body[0].(bool); dismissed {
			t.Fatalf("expected Completed(dismissed=false), got true")
		}
		if mgr.IsLocked() {
			t.Fatalf("expected manager unlocked after Completed")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for Prompt.Completed")
	}
	if mp.calls.Load() != 2 {
		t.Fatalf("expected 2 prompt attempts (wrong then right), got %d", mp.calls.Load())
	}
	mp.mu.Lock()
	if mp.errors[0] != "" || mp.errors[1] == "" {
		mp.mu.Unlock()
		t.Fatalf("expected retry error message on 2nd attempt, got %v", mp.errors)
	}
	mp.mu.Unlock()

	// Lock default collection performs a REAL vault lock.
	var lockedObjs []dbus.ObjectPath
	if err := svc.Call(IfaceService+".Lock", 0, []dbus.ObjectPath{collectionPath("default")}).Store(&lockedObjs, &promptPath); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	if !mgr.IsLocked() {
		t.Fatalf("expected real vault lock")
	}

	// SearchItems while locked deduplicates concurrent unlock prompts.
	mp.reset([]string{"correct-pass"}, 60*time.Millisecond)
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := dialAuthHello(t, addr)
			defer c.Close()
			var u, l []dbus.ObjectPath
			if err := c.Object(BusName, ServicePath).Call(IfaceService+".SearchItems", 0, map[string]string{"app": "prompt-test"}).Store(&u, &l); err != nil {
				t.Errorf("concurrent SearchItems failed: %v", err)
				return
			}
			if len(u) != 1 {
				t.Errorf("expected 1 unlocked item, got %v", u)
			}
		}()
	}
	wg.Wait()
	if got := mp.calls.Load(); got != 1 {
		t.Fatalf("expected concurrent unlock deduplication (1 prompt), got %d", got)
	}
}

func TestSessionCleanupOnClientDisconnect(t *testing.T) {
	addr := startPrivateDBus(t)

	srvConn := dialAuthHello(t, addr)
	defer srvConn.Close()

	dbPath := filepath.Join(t.TempDir(), "sks.db")
	pass := secret.NewString("pass")
	defer pass.Destroy()
	v, err := sqlitevault.Init(dbPath, pass)
	if err != nil {
		t.Fatalf("init vault: %v", err)
	}
	mgr := vaultmgr.NewUnlocked(dbPath, openVaultStore, v)
	defer mgr.Close()

	srv, err := NewServer(srvConn, mgr, nil, config.DefaultConfig().Prompt, nil)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer srv.Close()

	ephemeral := dialAuthHello(t, addr)
	var out dbus.Variant
	var sessPath dbus.ObjectPath
	if err := ephemeral.Object(BusName, ServicePath).Call(IfaceService+".OpenSession", 0, AlgorithmPlain, dbus.MakeVariant("")).Store(&out, &sessPath); err != nil {
		t.Fatalf("OpenSession failed: %v", err)
	}
	if _, ok := srv.getSession(sessPath); !ok {
		t.Fatalf("expected session %s to exist", sessPath)
	}

	// Close client connection WITHOUT calling Session.Close().
	_ = ephemeral.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := srv.getSession(sessPath); !ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected orphaned session %s to be cleaned up on client disconnect", sessPath)
}
