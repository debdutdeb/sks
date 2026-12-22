package dbus

import (
	"bufio"
	"bytes"
	"io"
	"math/big"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/debdutdeb/sks/internal/secret"
	"github.com/debdutdeb/sks/internal/store/sqlitevault"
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
	return strings.TrimSpace(line)
}

func TestSecretServiceEndToEnd(t *testing.T) {
	addr := startPrivateDBus(t)

	srvConn, err := dbus.Dial(addr)
	if err != nil {
		t.Fatalf("dial server conn: %v", err)
	}
	defer srvConn.Close()
	if err := srvConn.Auth(nil); err != nil {
		t.Fatalf("auth server conn: %v", err)
	}
	if err := srvConn.Hello(); err != nil {
		t.Fatalf("hello server conn: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "sks.db")
	pass := secret.NewString("test-pass")
	defer pass.Destroy()
	vault, err := sqlitevault.Init(dbPath, pass)
	if err != nil {
		t.Fatalf("init vault: %v", err)
	}
	defer vault.Close()

	srv, err := NewServer(srvConn, vault, nil)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer srv.Close()

	cliConn, err := dbus.Dial(addr)
	if err != nil {
		t.Fatalf("dial client conn: %v", err)
	}
	defer cliConn.Close()
	if err := cliConn.Auth(nil); err != nil {
		t.Fatalf("auth client conn: %v", err)
	}
	if err := cliConn.Hello(); err != nil {
		t.Fatalf("hello client conn: %v", err)
	}

	svc := cliConn.Object(BusName, ServicePath)

	// Unsupported algorithm must return NotSupported.
	var dummyOut dbus.Variant
	var dummySess dbus.ObjectPath
	if err := svc.Call(IfaceService+".OpenSession", 0, "bogus", dbus.MakeVariant("")).Store(&dummyOut, &dummySess); err == nil {
		t.Fatalf("expected NotSupported for bogus algorithm")
	}

	// ReadAlias("default") must point to /org/freedesktop/secrets/collection/default.
	var defPath dbus.ObjectPath
	if err := svc.Call(IfaceService+".ReadAlias", 0, "default").Store(&defPath); err != nil {
		t.Fatalf("ReadAlias failed: %v", err)
	}
	if defPath != collectionPath("default") {
		t.Fatalf("expected default collection path, got %s", defPath)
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
