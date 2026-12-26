package logind

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestShouldLock(t *testing.T) {
	if !shouldLock(&dbus.Signal{Name: loginMgrIface + "." + sigSleep, Body: []any{true}}) {
		t.Fatalf("expected PrepareForSleep(true) to trigger lock")
	}
	if shouldLock(&dbus.Signal{Name: loginMgrIface + "." + sigSleep, Body: []any{false}}) {
		t.Fatalf("expected PrepareForSleep(false) not to trigger lock")
	}
	if !shouldLock(&dbus.Signal{Name: loginSessIface + "." + sigSessionLock}) {
		t.Fatalf("expected Session.Lock to trigger lock")
	}
	if shouldLock(&dbus.Signal{Name: "org.freedesktop.Other.Signal"}) {
		t.Fatalf("expected unrelated signal not to trigger lock")
	}
}
