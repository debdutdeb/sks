package logind

import (
	"log/slog"
	"os"
	"sync"

	"github.com/godbus/dbus/v5"
)

const (
	loginBusName    = "org.freedesktop.login1"
	loginMgrPath    = dbus.ObjectPath("/org/freedesktop/login1")
	loginMgrIface   = "org.freedesktop.login1.Manager"
	loginSessIface  = "org.freedesktop.login1.Session"
	sigSleep        = "PrepareForSleep"
	sigSessionLock  = "Lock"
)

// Start subscribes to systemd-logind PrepareForSleep and Session.Lock signals on the system bus.
// If the system bus or logind is unavailable, it logs at debug level and returns a no-op stop function.
func Start(lockOnSleep, lockOnSessionLock bool, onLock func(), logger *slog.Logger) func() {
	if !lockOnSleep && !lockOnSessionLock {
		return func() {}
	}
	if logger == nil {
		logger = slog.Default()
	}

	conn, err := dbus.SystemBusPrivate()
	if err != nil {
		logger.Debug("logind watcher unavailable (system bus)", "error", err)
		return func() {}
	}
	if err := conn.Auth(nil); err != nil {
		_ = conn.Close()
		logger.Debug("logind watcher auth failed", "error", err)
		return func() {}
	}
	if err := conn.Hello(); err != nil {
		_ = conn.Close()
		logger.Debug("logind watcher hello failed", "error", err)
		return func() {}
	}

	return startWithConn(conn, lockOnSleep, lockOnSessionLock, onLock, logger)
}

func startWithConn(conn *dbus.Conn, lockOnSleep, lockOnSessionLock bool, onLock func(), logger *slog.Logger) func() {
	subscribed := false
	if lockOnSleep {
		if err := conn.AddMatchSignal(
			dbus.WithMatchInterface(loginMgrIface),
			dbus.WithMatchMember(sigSleep),
			dbus.WithMatchObjectPath(loginMgrPath),
		); err != nil {
			logger.Debug("failed to subscribe to PrepareForSleep", "error", err)
		} else {
			subscribed = true
		}
	}

	var sessPath dbus.ObjectPath
	if lockOnSessionLock {
		mgr := conn.Object(loginBusName, loginMgrPath)
		err := mgr.Call(loginMgrIface+".GetSession", 0, "auto").Store(&sessPath)
		if err != nil {
			if sid := os.Getenv("XDG_SESSION_ID"); sid != "" {
				err = mgr.Call(loginMgrIface+".GetSession", 0, sid).Store(&sessPath)
			}
		}
		if err != nil {
			logger.Debug("logind session not resolved; skipping Session.Lock watcher", "error", err)
		} else if err := conn.AddMatchSignal(
			dbus.WithMatchInterface(loginSessIface),
			dbus.WithMatchMember(sigSessionLock),
			dbus.WithMatchObjectPath(sessPath),
		); err != nil {
			logger.Debug("failed to subscribe to Session.Lock", "error", err)
		} else {
			subscribed = true
		}
	}

	if !subscribed {
		_ = conn.Close()
		return func() {}
	}

	sigCh := make(chan *dbus.Signal, 16)
	conn.Signal(sigCh)
	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopCh:
				return
			case sig, ok := <-sigCh:
				if !ok {
					return
				}
				if shouldLock(sig) {
					logger.Info("locking vault due to logind event", "signal", sig.Name)
					onLock()
				}
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopCh)
			conn.RemoveSignal(sigCh)
			_ = conn.Close()
			wg.Wait()
		})
	}
}

func shouldLock(sig *dbus.Signal) bool {
	if sig == nil {
		return false
	}
	switch sig.Name {
	case loginMgrIface + "." + sigSleep:
		if len(sig.Body) > 0 {
			if entering, ok := sig.Body[0].(bool); ok {
				return entering
			}
		}
		return false
	case loginSessIface + "." + sigSessionLock:
		return true
	default:
		return false
	}
}
