package dbus

import (
	"context"
	"sync"

	"github.com/godbus/dbus/v5"
)

// promptObj implements org.freedesktop.Secret.Prompt for interactive vault unlock.
type promptObj struct {
	server  *Server
	path    dbus.ObjectPath
	objects []dbus.ObjectPath

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	once    sync.Once
}

// Prompt implements org.freedesktop.Secret.Prompt.Prompt.
// It returns immediately and runs the interactive unlock flow in a goroutine,
// emitting Completed when finished so D-Bus method calls never time out.
func (p *promptObj) Prompt(windowID string) *dbus.Error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	p.started = true
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.mu.Unlock()

	go func() {
		defer cancel()
		unlocked, err := p.server.unlockInteractive(ctx, windowID)
		if err != nil {
			p.server.logger.Warn("interactive unlock failed", "error", err)
			p.complete(true, dbus.MakeVariant(make([]dbus.ObjectPath, 0)))
			return
		}
		if !unlocked {
			p.complete(true, dbus.MakeVariant(make([]dbus.ObjectPath, 0)))
			return
		}
		paths := p.server.resolveAndUnlockObjects(p.objects)
		p.complete(false, dbus.MakeVariant(paths))
	}()
	return nil
}

// Dismiss implements org.freedesktop.Secret.Prompt.Dismiss.
func (p *promptObj) Dismiss() *dbus.Error {
	p.mu.Lock()
	cancel := p.cancel
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	p.complete(true, dbus.MakeVariant(make([]dbus.ObjectPath, 0)))
	return nil
}

func (p *promptObj) complete(dismissed bool, result dbus.Variant) {
	p.once.Do(func() {
		_ = p.server.conn.Emit(p.path, IfacePrompt+".Completed", dismissed, result)
		_ = p.server.export(nil, p.path, IfacePrompt)
		_ = p.server.export(nil, p.path, IfaceIntrospect)
		p.server.removePrompt(p.path)
	})
}
