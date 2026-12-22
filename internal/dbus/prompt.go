package dbus

import (
	"sync"

	"github.com/godbus/dbus/v5"
)

// promptObj implements org.freedesktop.Secret.Prompt for spec completeness.
// Because sks unlocks the vault at startup, operations normally return NoPrompt ("/").
type promptObj struct {
	server *Server
	path   dbus.ObjectPath
	result dbus.Variant
	once   sync.Once
}

// Prompt implements org.freedesktop.Secret.Prompt.Prompt.
func (p *promptObj) Prompt(_ string) *dbus.Error {
	p.complete(false, p.result)
	return nil
}

// Dismiss implements org.freedesktop.Secret.Prompt.Dismiss.
func (p *promptObj) Dismiss() *dbus.Error {
	p.complete(true, dbus.MakeVariant(""))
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
