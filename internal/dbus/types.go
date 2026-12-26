package dbus

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/godbus/dbus/v5"
)

const (
	BusName = "org.freedesktop.secrets"

	ServicePath      = dbus.ObjectPath("/org/freedesktop/secrets")
	CollectionRoot   = "/org/freedesktop/secrets/collection"
	CollectionPrefix = "/org/freedesktop/secrets/collection/"
	AliasRoot        = "/org/freedesktop/secrets/aliases"
	AliasPrefix      = "/org/freedesktop/secrets/aliases/"
	SessionRoot      = "/org/freedesktop/secrets/session"
	SessionPrefix    = "/org/freedesktop/secrets/session/"
	PromptRoot       = "/org/freedesktop/secrets/prompt"
	PromptPrefix     = "/org/freedesktop/secrets/prompt/"
	NoPrompt         = dbus.ObjectPath("/")

	IfaceService    = "org.freedesktop.Secret.Service"
	IfaceCollection = "org.freedesktop.Secret.Collection"
	IfaceItem       = "org.freedesktop.Secret.Item"
	IfaceSession    = "org.freedesktop.Secret.Session"
	IfacePrompt     = "org.freedesktop.Secret.Prompt"
	IfaceProperties = "org.freedesktop.DBus.Properties"
	IfaceIntrospect = "org.freedesktop.DBus.Introspectable"

	AlgorithmPlain = "plain"
	AlgorithmDH    = "dh-ietf1024-sha256-aes128-cbc-pkcs7"
)

// DBusSecret matches the FreeDesktop Secret Service struct signature (oayays).
type DBusSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

func errNotSupported(msg string) *dbus.Error {
	return dbus.NewError("org.freedesktop.DBus.Error.NotSupported", []any{msg})
}

func errInvalidArgs(msg string) *dbus.Error {
	return dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", []any{msg})
}

func errIsLocked(msg string) *dbus.Error {
	return dbus.NewError("org.freedesktop.Secret.Error.IsLocked", []any{msg})
}

func errNoSession(msg string) *dbus.Error {
	return dbus.NewError("org.freedesktop.Secret.Error.NoSession", []any{msg})
}

func errNoSuchObject(msg string) *dbus.Error {
	return dbus.NewError("org.freedesktop.Secret.Error.NoSuchObject", []any{msg})
}

func errFailed(msg string) *dbus.Error {
	return dbus.NewError("org.freedesktop.DBus.Error.Failed", []any{msg})
}

func collectionPath(id string) dbus.ObjectPath {
	return dbus.ObjectPath(CollectionPrefix + id)
}

func aliasPath(name string) dbus.ObjectPath {
	return dbus.ObjectPath(AliasPrefix + name)
}

func itemPath(collID string, itemID int64) dbus.ObjectPath {
	return dbus.ObjectPath(fmt.Sprintf("%s%s/%d", CollectionPrefix, collID, itemID))
}

func parseCollectionID(p dbus.ObjectPath) (string, bool) {
	s := string(p)
	if !strings.HasPrefix(s, CollectionPrefix) {
		return "", false
	}
	rest := strings.TrimPrefix(s, CollectionPrefix)
	if rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return rest, true
}

func parseAliasName(p dbus.ObjectPath) (string, bool) {
	s := string(p)
	if !strings.HasPrefix(s, AliasPrefix) {
		return "", false
	}
	rest := strings.TrimPrefix(s, AliasPrefix)
	if rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return rest, true
}

func parseItemPath(p dbus.ObjectPath) (collID string, itemID int64, ok bool) {
	s := string(p)
	if !strings.HasPrefix(s, CollectionPrefix) {
		return "", 0, false
	}
	rest := strings.TrimPrefix(s, CollectionPrefix)
	collID, idStr, found := strings.Cut(rest, "/")
	if !found || collID == "" || idStr == "" || strings.Contains(idStr, "/") {
		return "", 0, false
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		return "", 0, false
	}
	return collID, id, true
}

func sanitizeDBusElement(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_':
			b.WriteRune(r)
		case r == '-' || r == ' ' || r == '.':
			b.WriteRune('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "collection"
	}
	return res
}

func extractStringProp(props map[string]dbus.Variant, qualifiedKey, shortKey string) (string, bool, error) {
	var (
		v  dbus.Variant
		ok bool
	)
	if v, ok = props[qualifiedKey]; !ok {
		v, ok = props[shortKey]
	}
	if !ok {
		return "", false, nil
	}
	s, ok := v.Value().(string)
	if !ok {
		return "", true, fmt.Errorf("property %s must be string, got %T", qualifiedKey, v.Value())
	}
	return s, true, nil
}

func extractAttrsProp(props map[string]dbus.Variant, qualifiedKey, shortKey string) (map[string]string, bool, error) {
	var (
		v  dbus.Variant
		ok bool
	)
	if v, ok = props[qualifiedKey]; !ok {
		v, ok = props[shortKey]
	}
	if !ok {
		return nil, false, nil
	}
	switch m := v.Value().(type) {
	case map[string]string:
		cp := make(map[string]string, len(m))
		for k, val := range m {
			cp[k] = val
		}
		return cp, true, nil
	case map[string]any:
		cp := make(map[string]string, len(m))
		for k, val := range m {
			s, ok := val.(string)
			if !ok {
				return nil, true, fmt.Errorf("attribute %q must be string, got %T", k, val)
			}
			cp[k] = s
		}
		return cp, true, nil
	default:
		return nil, true, fmt.Errorf("property %s must be a{ss}, got %T", qualifiedKey, v.Value())
	}
}
