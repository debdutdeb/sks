package dbus

import (
	"github.com/godbus/dbus/v5"

	"github.com/debdutdeb/sks/internal/secret"
)

type sessionObj struct {
	server    *Server
	path      dbus.ObjectPath
	algorithm string
	aesKey    *secret.Bytes
	owner     dbus.Sender
}

// Close implements org.freedesktop.Secret.Session.Close.
func (s *sessionObj) Close() *dbus.Error {
	s.server.closeSession(s.path)
	return nil
}

func (s *sessionObj) destroy() {
	s.aesKey.Destroy()
}

func (s *sessionObj) encrypt(sec *secret.Bytes, contentType string) (DBusSecret, error) {
	if contentType == "" {
		contentType = "text/plain"
	}
	var pt []byte
	if sec != nil {
		pt = sec.Bytes()
	}
	switch s.algorithm {
	case AlgorithmPlain:
		val := make([]byte, len(pt))
		copy(val, pt)
		return DBusSecret{
			Session:     s.path,
			Parameters:  []byte{},
			Value:       val,
			ContentType: contentType,
		}, nil
	case AlgorithmDH:
		iv, ct, err := encryptAES128CBCPKCS7(s.aesKey.Bytes(), pt)
		if err != nil {
			return DBusSecret{}, err
		}
		return DBusSecret{
			Session:     s.path,
			Parameters:  iv,
			Value:       ct,
			ContentType: contentType,
		}, nil
	default:
		return DBusSecret{}, errNotSupported("unsupported session algorithm")
	}
}

func (s *sessionObj) decrypt(ds DBusSecret) (*secret.Bytes, string, error) {
	ct := ds.ContentType
	if ct == "" {
		ct = "text/plain"
	}
	switch s.algorithm {
	case AlgorithmPlain:
		return secret.NewBytes(ds.Value), ct, nil
	case AlgorithmDH:
		raw, err := decryptAES128CBCPKCS7(s.aesKey.Bytes(), ds.Parameters, ds.Value)
		if err != nil {
			return nil, "", err
		}
		sec := secret.NewBytes(raw)
		clear(raw)
		return sec, ct, nil
	default:
		return nil, "", errNotSupported("unsupported session algorithm")
	}
}
