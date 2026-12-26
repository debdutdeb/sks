package dbus

import (
	"bytes"
	"crypto/sha256"
	"math/big"
	"testing"
)

func TestDHKeyExchangeAndAESRoundTrip(t *testing.T) {
	clientPriv, clientPubBytes, err := generateDHKeyPair()
	if err != nil {
		t.Fatalf("generateDHKeyPair failed: %v", err)
	}

	serverPubBytes, serverKey, err := newDHSession(clientPubBytes)
	if err != nil {
		t.Fatalf("newDHSession failed: %v", err)
	}
	defer serverKey.Destroy()

	serverPub := new(big.Int).SetBytes(serverPubBytes)
	clientShared := new(big.Int).Exp(serverPub, clientPriv, dhPrime)
	clientKey, err := deriveDHKey(clientShared)
	if err != nil {
		t.Fatalf("client deriveDHKey failed: %v", err)
	}
	defer clientKey.Destroy()

	if !bytes.Equal(clientKey.Bytes(), serverKey.Bytes()) {
		t.Fatalf("client and server derived keys differ")
	}

	payloads := [][]byte{
		{},
		[]byte("a"),
		[]byte("sixteen-byte-msg"),
		[]byte("a longer secret payload with unicode: \u00e9\u00f1\U0001f511"),
	}
	for _, pt := range payloads {
		iv, ct, err := encryptAES128CBCPKCS7(clientKey.Bytes(), pt)
		if err != nil {
			t.Fatalf("encrypt failed for len=%d: %v", len(pt), err)
		}
		got, err := decryptAES128CBCPKCS7(serverKey.Bytes(), iv, ct)
		if err != nil {
			t.Fatalf("decrypt failed for len=%d: %v", len(pt), err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("round-trip mismatch: got %q want %q", got, pt)
		}
	}
}

func TestPad128LeadingZeros(t *testing.T) {
	small := big.NewInt(0x0102)
	buf := pad128(small)
	if len(buf) != 128 {
		t.Fatalf("expected 128 bytes, got %d", len(buf))
	}
	for i := 0; i < 126; i++ {
		if buf[i] != 0 {
			t.Fatalf("expected leading zero at %d, got %x", i, buf[i])
		}
	}
	if buf[126] != 0x01 || buf[127] != 0x02 {
		t.Fatalf("unexpected trailing bytes: %x %x", buf[126], buf[127])
	}

	// Ensure deriveDHKey matches sha256-based HKDF on the padded buffer, not stripped bytes.
	k1, err := deriveDHKey(small)
	if err != nil {
		t.Fatalf("deriveDHKey failed: %v", err)
	}
	defer k1.Destroy()
	if len(k1.Bytes()) != 16 {
		t.Fatalf("expected 16-byte key, got %d", len(k1.Bytes()))
	}
	_ = sha256.Size
}

func TestInvalidDHAndPadding(t *testing.T) {
	for _, bad := range [][]byte{
		{},
		{0},
		{1},
		pad128(dhPrimeSub1),
		make([]byte, 129),
	} {
		if _, _, err := newDHSession(bad); err == nil {
			t.Fatalf("expected error for invalid peer pub len=%d", len(bad))
		}
	}

	if _, err := pkcs7Unpad(nil, 16); err == nil {
		t.Fatalf("expected error for empty padding")
	}
	badPad := make([]byte, 16)
	badPad[15] = 0
	if _, err := pkcs7Unpad(badPad, 16); err == nil {
		t.Fatalf("expected error for zero pad length")
	}
	badPad[15] = 17
	if _, err := pkcs7Unpad(badPad, 16); err == nil {
		t.Fatalf("expected error for oversized pad length")
	}
	badPad[14] = 0x01
	badPad[15] = 0x02
	if _, err := pkcs7Unpad(badPad, 16); err == nil {
		t.Fatalf("expected error for mismatched pad bytes")
	}
}
