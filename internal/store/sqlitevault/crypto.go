package sqlitevault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"

	"github.com/debdutdeb/sks/internal/store"
)

const (
	vaultVersion = byte(1)
	saltLen      = 32
	nonceLen     = 12
	keyLen       = 32
	headerLen    = 4 + 1 + 4 + 4 + 1 + saltLen + nonceLen // 58 bytes

	maxArgonMemoryKiB = 2 * 1024 * 1024 // 2 GiB safety cap against corrupt headers
)

var (
	vaultMagic       = [4]byte{'S', 'K', 'S', 'V'}
	defaultKDFParams = kdfParams{
		time:    3,
		memory:  64 * 1024, // 64 MiB
		threads: 4,
	}
	errInvalidVaultFormat = errors.New("invalid vault file format")
)

type kdfParams struct {
	time    uint32
	memory  uint32 // KiB
	threads uint8
}

func deriveKey(passphrase []byte, params kdfParams, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, params.time, params.memory, params.threads, keyLen)
}

func encodeHeader(params kdfParams, salt []byte, nonce []byte) ([]byte, error) {
	if len(salt) != saltLen {
		return nil, fmt.Errorf("invalid salt length %d", len(salt))
	}
	if len(nonce) != nonceLen {
		return nil, fmt.Errorf("invalid nonce length %d", len(nonce))
	}
	hdr := make([]byte, headerLen)
	copy(hdr[0:4], vaultMagic[:])
	hdr[4] = vaultVersion
	binary.BigEndian.PutUint32(hdr[5:9], params.time)
	binary.BigEndian.PutUint32(hdr[9:13], params.memory)
	hdr[13] = params.threads
	copy(hdr[14:14+saltLen], salt)
	copy(hdr[14+saltLen:headerLen], nonce)
	return hdr, nil
}

func parseHeader(blob []byte) (params kdfParams, salt []byte, nonce []byte, hdr []byte, ciphertext []byte, err error) {
	if len(blob) < headerLen {
		return kdfParams{}, nil, nil, nil, nil, fmt.Errorf("%w: file too short", errInvalidVaultFormat)
	}
	if !bytes.Equal(blob[0:4], vaultMagic[:]) {
		return kdfParams{}, nil, nil, nil, nil, fmt.Errorf("%w: bad magic", errInvalidVaultFormat)
	}
	if blob[4] != vaultVersion {
		return kdfParams{}, nil, nil, nil, nil, fmt.Errorf("%w: unsupported version %d", errInvalidVaultFormat, blob[4])
	}
	params = kdfParams{
		time:    binary.BigEndian.Uint32(blob[5:9]),
		memory:  binary.BigEndian.Uint32(blob[9:13]),
		threads: blob[13],
	}
	if params.time == 0 || params.memory == 0 || params.threads == 0 || params.memory > maxArgonMemoryKiB {
		return kdfParams{}, nil, nil, nil, nil, fmt.Errorf("%w: invalid KDF parameters", errInvalidVaultFormat)
	}
	salt = make([]byte, saltLen)
	copy(salt, blob[14:14+saltLen])
	nonce = make([]byte, nonceLen)
	copy(nonce, blob[14+saltLen:headerLen])
	hdr = blob[:headerLen]
	ciphertext = blob[headerLen:]
	return params, salt, nonce, hdr, ciphertext, nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generate random bytes: %w", err)
	}
	return b, nil
}

func encryptVault(key []byte, params kdfParams, salt []byte, plaintext []byte) ([]byte, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("invalid key length %d", len(key))
	}
	nonce, err := randomBytes(nonceLen)
	if err != nil {
		return nil, err
	}
	hdr, err := encodeHeader(params, salt, nonce)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init GCM: %w", err)
	}
	out := make([]byte, headerLen, headerLen+len(plaintext)+gcm.Overhead())
	copy(out, hdr)
	out = gcm.Seal(out, nonce, plaintext, hdr)
	return out, nil
}

func decryptVault(passphrase []byte, blob []byte) (plaintext []byte, key []byte, params kdfParams, salt []byte, err error) {
	params, salt, nonce, hdr, ciphertext, err := parseHeader(blob)
	if err != nil {
		return nil, nil, kdfParams{}, nil, err
	}
	key = deriveKey(passphrase, params, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		clear(key)
		return nil, nil, kdfParams{}, nil, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		clear(key)
		return nil, nil, kdfParams{}, nil, fmt.Errorf("init GCM: %w", err)
	}
	plaintext, err = gcm.Open(nil, nonce, ciphertext, hdr)
	if err != nil {
		clear(key)
		return nil, nil, kdfParams{}, nil, store.ErrBadKey
	}
	return plaintext, key, params, salt, nil
}
