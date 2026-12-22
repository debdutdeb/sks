package dbus

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"

	"github.com/debdutdeb/sks/internal/secret"
)

const (
	// Second Oakley Group (RFC 2409 Section 6.2) 1024-bit MODP prime.
	oakleyGroup2PrimeHex = "" +
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
		"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
		"FFFFFFFFFFFFFFFF"

	dhModulusLen = 128 // 1024 bits
	aes128KeyLen = 16
	ivLen        = aes.BlockSize
)

var (
	dhPrime     *big.Int
	dhPrimeSub1 *big.Int
	dhPrimeSub2 *big.Int
	dhGenerator = big.NewInt(2)
	bigOne      = big.NewInt(1)
	bigTwo      = big.NewInt(2)

	errInvalidPadding   = errors.New("invalid PKCS#7 padding")
	errInvalidDHPeerKey = errors.New("invalid Diffie-Hellman peer public key")
)

func init() {
	var ok bool
	dhPrime, ok = new(big.Int).SetString(oakleyGroup2PrimeHex, 16)
	if !ok {
		panic("failed to parse RFC 2409 Oakley Group 2 prime")
	}
	dhPrimeSub1 = new(big.Int).Sub(dhPrime, bigOne)
	dhPrimeSub2 = new(big.Int).Sub(dhPrime, bigTwo)
}

func pad128(n *big.Int) []byte {
	buf := make([]byte, dhModulusLen)
	n.FillBytes(buf)
	return buf
}

func deriveDHKey(shared *big.Int) (*secret.Bytes, error) {
	// Always left-pad the DH shared secret to 128 bytes (leading-zero invariant).
	sharedBytes := pad128(shared)
	defer clear(sharedBytes)

	rawKey, err := hkdf.Key(sha256.New, sharedBytes, nil, "", aes128KeyLen)
	if err != nil {
		return nil, fmt.Errorf("HKDF-SHA256 derive key: %w", err)
	}
	key := secret.NewBytes(rawKey)
	clear(rawKey)
	return key, nil
}

func generateDHKeyPair() (priv *big.Int, pubBytes []byte, err error) {
	// Choose priv uniformly in [2, p-2].
	rangeMax := new(big.Int).Sub(dhPrimeSub2, bigOne) // p-3, so +2 gives [2, p-2]
	r, err := rand.Int(rand.Reader, rangeMax)
	if err != nil {
		return nil, nil, fmt.Errorf("generate DH private key: %w", err)
	}
	priv = new(big.Int).Add(r, bigTwo)
	pub := new(big.Int).Exp(dhGenerator, priv, dhPrime)
	return priv, pad128(pub), nil
}

func newDHSession(clientPubBytes []byte) (serverPubBytes []byte, aesKey *secret.Bytes, err error) {
	if len(clientPubBytes) == 0 || len(clientPubBytes) > dhModulusLen {
		return nil, nil, errInvalidDHPeerKey
	}
	clientPub := new(big.Int).SetBytes(clientPubBytes)
	if clientPub.Cmp(bigOne) <= 0 || clientPub.Cmp(dhPrimeSub1) >= 0 {
		return nil, nil, errInvalidDHPeerKey
	}

	priv, pubBytes, err := generateDHKeyPair()
	if err != nil {
		return nil, nil, err
	}
	shared := new(big.Int).Exp(clientPub, priv, dhPrime)
	key, err := deriveDHKey(shared)
	if err != nil {
		return nil, nil, err
	}
	return pubBytes, key, nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errInvalidPadding
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errInvalidPadding
	}
	var bad byte
	for i := len(data) - padLen; i < len(data); i++ {
		bad |= data[i] ^ byte(padLen)
	}
	if subtle.ConstantTimeByteEq(bad, 0) != 1 {
		return nil, errInvalidPadding
	}
	out := make([]byte, len(data)-padLen)
	copy(out, data[:len(data)-padLen])
	return out, nil
}

func encryptAES128CBCPKCS7(key []byte, plaintext []byte) (iv []byte, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("init AES-128 cipher: %w", err)
	}
	iv = make([]byte, ivLen)
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, fmt.Errorf("generate IV: %w", err)
	}
	padded := pkcs7Pad(plaintext, aes.BlockSize)
	defer clear(padded)

	ciphertext = make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	return iv, ciphertext, nil
}

func decryptAES128CBCPKCS7(key []byte, iv []byte, ciphertext []byte) ([]byte, error) {
	if len(iv) != ivLen {
		return nil, fmt.Errorf("invalid IV length %d (expected %d)", len(iv), ivLen)
	}
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errInvalidPadding
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init AES-128 cipher: %w", err)
	}
	decrypted := make([]byte, len(ciphertext))
	defer clear(decrypted)

	cipher.NewCBCDecrypter(block, iv).CryptBlocks(decrypted, ciphertext)
	return pkcs7Unpad(decrypted, aes.BlockSize)
}
