package publish

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"time"

	"github.com/grounded042/basecamp/internal/secretstore"
)

const (
	MaxKeyFileSize  = 16 << 10
	KeyFileName     = "app-key.pem"
	KeyLockFileName = "app-key.lock"
	KeyTempPrefix   = ".app-key-"
	KeyTempSuffix   = ".tmp"

	minRSAKeyBits  = 2048
	maxRSAKeyBits  = 8192
	minRSAExponent = 65537
)

var (
	ErrUnsafeKeyStore = errors.New("GitHub App signing key store path, ownership, or permissions are unsafe")
	ErrKeyMissing     = errors.New("GitHub App signing key is not enrolled")
	ErrKeyExists      = errors.New("GitHub App signing key is already enrolled")
	ErrInvalidKey     = errors.New("expected a valid GitHub App RSA private key (2048-8192 bits, PKCS#1 or PKCS#8 PEM)")
)

// KeyInfo describes non-sensitive public metadata about an enrolled GitHub App RSA key.
type KeyInfo struct {
	Bits              int
	FingerprintSHA256 string
}

// KeyRemoval records the outcome of local GitHub App key removal.
// RemoteRevoked is always false because GitHub App private keys must be
// deleted or revoked separately in GitHub App settings.
type KeyRemoval struct {
	LocalRemoved      bool
	RemoteRevoked     bool
	FingerprintSHA256 string
}

func keyStoreOptions(create bool, hooks *secretstore.Hooks) secretstore.Options {
	return secretstore.Options{
		FileName:     KeyFileName,
		LockFileName: KeyLockFileName,
		TempPrefix:   KeyTempPrefix,
		TempSuffix:   KeyTempSuffix,
		MaxSize:      MaxKeyFileSize,
		Create:       create,
		Hooks:        hooks,
	}
}

func wrapKeyStoreErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, secretstore.ErrUnsafe) {
		return fmt.Errorf("%w: %v", ErrUnsafeKeyStore, err)
	}
	if errors.Is(err, os.ErrNotExist) {
		return ErrKeyMissing
	}
	if errors.Is(err, secretstore.ErrInvalidSize) {
		return ErrInvalidKey
	}
	return err
}

// ParseAppKey validates a PEM-encoded unencrypted 2048-8192 bit two-prime RSA
// private key (PKCS#1 or PKCS#8) and returns the key and public-key metadata.
func ParseAppKey(data []byte) (*rsa.PrivateKey, KeyInfo, error) {
	if len(data) == 0 || len(data) > MaxKeyFileSize {
		return nil, KeyInfo{}, ErrInvalidKey
	}
	trimmed := bytes.TrimSpace(data)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return nil, KeyInfo{}, ErrInvalidKey
	}
	block, rest := pem.Decode(trimmed)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return nil, KeyInfo{}, ErrInvalidKey
	}
	var (
		key *rsa.PrivateKey
		err error
	)
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		if err == nil {
			var ok bool
			key, ok = parsed.(*rsa.PrivateKey)
			if !ok {
				err = ErrInvalidKey
			}
		}
	default:
		return nil, KeyInfo{}, ErrInvalidKey
	}
	if err != nil || key == nil || key.N == nil {
		return nil, KeyInfo{}, ErrInvalidKey
	}
	bits := key.N.BitLen()
	if bits < minRSAKeyBits || bits > maxRSAKeyBits {
		return nil, KeyInfo{}, ErrInvalidKey
	}
	if key.E < minRSAExponent || key.E%2 == 0 {
		return nil, KeyInfo{}, ErrInvalidKey
	}
	if len(key.Primes) != 2 {
		return nil, KeyInfo{}, ErrInvalidKey
	}
	if err := key.Validate(); err != nil {
		return nil, KeyInfo{}, ErrInvalidKey
	}
	key.Precompute()
	if !rsaPrivateExponentConsistent(key) {
		return nil, KeyInfo{}, ErrInvalidKey
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, KeyInfo{}, ErrInvalidKey
	}
	sum := sha256.Sum256(spki)
	return key, KeyInfo{
		Bits:              bits,
		FingerprintSHA256: hex.EncodeToString(sum[:]),
	}, nil
}

var bigOne = big.NewInt(1)

// rsaPrivateExponentConsistent verifies that the private exponent D matches
// the CRT exponents Dp = D mod (p-1) and Dq = D mod (q-1) and satisfies
// D*E ≡ 1 mod (p-1) and mod (q-1). Go 1.26 checks D against Dp/Dq inside
// crypto/rsa, while Go 1.25.0 only validates the CRT exponents when present.
func rsaPrivateExponentConsistent(key *rsa.PrivateKey) bool {
	if key == nil || key.N == nil || key.D == nil || len(key.Primes) != 2 {
		return false
	}
	p, q := key.Primes[0], key.Primes[1]
	if p == nil || q == nil || p.Cmp(bigOne) <= 0 || q.Cmp(bigOne) <= 0 {
		return false
	}
	if key.D.Sign() <= 0 || key.D.Cmp(key.N) >= 0 {
		return false
	}
	if key.Precomputed.Dp == nil || key.Precomputed.Dq == nil {
		return false
	}

	pMinus1 := new(big.Int).Sub(p, bigOne)
	qMinus1 := new(big.Int).Sub(q, bigOne)
	e := big.NewInt(int64(key.E))

	dModP := new(big.Int).Mod(key.D, pMinus1)
	if dModP.Cmp(key.Precomputed.Dp) != 0 {
		return false
	}
	if new(big.Int).Mod(new(big.Int).Mul(dModP, e), pMinus1).Cmp(bigOne) != 0 {
		return false
	}

	dModQ := new(big.Int).Mod(key.D, qMinus1)
	if dModQ.Cmp(key.Precomputed.Dq) != 0 {
		return false
	}
	if new(big.Int).Mod(new(big.Int).Mul(dModQ, e), qMinus1).Cmp(bigOne) != 0 {
		return false
	}
	return true
}

func selfCheckRSAKey(key *rsa.PrivateKey) error {
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return errors.New("could not generate signing self-check challenge")
	}
	digest := sha256.Sum256(challenge[:])
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return ErrInvalidKey
	}
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		return ErrInvalidKey
	}
	return nil
}

func encodeCanonicalAppKey(key *rsa.PrivateKey) []byte {
	der := x509.MarshalPKCS1PrivateKey(key)
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})
}

// EnrollKey validates a GitHub App RSA private key and atomically stores it in
// a restricted 0700 directory as a 0600 file owned by the current non-root user.
// It refuses to overwrite an already enrolled key.
func EnrollKey(ctx context.Context, dir string, pemData []byte) (KeyInfo, error) {
	return enrollKey(ctx, dir, pemData, nil)
}

func enrollKey(ctx context.Context, dir string, pemData []byte, hooks *secretstore.Hooks) (KeyInfo, error) {
	key, info, err := ParseAppKey(pemData)
	if err != nil {
		return KeyInfo{}, err
	}
	if err := selfCheckRSAKey(key); err != nil {
		return KeyInfo{}, err
	}
	canonical := encodeCanonicalAppKey(key)
	defer clear(canonical)

	store, err := secretstore.Open(ctx, dir, keyStoreOptions(true, hooks))
	if err != nil {
		return KeyInfo{}, wrapKeyStoreErr(err)
	}
	defer func() { _ = store.Close() }()

	exists, err := store.Exists()
	if err != nil {
		return KeyInfo{}, wrapKeyStoreErr(err)
	}
	if exists {
		return KeyInfo{}, ErrKeyExists
	}
	if err := store.Write(canonical); err != nil {
		return KeyInfo{}, wrapKeyStoreErr(err)
	}
	if err := store.Close(); err != nil {
		return KeyInfo{}, wrapKeyStoreErr(err)
	}
	return info, nil
}

// ReplaceKey validates a replacement GitHub App RSA private key and atomically
// replaces an already enrolled key file. If validation or staging fails, the
// previously enrolled key remains intact.
func ReplaceKey(ctx context.Context, dir string, pemData []byte) (KeyInfo, error) {
	return replaceKey(ctx, dir, pemData, nil)
}

func replaceKey(ctx context.Context, dir string, pemData []byte, hooks *secretstore.Hooks) (KeyInfo, error) {
	key, info, err := ParseAppKey(pemData)
	if err != nil {
		return KeyInfo{}, err
	}
	if err := selfCheckRSAKey(key); err != nil {
		return KeyInfo{}, err
	}
	canonical := encodeCanonicalAppKey(key)
	defer clear(canonical)

	store, err := secretstore.Open(ctx, dir, keyStoreOptions(false, hooks))
	if err != nil {
		return KeyInfo{}, wrapKeyStoreErr(err)
	}
	defer func() { _ = store.Close() }()

	exists, err := store.Exists()
	if err != nil {
		return KeyInfo{}, wrapKeyStoreErr(err)
	}
	if !exists {
		return KeyInfo{}, ErrKeyMissing
	}
	if err := store.Write(canonical); err != nil {
		return KeyInfo{}, wrapKeyStoreErr(err)
	}
	if err := store.Close(); err != nil {
		return KeyInfo{}, wrapKeyStoreErr(err)
	}
	return info, nil
}

// RemoveKey deletes the local GitHub App private key file after verifying store
// path, ownership, mode, and ACL constraints. Local removal does NOT revoke the
// private key on GitHub.
func RemoveKey(ctx context.Context, dir string) (KeyRemoval, error) {
	return removeKey(ctx, dir, nil)
}

func removeKey(ctx context.Context, dir string, hooks *secretstore.Hooks) (KeyRemoval, error) {
	store, err := secretstore.Open(ctx, dir, keyStoreOptions(false, hooks))
	if err != nil {
		return KeyRemoval{}, wrapKeyStoreErr(err)
	}
	defer func() { _ = store.Close() }()

	exists, err := store.Exists()
	if err != nil {
		return KeyRemoval{}, wrapKeyStoreErr(err)
	}
	if !exists {
		return KeyRemoval{}, ErrKeyMissing
	}

	var fingerprint string
	data, readErr := store.Read()
	if readErr != nil {
		if errors.Is(readErr, secretstore.ErrUnsafe) {
			return KeyRemoval{}, wrapKeyStoreErr(readErr)
		}
		// Allow removing a safely-owned 0600 file even if its PEM contents are corrupted.
	} else {
		if _, info, parseErr := ParseAppKey(data); parseErr == nil {
			fingerprint = info.FingerprintSHA256
		}
		clear(data)
	}

	if err := store.Remove(); err != nil {
		return KeyRemoval{}, wrapKeyStoreErr(err)
	}
	if err := store.Close(); err != nil {
		return KeyRemoval{}, wrapKeyStoreErr(err)
	}
	return KeyRemoval{
		LocalRemoved:      true,
		RemoteRevoked:     false,
		FingerprintSHA256: fingerprint,
	}, nil
}

// SignAppJWT loads and validates the enrolled GitHub App RSA private key from
// keyDir under the store lock and signs a short-lived RS256 App JWT.
func SignAppJWT(ctx context.Context, appID int64, keyDir string, now time.Time) (string, error) {
	return signAppJWT(ctx, appID, keyDir, now, nil)
}

func signAppJWT(ctx context.Context, appID int64, keyDir string, now time.Time, hooks *secretstore.Hooks) (string, error) {
	if appID <= 0 {
		return "", errors.New("expected a positive GitHub App ID")
	}
	store, err := secretstore.Open(ctx, keyDir, keyStoreOptions(false, hooks))
	if err != nil {
		return "", wrapKeyStoreErr(err)
	}
	data, readErr := store.Read()
	closeErr := store.Close()
	defer clear(data)
	if readErr != nil {
		return "", wrapKeyStoreErr(readErr)
	}
	if closeErr != nil {
		return "", wrapKeyStoreErr(closeErr)
	}
	key, _, err := ParseAppKey(data)
	if err != nil {
		return "", err
	}

	const header = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9" // RS256 JWT
	claims := struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{
		Iss: strconv.FormatInt(appID, 10),
		Iat: now.Add(-time.Minute).Unix(),
		Exp: now.Add(8 * time.Minute).Unix(),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", errors.New("could not encode GitHub App identity")
	}
	encoded := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(encoded))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", errors.New("could not sign GitHub App identity")
	}
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
