package publish

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/secretstore"
)

func evalTempSecretsDir(t *testing.T) string {
	t.Helper()
	raw := t.TempDir()
	real, err := filepath.EvalSymlinks(raw)
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	service := filepath.Join(real, "service")
	if err := os.Mkdir(service, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(service, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(service, 0o700); err != nil {
		t.Fatal(err)
	}
	secrets := filepath.Join(service, "secrets")
	if err := os.Mkdir(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(secrets, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	return secrets
}

func generateTestRSAKey(t *testing.T, bits int) (*rsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate %d-bit RSA key: %v", bits, err)
	}
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8: %v", err)
	}
	pkcs8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})
	return key, pkcs1, pkcs8
}

func verifyTestJWT(t *testing.T, token string, pub *rsa.PublicKey, wantAppID string) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3-part JWT, got %d parts", len(parts))
	}
	if parts[0] != "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9" {
		t.Fatalf("unexpected JWT header: %q", parts[0])
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("verify JWT signature: %v", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	if claims.Iss != wantAppID {
		t.Fatalf("iss=%q, want %q", claims.Iss, wantAppID)
	}
	if claims.Exp-claims.Iat != 9*60 {
		t.Fatalf("unexpected JWT lifetime: iat=%d exp=%d", claims.Iat, claims.Exp)
	}
}

func TestKeyStoreLifecycleEnrollSignReplaceRemove(t *testing.T) {
	secrets := evalTempSecretsDir(t)
	keyDir := filepath.Join(secrets, "github-app")
	ctx := t.Context()
	now := time.Now()

	key1, pem1PKCS1, _ := generateTestRSAKey(t, 2048)
	key2, _, pem2PKCS8 := generateTestRSAKey(t, 2048)

	// Missing store fails closed for sign, replace, and remove.
	if _, err := SignAppJWT(ctx, 5, keyDir, now); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("sign missing dir: got %v, want ErrKeyMissing", err)
	}
	if _, err := ReplaceKey(ctx, keyDir, pem1PKCS1); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("replace missing dir: got %v, want ErrKeyMissing", err)
	}
	if _, err := RemoveKey(ctx, keyDir); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("remove missing dir: got %v, want ErrKeyMissing", err)
	}

	// Enroll PKCS#1 RSA key.
	info1, err := EnrollKey(ctx, keyDir, pem1PKCS1)
	if err != nil {
		t.Fatalf("EnrollKey: %v", err)
	}
	if info1.Bits != 2048 || len(info1.FingerprintSHA256) != 64 {
		t.Fatalf("unexpected KeyInfo: %+v", info1)
	}

	// Verify exact 0700 dir and 0600 key/lock files and zero ACLs.
	for path, wantMode := range map[string]os.FileMode{
		keyDir:                                 0o700,
		filepath.Join(keyDir, KeyFileName):     0o600,
		filepath.Join(keyDir, KeyLockFileName): 0o600,
	} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("lstat %s: %v", path, err)
		}
		if fi.Mode()&secretstore.PermMask != wantMode {
			t.Fatalf("%s mode=%04o, want %04o", path, fi.Mode()&secretstore.PermMask, wantMode)
		}
		if err := secretstore.CheckNoACLPath(path); err != nil {
			t.Fatalf("%s unexpected ACL: %v", path, err)
		}
	}

	// Duplicate enrollment must refuse to overwrite.
	if _, err := EnrollKey(ctx, keyDir, pem2PKCS8); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("duplicate EnrollKey: got %v, want ErrKeyExists", err)
	}

	// Sign with key1.
	jwt1, err := SignAppJWT(ctx, 5, keyDir, now)
	if err != nil {
		t.Fatalf("SignAppJWT key1: %v", err)
	}
	verifyTestJWT(t, jwt1, &key1.PublicKey, "5")

	// Failed replacement (malformed key) must leave key1 intact.
	if _, err := ReplaceKey(ctx, keyDir, []byte("not a pem key")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("replace with malformed key: got %v, want ErrInvalidKey", err)
	}
	jwtStill1, err := SignAppJWT(ctx, 5, keyDir, now)
	if err != nil {
		t.Fatalf("SignAppJWT after failed replace: %v", err)
	}
	verifyTestJWT(t, jwtStill1, &key1.PublicKey, "5")

	// Atomic replacement with PKCS#8 key2.
	info2, err := ReplaceKey(ctx, keyDir, pem2PKCS8)
	if err != nil {
		t.Fatalf("ReplaceKey PKCS#8: %v", err)
	}
	if info2.Bits != 2048 || info2.FingerprintSHA256 == info1.FingerprintSHA256 {
		t.Fatalf("unexpected replacement KeyInfo: %+v vs %+v", info2, info1)
	}
	jwt2, err := SignAppJWT(ctx, 5, keyDir, now)
	if err != nil {
		t.Fatalf("SignAppJWT key2: %v", err)
	}
	verifyTestJWT(t, jwt2, &key2.PublicKey, "5")
	// Confirm key1 no longer verifies jwt2.
	parts := strings.Split(jwt2, ".")
	sig2, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum2 := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&key1.PublicKey, crypto.SHA256, sum2[:], sig2) == nil {
		t.Fatal("key1 unexpectedly verified jwt2 after replacement")
	}

	// Explicit local removal distinguishes local removal from remote GitHub revocation.
	rem, err := RemoveKey(ctx, keyDir)
	if err != nil {
		t.Fatalf("RemoveKey: %v", err)
	}
	if !rem.LocalRemoved || rem.RemoteRevoked || rem.FingerprintSHA256 != info2.FingerprintSHA256 {
		t.Fatalf("unexpected KeyRemoval: %+v", rem)
	}
	if _, err := os.Lstat(filepath.Join(keyDir, KeyFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("app-key.pem still exists after RemoveKey: %v", err)
	}
	if _, err := SignAppJWT(ctx, 5, keyDir, now); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("sign after removal: got %v, want ErrKeyMissing", err)
	}
	if _, err := ReplaceKey(ctx, keyDir, pem1PKCS1); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("replace after removal: got %v, want ErrKeyMissing", err)
	}
	if _, err := RemoveKey(ctx, keyDir); !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("second RemoveKey: got %v, want ErrKeyMissing", err)
	}

	// Can re-enroll cleanly after removal, and can remove a safely-owned corrupted key file.
	if _, err := EnrollKey(ctx, keyDir, pem1PKCS1); err != nil {
		t.Fatalf("re-enroll after removal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, KeyFileName), []byte("corrupted-pem-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SignAppJWT(ctx, 5, keyDir, now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("sign corrupted key: got %v, want ErrInvalidKey", err)
	}
	remCorrupt, err := RemoveKey(ctx, keyDir)
	if err != nil || !remCorrupt.LocalRemoved || remCorrupt.RemoteRevoked || remCorrupt.FingerprintSHA256 != "" {
		t.Fatalf("remove corrupted key: rem=%+v err=%v", remCorrupt, err)
	}
}

func TestParseAppKeyValidationAndStrength(t *testing.T) {
	key2048, pkcs1, pkcs8 := generateTestRSAKey(t, 2048)
	key1024, pkcs1Weak, _ := generateTestRSAKey(t, 1024)
	_ = key1024

	// Valid 2048-bit PKCS#1 and PKCS#8 accepted (including surrounding whitespace).
	for name, pemBytes := range map[string][]byte{
		"pkcs1":            pkcs1,
		"pkcs8":            pkcs8,
		"pkcs1-whitespace": append([]byte("\n  \n"), append(pkcs1, []byte("\n  \n")...)...),
	} {
		parsed, info, err := ParseAppKey(pemBytes)
		if err != nil {
			t.Fatalf("%s rejected unexpectedly: %v", name, err)
		}
		if info.Bits != 2048 || parsed.N.Cmp(key2048.N) != 0 {
			t.Fatalf("%s mismatch: bits=%d", name, info.Bits)
		}
	}

	// Build malformed / weak key variants.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, _ := x509.MarshalECPrivateKey(ecKey)
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
	ecPKCS8DER, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	ecPKCS8PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPKCS8DER})

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPKCS8DER, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edPKCS8DER})

	pubDER, _ := x509.MarshalPKIXPublicKey(&key2048.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	headeredPEM := pem.EncodeToMemory(&pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"},
		Bytes:   x509.MarshalPKCS1PrivateKey(key2048),
	})
	encryptedBlockPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "ENCRYPTED PRIVATE KEY",
		Bytes: []byte("synthetic-encrypted-bytes"),
	})

	// Mathematically corrupted RSA private key (increment private exponent D by 2).
	corruptKey := *key2048
	corruptKey.D = new(big.Int).Add(key2048.D, big.NewInt(2))
	corruptPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(&corruptKey)})

	// Corrupted CRT exponent Dp with valid D.
	corruptDpKey := *key2048
	corruptDpKey.Precomputed.Dp = new(big.Int).Add(key2048.Precomputed.Dp, big.NewInt(1))
	corruptDpPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(&corruptDpKey)})

	// Weak exponent E = 3 RSA key (synthetic structure; fails E check or Validate).
	weakExpKey := *key2048
	weakExpKey.E = 3
	weakExpPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(&weakExpKey)})

	// 3-prime RSA key.
	multiPrime, err := rsa.GenerateMultiPrimeKey(rand.Reader, 3, 2048)
	if err != nil {
		t.Fatal(err)
	}
	multiPrimeDER, err := x509.MarshalPKCS8PrivateKey(multiPrime)
	if err != nil {
		t.Fatal(err)
	}
	multiPrimePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: multiPrimeDER})

	badCases := map[string][]byte{
		"empty":              nil,
		"whitespace only":    []byte("   \n\t\n"),
		"oversized":          bytes.Repeat([]byte("A"), MaxKeyFileSize+1),
		"random text":        []byte("not a private key at all"),
		"preamble garbage":   append([]byte("SECRET CANARY PREAMBLE\n"), pkcs1...),
		"trailing garbage":   append(append([]byte{}, pkcs1...), []byte("\nextra trailing text\n")...),
		"multiple blocks":    append(append([]byte{}, pkcs1...), pkcs1...),
		"headered encrypted": headeredPEM,
		"encrypted pkcs8":    encryptedBlockPEM,
		"public key":         pubPEM,
		"ecdsa pkcs1":        ecPEM,
		"ecdsa pkcs8":        ecPKCS8PEM,
		"ed25519 pkcs8":      edPEM,
		"weak 1024-bit RSA":  pkcs1Weak,
		"corrupted RSA D":    corruptPEM,
		"corrupted RSA Dp":   corruptDpPEM,
		"weak exponent E=3":  weakExpPEM,
		"multi-prime RSA":    multiPrimePEM,
		"truncated pem":      pkcs1[:len(pkcs1)/2],
	}

	for name, bad := range badCases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseAppKey(bad); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("ParseAppKey(%s): got %v, want ErrInvalidKey", name, err)
			} else if strings.Contains(err.Error(), "CANARY") || strings.Contains(err.Error(), "BEGIN RSA") {
				t.Fatalf("ParseAppKey(%s) leaked key material in error: %v", name, err)
			}
		})
	}

	// Confirm malformed key enrollment does not even create the store directory.
	secrets := evalTempSecretsDir(t)
	keyDir := filepath.Join(secrets, "never-created")
	if _, err := EnrollKey(t.Context(), keyDir, pkcs1Weak); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("EnrollKey weak key: got %v, want ErrInvalidKey", err)
	}
	if _, err := os.Lstat(keyDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("EnrollKey created directory despite invalid key: %v", err)
	}
}

func TestRSAPrivateExponentConsistent(t *testing.T) {
	key, _, _ := generateTestRSAKey(t, 2048)
	if !rsaPrivateExponentConsistent(key) {
		t.Fatal("valid RSA key rejected")
	}

	badD := *key
	badD.D = new(big.Int).Add(key.D, big.NewInt(2))
	if rsaPrivateExponentConsistent(&badD) {
		t.Fatal("corrupted D accepted")
	}

	dTooLarge := *key
	dTooLarge.D = new(big.Int).Set(key.N)
	if rsaPrivateExponentConsistent(&dTooLarge) {
		t.Fatal("D >= N accepted")
	}

	badDp := *key
	badDp.Precomputed.Dp = new(big.Int).Add(key.Precomputed.Dp, big.NewInt(1))
	if rsaPrivateExponentConsistent(&badDp) {
		t.Fatal("corrupted Dp accepted")
	}

	badDq := *key
	badDq.Precomputed.Dq = new(big.Int).Add(key.Precomputed.Dq, big.NewInt(1))
	if rsaPrivateExponentConsistent(&badDq) {
		t.Fatal("corrupted Dq accepted")
	}

	if rsaPrivateExponentConsistent(nil) {
		t.Fatal("nil key accepted")
	}
}

func TestKeyStoreUnsafePathsPermissionsOwnershipAndSymlinks(t *testing.T) {
	secrets := evalTempSecretsDir(t)
	keyDir := filepath.Join(secrets, "github-app")
	ctx := t.Context()
	_, pem1, _ := generateTestRSAKey(t, 2048)

	// Unsafe paths rejected before creating or signing.
	for _, bad := range []string{
		"",
		"relative/github-app",
		"/nix/store/00000000000000000000000000000000-basecamp/github-app",
		"/",
		secrets + "/../secrets/github-app",
		secrets + "/bad\x00name",
		"/private/tmp/direct-github-app-unsafe",
	} {
		if _, err := EnrollKey(ctx, bad, pem1); !errors.Is(err, ErrUnsafeKeyStore) {
			t.Fatalf("EnrollKey accepted unsafe path %q: %v", bad, err)
		}
		if _, err := SignAppJWT(ctx, 5, bad, time.Now()); !errors.Is(err, ErrUnsafeKeyStore) {
			t.Fatalf("SignAppJWT accepted unsafe path %q: %v", bad, err)
		}
	}

	// Enroll validly first, then mutate store components to verify fail-closed checks.
	if _, err := EnrollKey(ctx, keyDir, pem1); err != nil {
		t.Fatal(err)
	}

	// Symlink to key directory and symlink ancestor.
	linkDir := filepath.Join(secrets, "link-dir")
	if err := os.Symlink(keyDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := SignAppJWT(ctx, 5, linkDir, time.Now()); !errors.Is(err, ErrUnsafeKeyStore) {
		t.Fatalf("SignAppJWT accepted symlink keyDir: %v", err)
	}
	if _, err := SignAppJWT(ctx, 5, filepath.Join(linkDir, "nested"), time.Now()); !errors.Is(err, ErrUnsafeKeyStore) {
		t.Fatalf("SignAppJWT accepted symlink ancestor: %v", err)
	}

	// Bad parent directory permissions.
	for _, badMode := range []os.FileMode{0o755, 0o770, 0o700 | os.ModeSticky} {
		if err := os.Chmod(secrets, badMode); err != nil {
			t.Fatal(err)
		}
		if _, err := SignAppJWT(ctx, 5, keyDir, time.Now()); !errors.Is(err, ErrUnsafeKeyStore) {
			t.Fatalf("accepted parent mode %04o: %v", badMode, err)
		}
		if _, err := RemoveKey(ctx, keyDir); !errors.Is(err, ErrUnsafeKeyStore) {
			t.Fatalf("RemoveKey accepted parent mode %04o: %v", badMode, err)
		}
	}
	if err := os.Chmod(secrets, 0o700); err != nil {
		t.Fatal(err)
	}

	// Bad key directory permissions.
	for _, badMode := range []os.FileMode{0o755, 0o711, 0o700 | os.ModeSticky} {
		if err := os.Chmod(keyDir, badMode); err != nil {
			t.Fatal(err)
		}
		if _, err := SignAppJWT(ctx, 5, keyDir, time.Now()); !errors.Is(err, ErrUnsafeKeyStore) {
			t.Fatalf("accepted keyDir mode %04o: %v", badMode, err)
		}
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Bad key file permissions.
	keyPath := filepath.Join(keyDir, KeyFileName)
	for _, badMode := range []os.FileMode{0o644, 0o640, 0o600 | os.ModeSticky} {
		if err := os.Chmod(keyPath, badMode); err != nil {
			t.Fatal(err)
		}
		if _, err := SignAppJWT(ctx, 5, keyDir, time.Now()); !errors.Is(err, ErrUnsafeKeyStore) {
			t.Fatalf("accepted key file mode %04o: %v", badMode, err)
		}
		if _, err := ReplaceKey(ctx, keyDir, pem1); !errors.Is(err, ErrUnsafeKeyStore) {
			t.Fatalf("ReplaceKey accepted key file mode %04o: %v", badMode, err)
		}
		if _, err := RemoveKey(ctx, keyDir); !errors.Is(err, ErrUnsafeKeyStore) {
			t.Fatalf("RemoveKey accepted key file mode %04o: %v", badMode, err)
		}
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Bad lock file permissions.
	lockPath := filepath.Join(keyDir, KeyLockFileName)
	if err := os.Chmod(lockPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SignAppJWT(ctx, 5, keyDir, time.Now()); !errors.Is(err, ErrUnsafeKeyStore) {
		t.Fatalf("accepted lock file mode 0644: %v", err)
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlink key file rejected on sign, replace, remove, and enroll.
	decoy := filepath.Join(secrets, "decoy.pem")
	if err := os.WriteFile(decoy, pem1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := SignAppJWT(ctx, 5, keyDir, time.Now()); !errors.Is(err, ErrUnsafeKeyStore) {
		t.Fatalf("SignAppJWT followed key symlink: %v", err)
	}
	if _, err := EnrollKey(ctx, keyDir, pem1); !errors.Is(err, ErrUnsafeKeyStore) {
		t.Fatalf("EnrollKey ignored key symlink: %v", err)
	}
	if _, err := RemoveKey(ctx, keyDir); !errors.Is(err, ErrUnsafeKeyStore) {
		t.Fatalf("RemoveKey removed key symlink: %v", err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := EnrollKey(ctx, keyDir, pem1); err != nil {
		t.Fatal(err)
	}

	// Symlink lock file rejected.
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, lockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := SignAppJWT(ctx, 5, keyDir, time.Now()); !errors.Is(err, ErrUnsafeKeyStore) {
		t.Fatalf("SignAppJWT followed lock symlink: %v", err)
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}

	// Wrong UID / GID ownership rejected.
	wrongUID := secretstore.OwnerID{UID: uint32(os.Geteuid()) + 1, GID: uint32(os.Getegid())}
	if _, err := signAppJWT(ctx, 5, keyDir, time.Now(), &secretstore.Hooks{Owner: &wrongUID}); !errors.Is(err, ErrUnsafeKeyStore) {
		t.Fatalf("accepted mismatched UID: %v", err)
	}
	wrongGID := secretstore.OwnerID{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()) + 1}
	if _, err := signAppJWT(ctx, 5, keyDir, time.Now(), &secretstore.Hooks{Owner: &wrongGID}); !errors.Is(err, ErrUnsafeKeyStore) {
		t.Fatalf("accepted mismatched GID: %v", err)
	}
}

func TestKeyStoreRejectsDarwinExtendedACLs(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS extended ACL verification runs on darwin")
	}
	secrets := evalTempSecretsDir(t)
	keyDir := filepath.Join(secrets, "github-app")
	ctx := t.Context()
	_, pem1, _ := generateTestRSAKey(t, 2048)

	if _, err := EnrollKey(ctx, keyDir, pem1); err != nil {
		t.Fatal(err)
	}
	addACL := func(path string) {
		t.Helper()
		if out, err := exec.Command("/bin/chmod", "+a", "everyone deny delete", path).CombinedOutput(); err != nil {
			t.Fatalf("chmod +a %s: %v %s", path, err, out)
		}
	}
	clearACL := func(path string) {
		t.Helper()
		if out, err := exec.Command("/bin/chmod", "-N", path).CombinedOutput(); err != nil {
			t.Fatalf("chmod -N %s: %v %s", path, err, out)
		}
	}

	keyPath := filepath.Join(keyDir, KeyFileName)
	lockPath := filepath.Join(keyDir, KeyLockFileName)

	for _, tc := range []struct {
		name string
		path string
	}{
		{"parent secrets dir", secrets},
		{"key dir", keyDir},
		{"lock file", lockPath},
		{"key file", keyPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addACL(tc.path)
			defer clearACL(tc.path)
			if _, err := SignAppJWT(ctx, 5, keyDir, time.Now()); !errors.Is(err, ErrUnsafeKeyStore) {
				t.Fatalf("SignAppJWT accepted ACL on %s: %v", tc.name, err)
			}
			if _, err := ReplaceKey(ctx, keyDir, pem1); !errors.Is(err, ErrUnsafeKeyStore) {
				t.Fatalf("ReplaceKey accepted ACL on %s: %v", tc.name, err)
			}
			if _, err := RemoveKey(ctx, keyDir); !errors.Is(err, ErrUnsafeKeyStore) {
				t.Fatalf("RemoveKey accepted ACL on %s: %v", tc.name, err)
			}
		})
	}

	// Clean signing works again once all ACLs are removed.
	if _, err := SignAppJWT(ctx, 5, keyDir, time.Now()); err != nil {
		t.Fatalf("SignAppJWT after clearing ACLs: %v", err)
	}
}

func TestKeyStoreInterruptedWritesAndTempCleanup(t *testing.T) {
	secrets := evalTempSecretsDir(t)
	keyDir := filepath.Join(secrets, "github-app")
	ctx := t.Context()
	key1, pem1, _ := generateTestRSAKey(t, 2048)
	key2, pem2, _ := generateTestRSAKey(t, 2048)

	if _, err := EnrollKey(ctx, keyDir, pem1); err != nil {
		t.Fatal(err)
	}

	// Interrupted write before temp creation leaves key1 untouched.
	writeErr := errors.New("simulated before-write failure")
	if _, err := replaceKey(ctx, keyDir, pem2, &secretstore.Hooks{
		BeforeWrite: func(int, []byte) error { return writeErr },
	}); !errors.Is(err, writeErr) {
		t.Fatalf("BeforeWrite hook: got %v, want %v", err, writeErr)
	}
	jwt, err := SignAppJWT(ctx, 5, keyDir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verifyTestJWT(t, jwt, &key1.PublicKey, "5")

	// Interrupted write right before atomic rename cleans temp file and preserves key1.
	var stagedTmp string
	renameErr := errors.New("simulated before-rename crash")
	if _, err := replaceKey(ctx, keyDir, pem2, &secretstore.Hooks{
		BeforeRename: func(_ int, tmpPath string, _ []byte) error {
			stagedTmp = tmpPath
			return renameErr
		},
	}); !errors.Is(err, renameErr) {
		t.Fatalf("BeforeRename hook: got %v, want %v", err, renameErr)
	}
	if stagedTmp == "" {
		t.Fatal("expected staged temp path")
	}
	if _, err := os.Lstat(stagedTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed replace left temp file %s: %v", stagedTmp, err)
	}
	jwt, err = SignAppJWT(ctx, 5, keyDir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verifyTestJWT(t, jwt, &key1.PublicKey, "5")

	// Orphan temp file from a hard crash (SIGKILL) is cleaned up on next open.
	orphan := filepath.Join(keyDir, KeyTempPrefix+"deadbeef.tmp")
	if err := os.WriteFile(orphan, []byte("partial-key-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SignAppJWT(ctx, 5, keyDir, time.Now()); err != nil {
		t.Fatalf("SignAppJWT with orphan temp file: %v", err)
	}
	if _, err := os.Lstat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan temp file was not cleaned up: %v", err)
	}

	// Subsequent clean replace succeeds.
	if _, err := ReplaceKey(ctx, keyDir, pem2); err != nil {
		t.Fatal(err)
	}
	jwt, err = SignAppJWT(ctx, 5, keyDir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verifyTestJWT(t, jwt, &key2.PublicKey, "5")
}

func TestKeyStoreConcurrentAccessAndCrossProcessFlock(t *testing.T) {
	if os.Getenv("BASECAMP_TEST_HOLD_APPKEY_LOCK") == "1" {
		s, err := secretstore.Open(t.Context(), os.Getenv("BASECAMP_TEST_APPKEY_DIR"), keyStoreOptions(false, nil))
		if err != nil {
			t.Fatalf("child open lock: %v", err)
		}
		defer s.Close()
		if err := os.WriteFile(os.Getenv("BASECAMP_TEST_APPKEY_READY"), []byte("locked\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
		return
	}

	secrets := evalTempSecretsDir(t)
	keyDir := filepath.Join(secrets, "github-app")
	ctx := t.Context()
	key1, pem1, _ := generateTestRSAKey(t, 2048)
	key2, pem2, _ := generateTestRSAKey(t, 2048)

	if _, err := EnrollKey(ctx, keyDir, pem1); err != nil {
		t.Fatal(err)
	}

	// 1. In-process concurrent signers and replacers never observe torn keys.
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				tok, err := SignAppJWT(ctx, 5, keyDir, time.Now())
				if err != nil {
					errCh <- err
					return
				}
				parts := strings.Split(tok, ".")
				if len(parts) != 3 {
					errCh <- errors.New("malformed JWT")
					return
				}
				sig, err := base64.RawURLEncoding.DecodeString(parts[2])
				if err != nil {
					errCh <- err
					return
				}
				sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
				ok1 := rsa.VerifyPKCS1v15(&key1.PublicKey, crypto.SHA256, sum[:], sig) == nil
				ok2 := rsa.VerifyPKCS1v15(&key2.PublicKey, crypto.SHA256, sum[:], sig) == nil
				if !ok1 && !ok2 {
					errCh <- errors.New("JWT verified against neither key1 nor key2")
					return
				}
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				pemBytes := pem1
				if (id+j)%2 == 1 {
					pemBytes = pem2
				}
				if _, err := ReplaceKey(ctx, keyDir, pemBytes); err != nil {
					errCh <- err
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent signing/replacement error: %v", err)
	}

	// 2. Cross-process OS flock serialization.
	readyFile := filepath.Join(secrets, "lock-ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestKeyStoreConcurrentAccessAndCrossProcessFlock$")
	cmd.Env = append(os.Environ(),
		"BASECAMP_TEST_HOLD_APPKEY_LOCK=1",
		"BASECAMP_TEST_APPKEY_DIR="+keyDir,
		"BASECAMP_TEST_APPKEY_READY="+readyFile,
	)
	var childOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &childOut, &childOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("start flock child: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatalf("child did not acquire flock in time: %s", childOut.String())
		}
		time.Sleep(15 * time.Millisecond)
	}

	shortCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	_, lockErr := SignAppJWT(shortCtx, 5, keyDir, time.Now())
	cancel()
	if !errors.Is(lockErr, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded while child holds flock, got: %v", lockErr)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("flock child failed: %v\n%s", err, childOut.String())
	}

	// Succeeds immediately once child releases flock.
	if _, err := SignAppJWT(ctx, 5, keyDir, time.Now()); err != nil {
		t.Fatalf("SignAppJWT after child released flock: %v", err)
	}
}
