package publish

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/grounded042/basecamp/internal/execution"

	cf "github.com/tmc/apple/corefoundation"
	"github.com/tmc/apple/security"
)

var keychainInteraction sync.Mutex

func signWithKeychain(path string, digest [sha256.Size]byte) (signature []byte, err error) {
	err = withKeychainKey(path, "", func(key security.SecKeyRef) error {
		signature, err = signKeychainDigest(key, digest)
		return err
	})
	if err != nil {
		signature = nil
	}
	return signature, err
}

func withKeychainKey(path, label string, use func(security.SecKeyRef) error) (err error) {
	if strings.IndexByte(path, 0) >= 0 {
		return errors.New("invalid Keychain path")
	}
	// Keep the Keychain interaction setting disabled throughout signing.
	keychainInteraction.Lock()
	defer keychainInteraction.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var wasAllowed bool
	if status := security.SecKeychainGetUserInteractionAllowed(&wasAllowed); status != 0 {
		return fmt.Errorf("could not read Keychain interaction setting: %w", execution.OSStatus(status))
	}
	if status := security.SecKeychainSetUserInteractionAllowed(false); status != 0 {
		return fmt.Errorf("could not disable Keychain interaction: %w", execution.OSStatus(status))
	}
	defer func() {
		if status := security.SecKeychainSetUserInteractionAllowed(wasAllowed); status != 0 {
			err = errors.Join(err, fmt.Errorf("could not restore Keychain interaction setting: %w", execution.OSStatus(status)))
		}
	}()

	var chain security.SecKeychainRef
	if status := security.SecKeychainOpen(path, &chain); status != 0 {
		return fmt.Errorf("could not open the selected Keychain: %w", execution.OSStatus(status))
	}
	defer cf.CFRelease(cfRef(chain))
	query, err := privateKeyQuery(chain, label)
	if err != nil {
		return err
	}
	defer cf.CFRelease(cfRef(query))

	var matches cf.CFTypeRef
	if status := security.SecItemCopyMatching(query, &matches); status != 0 {
		return fmt.Errorf("could not find the App key in the selected Keychain: %w", execution.OSStatus(status))
	}
	if matches == nil {
		return errors.New("no Keychain match returned for the App key")
	}
	defer cf.CFRelease(matches)
	keys := cf.CFArrayRef(uintptr(matches))
	if cf.CFGetTypeID(matches) != cf.CFArrayGetTypeID() || cf.CFArrayGetCount(keys) != 1 {
		return errors.New("expected exactly one RSA private key in the selected Keychain")
	}
	ref := cf.CFArrayGetValueAtIndex(keys, 0)
	if ref == nil || cf.CFGetTypeID(ref) != security.SecKeyGetTypeID() {
		return errors.New("Keychain returned an invalid App key reference")
	}
	return use(security.SecKeyRef(uintptr(ref)))
}

func privateKeyQuery(chain security.SecKeychainRef, label string) (cf.CFDictionaryRef, error) {
	search := cf.CFArrayCreate(0, unsafe.Pointer(&chain), 1, &cf.KCFTypeArrayCallBacks)
	if search == 0 {
		return 0, errors.New("could not create the dedicated Keychain search list")
	}
	defer cf.CFRelease(cfRef(search))
	names := []string{
		security.KSecClass, security.KSecAttrKeyType, security.KSecAttrKeyClass,
		security.KSecMatchLimit, security.KSecMatchSearchList, security.KSecReturnRef,
	}
	if label != "" {
		names = append(names, security.KSecAttrLabel)
	}
	keys, values := make([]cf.CFTypeRef, len(names)), make([]cf.CFTypeRef, len(names))
	for i, name := range names {
		keys[i] = cfString(name)
		if keys[i] == nil {
			return 0, errors.New("could not load a Keychain query attribute")
		}
		defer cf.CFRelease(keys[i])
	}
	for i, value := range [...]string{
		security.KSecClassKey, security.KSecAttrKeyTypeRSA,
		security.KSecAttrKeyClassPrivate, security.KSecMatchLimitAll,
	} {
		values[i] = cfString(value)
		if values[i] == nil {
			return 0, errors.New("could not load a Keychain query value")
		}
		defer cf.CFRelease(values[i])
	}
	values[4], values[5] = cfRef(search), cfRef(cf.KCFBooleanTrue)
	if label != "" {
		values[6] = cfString(label)
		if values[6] == nil {
			return 0, errors.New("could not load the Keychain item label")
		}
		defer cf.CFRelease(values[6])
	}
	if values[5] == nil {
		return 0, errors.New("could not load the Keychain return-reference value")
	}
	query := cf.CFDictionaryCreate(0, unsafe.Pointer(&keys[0]), unsafe.Pointer(&values[0]), len(keys),
		&cf.KCFTypeDictionaryKeyCallBacks, &cf.KCFTypeDictionaryValueCallBacks)
	if query == 0 {
		return 0, errors.New("could not create the Keychain query")
	}
	return query, nil
}

func signKeychainDigest(key security.SecKeyRef, digest [sha256.Size]byte) ([]byte, error) {
	size := security.SecKeyGetBlockSize(key)
	attrs := security.SecKeyCopyAttributes(key)
	extractable := cfString(security.KSecAttrIsExtractable)
	if attrs != 0 {
		defer cf.CFRelease(cfRef(attrs))
	}
	if extractable != nil {
		defer cf.CFRelease(extractable)
	}
	if size < 256 || size > 1024 || attrs == 0 || extractable == nil || cf.KCFBooleanFalse == 0 ||
		cf.CFDictionaryGetValue(attrs, extractable) != cfRef(cf.KCFBooleanFalse) {
		return nil, errors.New("expected a non-exportable RSA App key of at least 2048 bits")
	}
	algorithm := security.KSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256
	if algorithm == 0 {
		return nil, errors.New("could not load the Keychain RSA SHA-256 algorithm")
	}
	input := cf.CFDataCreate(0, digest[:], len(digest))
	if input == 0 {
		return nil, errors.New("could not prepare the RSA SHA-256 signing request")
	}
	defer cf.CFRelease(cfRef(input))
	var signError cf.CFErrorRef
	signed := security.SecKeyCreateSignature(key, algorithm, input, &signError)
	if signed != 0 {
		defer cf.CFRelease(cfRef(signed))
	}
	if signError != 0 {
		defer cf.CFRelease(cfRef(signError))
		return nil, fmt.Errorf("Keychain refused signing, check that it is unlocked and grants this binary access: %w", execution.OSStatus(cf.CFErrorGetCode(signError)))
	}
	if signed == 0 || cf.CFDataGetLength(signed) != int(size) {
		return nil, errors.New("Keychain returned an invalid RSA signature")
	}
	signature := make([]byte, int(size))
	cf.CFDataGetBytes(signed, cf.CFRange{Length: len(signature)}, signature)
	return signature, nil
}

func cfString(value string) cf.CFTypeRef {
	if value == "" {
		return nil
	}
	return cfRef(cf.CFStringCreateWithCString(0, value, uint32(cf.KCFStringEncodingUTF8)))
}

// The bindings represent some native references as uintptr and others as
// pointers. Preserve the value of the Core Foundation handle in either form.
func cfRef[T ~uintptr](handle T) cf.CFTypeRef {
	return *(*cf.CFTypeRef)(unsafe.Pointer(&handle))
}
