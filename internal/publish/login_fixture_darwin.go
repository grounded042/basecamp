//go:build keychainfixture

package publish

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/grounded042/basecamp/internal/execution"
	cf "github.com/tmc/apple/corefoundation"
	"github.com/tmc/apple/security"
)

func ProbeLoginFixture(path, label string, checkExport bool) error {
	return withKeychainKey(path, label, func(key security.SecKeyRef) error {
		var challenge [32]byte
		rand.Read(challenge[:])
		digest := sha256.Sum256(challenge[:])
		signature, err := signKeychainDigest(key, digest)
		if err != nil {
			return err
		}
		pub := security.SecKeyCopyPublicKey(key)
		if pub == 0 {
			return errors.New("synthetic public key unavailable")
		}
		defer cf.CFRelease(cfRef(pub))
		payload := cf.CFDataCreate(0, digest[:], len(digest))
		signed := cf.CFDataCreate(0, signature, len(signature))
		if payload != 0 {
			defer cf.CFRelease(cfRef(payload))
		}
		if signed != 0 {
			defer cf.CFRelease(cfRef(signed))
		}
		if payload == 0 || signed == 0 {
			return errors.New("could not allocate synthetic verification input")
		}
		var verifyError cf.CFErrorRef
		verified := security.SecKeyVerifySignature(pub, security.KSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256,
			payload, signed, &verifyError)
		if verifyError != 0 {
			cf.CFRelease(cfRef(verifyError))
		}
		if !verified {
			return errors.New("synthetic RSA signature did not verify")
		}
		if !checkExport {
			return nil
		}
		var exportError cf.CFErrorRef
		raw := security.SecKeyCopyExternalRepresentation(key, &exportError)
		if raw != 0 {
			cf.CFRelease(cfRef(raw))
		}
		if exportError != 0 {
			defer cf.CFRelease(cfRef(exportError))
		}
		if raw != 0 || exportError == 0 {
			return errors.New("synthetic private key export was not demonstrably refused")
		}
		fmt.Printf("PASS private key export refused (%s)\n", execution.OSStatus(cf.CFErrorGetCode(exportError)))
		return nil
	})
}
