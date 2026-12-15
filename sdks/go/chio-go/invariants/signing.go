package invariants

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// SigningWrapperPrefix opens every Chio signing wrapper; byte 23 is 0x00.
const SigningWrapperPrefix = "chio.signing-wrapper.v2\x00"

// SigningWrapperLen is the length of the signing wrapper in bytes: the prefix, SHA-512 of the
// schema id and SHA-512 of the canonical body.
const SigningWrapperLen = 152

// PublicKeyLen and SignatureLen are the ML-DSA-87 (FIPS 204) encoded sizes in bytes.
const (
	PublicKeyLen = mldsa87.PublicKeySize
	SignatureLen = mldsa87.SignatureSize
	SeedLen      = mldsa87.SeedSize
)

const (
	publicKeyLabel = "pk1."
	signatureLabel = "sig1."
	keyIDDomain    = "chio.key-id.v1\x00"
	publicKeyKind  = "pk1\x00"
)

var unpaddedBase64URL = base64.RawURLEncoding.Strict()

// KeyID is the 32-byte name of a public key: SHA-256 over the key-id domain tag, the signing
// key kind constant and the key bytes. Its text form is 64 lowercase hex characters.
type KeyID [32]byte

// Hex returns the 64 lowercase hex characters of the id.
func (id KeyID) Hex() string {
	return hex.EncodeToString(id[:])
}

// ParseKeyID accepts exactly 64 lowercase hex characters.
func ParseKeyID(text string) (KeyID, error) {
	var id KeyID
	if len(text) != 64 || strings.ToLower(text) != text {
		return id, newInvariantError("invalid_key_id", "key id must be 64 lowercase hex characters")
	}
	if _, err := hex.Decode(id[:], []byte(text)); err != nil {
		return id, newInvariantError("invalid_key_id", "key id must be 64 lowercase hex characters")
	}
	return id, nil
}

// PublicKey is an ML-DSA-87 public key with its key id.
type PublicKey struct {
	key *mldsa87.PublicKey
	raw [PublicKeyLen]byte
	id  KeyID
}

// ID returns the key id.
func (key PublicKey) ID() KeyID {
	return key.id
}

// Text returns the canonical pk1. text of the key.
func (key PublicKey) Text() string {
	return publicKeyLabel + unpaddedBase64URL.EncodeToString(key.raw[:])
}

func publicKeyFromRaw(raw [PublicKeyLen]byte) PublicKey {
	var key mldsa87.PublicKey
	key.Unpack(&raw)
	digest := sha256.New()
	digest.Write([]byte(keyIDDomain))
	digest.Write([]byte(publicKeyKind))
	digest.Write(raw[:])
	var id KeyID
	copy(id[:], digest.Sum(nil))
	return PublicKey{key: &key, raw: raw, id: id}
}

// ParsePublicKey accepts only canonical pk1. text: the exact length, the lowercase label,
// unpadded base64url and zero trailing bits.
func ParsePublicKey(text string) (PublicKey, error) {
	raw, err := decodeText(text, publicKeyLabel, PublicKeyLen, "invalid_public_key")
	if err != nil {
		return PublicKey{}, err
	}
	var fixed [PublicKeyLen]byte
	copy(fixed[:], raw)
	return publicKeyFromRaw(fixed), nil
}

// Signature is an ML-DSA-87 signature.
type Signature [SignatureLen]byte

// Text returns the canonical sig1. text of the signature.
func (signature Signature) Text() string {
	return signatureLabel + unpaddedBase64URL.EncodeToString(signature[:])
}

// ParseSignature accepts only canonical sig1. text, under the same rules as ParsePublicKey.
func ParseSignature(text string) (Signature, error) {
	var signature Signature
	raw, err := decodeText(text, signatureLabel, SignatureLen, "invalid_signature")
	if err != nil {
		return signature, err
	}
	copy(signature[:], raw)
	return signature, nil
}

func decodeText(text string, label string, size int, code string) ([]byte, error) {
	if len(text) != len(label)+unpaddedBase64URL.EncodedLen(size) {
		return nil, newInvariantError(code, "text has the wrong length")
	}
	if !strings.HasPrefix(text, label) {
		return nil, newInvariantError(code, "text must start with "+label)
	}
	raw, err := unpaddedBase64URL.DecodeString(text[len(label):])
	if err != nil || len(raw) != size {
		return nil, newInvariantError(code, "text is not canonical unpadded base64url")
	}
	return raw, nil
}

// IsValidPublicKey reports whether value is canonical pk1. text.
func IsValidPublicKey(value string) bool {
	_, err := ParsePublicKey(value)
	return err == nil
}

// IsValidSignature reports whether value is canonical sig1. text.
func IsValidSignature(value string) bool {
	_, err := ParseSignature(value)
	return err == nil
}

// IsValidKeyID reports whether value is a key id in its text form.
func IsValidKeyID(value string) bool {
	_, err := ParseKeyID(value)
	return err == nil
}

// IsRegisteredSchemaID reports whether the wrapper may sign or verify under schemaID.
func IsRegisteredSchemaID(schemaID string) bool {
	_, ok := knownSignedArtifactSchemas[schemaID]
	return ok
}

// SigningWrapper returns the 152 bytes a Chio signature covers for schemaID and canonicalJSON.
func SigningWrapper(schemaID string, canonicalJSON string) ([]byte, error) {
	if !IsRegisteredSchemaID(schemaID) {
		return nil, newInvariantError("unregistered_schema_id", "unregistered signed-artifact schema id: "+schemaID)
	}
	schemaDigest := sha512.Sum512([]byte(schemaID))
	bodyDigest := sha512.Sum512([]byte(canonicalJSON))
	wrapper := make([]byte, 0, SigningWrapperLen)
	wrapper = append(wrapper, SigningWrapperPrefix...)
	wrapper = append(wrapper, schemaDigest[:]...)
	wrapper = append(wrapper, bodyDigest[:]...)
	return wrapper, nil
}

// SigningKey is an ML-DSA-87 signing key expanded from a 32-byte seed (FIPS 204
// ML-DSA.KeyGen_internal).
type SigningKey struct {
	private *mldsa87.PrivateKey
	public  PublicKey
}

// NewSigningKeyFromSeed expands seed into a signing key.
func NewSigningKeyFromSeed(seed *[SeedLen]byte) SigningKey {
	public, private := mldsa87.NewKeyFromSeed(seed)
	var raw [PublicKeyLen]byte
	public.Pack(&raw)
	return SigningKey{private: private, public: publicKeyFromRaw(raw)}
}

// PublicKey returns the key's public half.
func (key SigningKey) PublicKey() PublicKey {
	return key.public
}

// signWrapper signs the wrapper with pure ML-DSA-87 and an empty context. Hedged signing
// draws fresh randomness and fails if none is available; it never falls back to the
// deterministic variant.
func (key SigningKey) signWrapper(wrapper []byte, hedged bool) (Signature, error) {
	var signature Signature
	if err := mldsa87.SignTo(key.private, wrapper, nil, hedged, signature[:]); err != nil {
		return signature, newInvariantError("signing_failed", "ML-DSA-87 signing failed")
	}
	return signature, nil
}

// WrappedSignature is an ML-DSA-87 signature over the signing wrapper of a canonical JSON
// body, with the key id of its signer.
type WrappedSignature struct {
	SchemaID      string
	CanonicalJSON string
	KeyID         string
	Signature     string
}

// SignWrappedJSON canonicalizes input and signs its wrapper under schemaID. Signing is
// hedged, so two signatures over the same input differ.
func SignWrappedJSON(schemaID string, input string, key SigningKey) (WrappedSignature, error) {
	return signWrappedJSON(schemaID, input, key, true)
}

func signWrappedJSON(schemaID string, input string, key SigningKey, hedged bool) (WrappedSignature, error) {
	canonicalJSON, err := CanonicalizeJSONString(input)
	if err != nil {
		return WrappedSignature{}, err
	}
	wrapper, err := SigningWrapper(schemaID, canonicalJSON)
	if err != nil {
		return WrappedSignature{}, err
	}
	signature, err := key.signWrapper(wrapper, hedged)
	if err != nil {
		return WrappedSignature{}, err
	}
	return WrappedSignature{
		SchemaID:      schemaID,
		CanonicalJSON: canonicalJSON,
		KeyID:         key.public.ID().Hex(),
		Signature:     signature.Text(),
	}, nil
}

// VerifyWrappedJSON verifies signature (sig1. text) over the wrapper of input under schemaID
// with the caller-pinned key. A key carried by the artifact is never a trust input.
func VerifyWrappedJSON(schemaID string, input string, pinned PublicKey, signature string) error {
	canonicalJSON, err := CanonicalizeJSONString(input)
	if err != nil {
		return err
	}
	return verifyWrappedCanonical(schemaID, canonicalJSON, pinned, signature)
}

func verifyWrappedCanonical(schemaID string, canonicalJSON string, pinned PublicKey, signature string) error {
	wrapper, err := SigningWrapper(schemaID, canonicalJSON)
	if err != nil {
		return err
	}
	parsed, err := ParseSignature(signature)
	if err != nil {
		return err
	}
	if pinned.key == nil {
		return newInvariantError("invalid_public_key", "no pinned public key")
	}
	if !mldsa87.Verify(pinned.key, wrapper, nil, parsed[:]) {
		return newInvariantError("signature_rejected", "signature rejected")
	}
	return nil
}

// wrappedSignatureValid maps a rejected signature to false and keeps every other refusal an error.
func wrappedSignatureValid(schemaID string, canonicalJSON string, pinned PublicKey, signature string) (bool, error) {
	err := verifyWrappedCanonical(schemaID, canonicalJSON, pinned, signature)
	if err == nil {
		return true, nil
	}
	var invariantError *InvariantError
	if errors.As(err, &invariantError) && invariantError.Code == "signature_rejected" {
		return false, nil
	}
	return false, err
}
