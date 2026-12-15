package invariants_test

import (
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/backbay-labs/chio/sdks/go/chio-go/invariants"
)

const parityVectors = "../../../../spec/vectors/signing/mldsa87-sdk.v1.json"

type parityFile struct {
	Algorithm               string `json:"algorithm"`
	SigningWrapperPrefixHex string `json:"signing_wrapper_prefix_hex"`
	Keys                    []struct {
		ID        string `json:"id"`
		SeedHex   string `json:"seed_hex"`
		PublicKey string `json:"public_key"`
		KeyID     string `json:"key_id"`
	} `json:"keys"`
	Wrappers []struct {
		ID            string `json:"id"`
		SchemaID      string `json:"schema_id"`
		InputJSON     string `json:"input_json"`
		CanonicalJSON string `json:"canonical_json"`
		WrapperHex    string `json:"wrapper_hex"`
	} `json:"wrappers"`
	DeterministicSignatures []struct {
		ID            string `json:"id"`
		SeedHex       string `json:"seed_hex"`
		SchemaID      string `json:"schema_id"`
		CanonicalJSON string `json:"canonical_json"`
		KeyID         string `json:"key_id"`
		Signature     string `json:"signature"`
	} `json:"deterministic_signatures"`
	VerifyCases []struct {
		ID             string `json:"id"`
		SchemaID       string `json:"schema_id"`
		CanonicalJSON  string `json:"canonical_json"`
		PublicKey      string `json:"public_key"`
		Signature      string `json:"signature"`
		ExpectedVerify bool   `json:"expected_verify"`
	} `json:"verify_cases"`
	TextCases []struct {
		ID    string `json:"id"`
		Kind  string `json:"kind"`
		Text  string `json:"text"`
		Valid bool   `json:"valid"`
	} `json:"text_cases"`
}

func loadParity(t *testing.T) parityFile {
	t.Helper()
	var vectors parityFile
	loadVectorFile(t, filepath.Clean(parityVectors), &vectors)
	if vectors.Algorithm != "ML-DSA-87" {
		t.Fatalf("unexpected algorithm %q", vectors.Algorithm)
	}
	return vectors
}

func seedFromHex(t *testing.T, value string) *[invariants.SeedLen]byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != invariants.SeedLen {
		t.Fatalf("bad seed %q", value)
	}
	var seed [invariants.SeedLen]byte
	copy(seed[:], raw)
	return &seed
}

func TestParityKeysFromSeed(t *testing.T) {
	for _, testCase := range loadParity(t).Keys {
		t.Run(testCase.ID, func(t *testing.T) {
			key := invariants.NewSigningKeyFromSeed(seedFromHex(t, testCase.SeedHex)).PublicKey()
			if key.Text() != testCase.PublicKey {
				t.Fatal("pk1. text differs from the Rust vector")
			}
			if key.ID().Hex() != testCase.KeyID {
				t.Fatalf("key id %s differs from %s", key.ID().Hex(), testCase.KeyID)
			}
			parsed, err := invariants.ParsePublicKey(testCase.PublicKey)
			if err != nil || parsed.ID() != key.ID() || parsed.Text() != testCase.PublicKey {
				t.Fatalf("pk1. text does not round-trip: %v", err)
			}
		})
	}
}

func TestParityWrappers(t *testing.T) {
	vectors := loadParity(t)
	if hex.EncodeToString([]byte(invariants.SigningWrapperPrefix)) != vectors.SigningWrapperPrefixHex {
		t.Fatal("wrapper prefix differs from the Rust vector")
	}
	for _, testCase := range vectors.Wrappers {
		t.Run(testCase.ID, func(t *testing.T) {
			canonical, err := invariants.CanonicalizeJSONString(testCase.InputJSON)
			if err != nil || canonical != testCase.CanonicalJSON {
				t.Fatalf("canonical body %q differs: %v", canonical, err)
			}
			wrapper, err := invariants.SigningWrapper(testCase.SchemaID, canonical)
			if err != nil {
				t.Fatal(err)
			}
			if len(wrapper) != invariants.SigningWrapperLen || hex.EncodeToString(wrapper) != testCase.WrapperHex {
				t.Fatal("wrapper bytes differ from the Rust vector")
			}
		})
	}
}

func TestParityDeterministicSignatures(t *testing.T) {
	for _, testCase := range loadParity(t).DeterministicSignatures {
		t.Run(testCase.ID, func(t *testing.T) {
			key := invariants.NewSigningKeyFromSeed(seedFromHex(t, testCase.SeedHex))
			signed, err := invariants.SignWrappedJSONDeterministic(testCase.SchemaID, testCase.CanonicalJSON, key)
			if err != nil {
				t.Fatal(err)
			}
			if signed.KeyID != testCase.KeyID || signed.CanonicalJSON != testCase.CanonicalJSON {
				t.Fatal("signer id or canonical body differs from the Rust vector")
			}
			if signed.Signature != testCase.Signature {
				t.Fatal("deterministic signature differs from the Rust KAT signer")
			}
		})
	}
}

func TestParityVerifyCases(t *testing.T) {
	for _, testCase := range loadParity(t).VerifyCases {
		t.Run(testCase.ID, func(t *testing.T) {
			key, err := invariants.ParsePublicKey(testCase.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			err = invariants.VerifyWrappedJSON(testCase.SchemaID, testCase.CanonicalJSON, key, testCase.Signature)
			if (err == nil) != testCase.ExpectedVerify {
				t.Fatalf("verify = %v, want %v", err, testCase.ExpectedVerify)
			}
		})
	}
}

func TestParityTextForms(t *testing.T) {
	for _, testCase := range loadParity(t).TextCases {
		t.Run(testCase.ID, func(t *testing.T) {
			var valid bool
			switch testCase.Kind {
			case "public_key":
				valid = invariants.IsValidPublicKey(testCase.Text)
			case "signature":
				valid = invariants.IsValidSignature(testCase.Text)
			case "key_id":
				valid = invariants.IsValidKeyID(testCase.Text)
			default:
				t.Fatalf("unknown text kind %q", testCase.Kind)
			}
			if valid != testCase.Valid {
				t.Fatalf("valid = %v, want %v", valid, testCase.Valid)
			}
		})
	}
}

// Production signing is hedged: two signatures over one input differ, and both verify.
func TestHedgedSignaturesDifferAndVerify(t *testing.T) {
	var seed [invariants.SeedLen]byte
	seed[0] = 9
	key := invariants.NewSigningKeyFromSeed(&seed)
	first, err := invariants.SignWrappedJSON("chio.receipt.v1", `{"z":1,"a":2}`, key)
	if err != nil {
		t.Fatal(err)
	}
	second, err := invariants.SignWrappedJSON("chio.receipt.v1", `{"z":1,"a":2}`, key)
	if err != nil {
		t.Fatal(err)
	}
	if first.Signature == second.Signature {
		t.Fatal("hedged signatures must differ")
	}
	for _, signed := range []invariants.WrappedSignature{first, second} {
		if err := invariants.VerifyWrappedJSON(signed.SchemaID, signed.CanonicalJSON, key.PublicKey(), signed.Signature); err != nil {
			t.Fatalf("hedged signature must verify: %v", err)
		}
	}
}
