package invariants_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/backbay-labs/chio/sdks/go/chio-go/invariants"
)

const vectorRoot = "../../../../tests/bindings/vectors"

type canonicalVectors struct {
	Cases []struct {
		CanonicalJSON string `json:"canonical_json"`
		ID            string `json:"id"`
		InputJSON     string `json:"input_json"`
	} `json:"cases"`
}

type hashingVectors struct {
	Cases []struct {
		ID        string `json:"id"`
		InputUTF8 string `json:"input_utf8"`
		SHA256Hex string `json:"sha256_hex"`
	} `json:"cases"`
}

// trustVectors is a corpus's verifier policy: key-table entries [key id, pk1.] and role pins
// [role, key id].
type trustVectors struct {
	Keys [][2]string `json:"keys"`
	Pins [][2]string `json:"pins"`
}

func (vectors trustVectors) policy(t *testing.T) *invariants.TrustedKeys {
	t.Helper()
	trusted, err := invariants.NewTrustedKeys(vectors.Keys, vectors.Pins)
	if err != nil {
		t.Fatalf("NewTrustedKeys returned error: %v", err)
	}
	return trusted
}

// expectedOutcome is a corpus expectation: the evidence object, or the refusal code.
type expectedOutcome struct {
	Evidence map[string]any `json:"evidence"`
	Error    string         `json:"error"`
}

func assertOutcome(t *testing.T, evidence any, err error, expected expectedOutcome) {
	t.Helper()
	if expected.Error != "" {
		var invariantError *invariants.InvariantError
		if !errors.As(err, &invariantError) || invariantError.Code != expected.Error {
			t.Fatalf("expected refusal %q, got %v (evidence %#v)", expected.Error, err, evidence)
		}
		return
	}
	if err != nil {
		t.Fatalf("expected evidence, got %v", err)
	}
	encoded, marshalErr := json.Marshal(evidence)
	if marshalErr != nil {
		t.Fatalf("marshal evidence: %v", marshalErr)
	}
	var actual map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.UseNumber()
	if decodeErr := decoder.Decode(&actual); decodeErr != nil {
		t.Fatalf("decode evidence: %v", decodeErr)
	}
	if !reflect.DeepEqual(actual, expected.Evidence) {
		t.Fatalf("evidence %#v, want %#v", actual, expected.Evidence)
	}
}

type signingVectors struct {
	JSONCases []struct {
		SchemaID       string `json:"schema_id"`
		Role           string `json:"role"`
		CanonicalJSON  string `json:"canonical_json"`
		ExpectedVerify bool   `json:"expected_verify"`
		ID             string `json:"id"`
		InputJSON      string `json:"input_json"`
		KeyID          string `json:"key_id"`
		PublicKey      string `json:"public_key"`
		Signature      string `json:"signature"`
	} `json:"json_cases"`
	SigningKeySeedHex string       `json:"signing_key_seed_hex"`
	Trust             trustVectors `json:"trust"`
}

type receiptVectors struct {
	Cases []struct {
		Expected                 expectedOutcome `json:"expected"`
		ID                       string          `json:"id"`
		Receipt                  map[string]any  `json:"receipt"`
		ReceiptBodyCanonicalJSON string          `json:"receipt_body_canonical_json"`
	} `json:"cases"`
	SigningKeySeedHex string       `json:"signing_key_seed_hex"`
	Trust             trustVectors `json:"trust"`
}

type capabilityVectors struct {
	Cases []struct {
		Capability                     map[string]any  `json:"capability"`
		CapabilitySigningBodyCanonical string          `json:"capability_signing_body_canonical_json"`
		Expected                       expectedOutcome `json:"expected"`
		ID                             string          `json:"id"`
		VerifyAt                       uint64          `json:"verify_at"`
	} `json:"cases"`
	Trust trustVectors `json:"trust"`
}

// noMaxDelegationDepth is the unbounded depth policy the Rust corpus generator uses.
const noMaxDelegationDepth = ^uint32(0)

func TestCanonicalVectors(t *testing.T) {
	var vectors canonicalVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "canonical", "v1.json"), &vectors)
	for _, testCase := range vectors.Cases {
		t.Run(testCase.ID, func(t *testing.T) {
			rendered, err := invariants.CanonicalizeJSONString(testCase.InputJSON)
			if err != nil {
				t.Fatalf("CanonicalizeJSONString returned error: %v", err)
			}
			if rendered != testCase.CanonicalJSON {
				t.Fatalf("unexpected canonical json: %s", rendered)
			}
		})
	}
}

func TestCanonicalStringsPassDELAndC1ControlsThrough(t *testing.T) {
	const controls = "\u007f\u009f"

	value, err := invariants.CanonicalizeJSON(controls)
	if err != nil {
		t.Fatalf("CanonicalizeJSON value returned error: %v", err)
	}
	if value != `"`+controls+`"` {
		t.Fatalf("unexpected canonical string value: %s", value)
	}

	object, err := invariants.CanonicalizeJSON(map[string]any{controls: controls})
	if err != nil {
		t.Fatalf("CanonicalizeJSON object returned error: %v", err)
	}
	if object != `{"`+controls+`":"`+controls+`"}` {
		t.Fatalf("unexpected canonical string key/value: %s", object)
	}
}

func TestHashingVectors(t *testing.T) {
	var vectors hashingVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "hashing", "v1.json"), &vectors)
	for _, testCase := range vectors.Cases {
		t.Run(testCase.ID, func(t *testing.T) {
			rendered := invariants.SHA256HexUTF8(testCase.InputUTF8)
			if rendered != testCase.SHA256Hex {
				t.Fatalf("unexpected sha256: %s", rendered)
			}
		})
	}
}

func TestSigningVectors(t *testing.T) {
	var vectors signingVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "signing", "v1.json"), &vectors)
	seed := seedFromHex(t, vectors.SigningKeySeedHex)
	signer := invariants.NewSigningKeyFromSeed(seed)
	for _, testCase := range vectors.JSONCases {
		t.Run(testCase.ID, func(t *testing.T) {
			rendered, err := invariants.CanonicalizeJSONString(testCase.InputJSON)
			if err != nil {
				t.Fatalf("CanonicalizeJSONString returned error: %v", err)
			}
			if rendered != testCase.CanonicalJSON {
				t.Fatalf("unexpected canonical json: %s", rendered)
			}
			key, err := invariants.ParsePublicKey(testCase.PublicKey)
			if err != nil || key.ID().Hex() != testCase.KeyID {
				t.Fatalf("public key or key id differs: %v", err)
			}
			err = invariants.VerifyWrappedJSON(testCase.SchemaID, testCase.InputJSON, key, testCase.Signature)
			if (err == nil) != testCase.ExpectedVerify {
				t.Fatalf("unexpected wrapped verification result: %v", err)
			}
			if !testCase.ExpectedVerify {
				return
			}
			signed, err := invariants.SignWrappedJSONDeterministic(testCase.SchemaID, testCase.InputJSON, signer)
			if err != nil {
				t.Fatalf("SignWrappedJSONDeterministic returned error: %v", err)
			}
			if signed.CanonicalJSON != testCase.CanonicalJSON || signed.KeyID != testCase.KeyID || signed.Signature != testCase.Signature {
				t.Fatalf("deterministic signing differs from the Rust KAT signer: %#v", signed)
			}
		})
	}
}

func TestUnregisteredSchemaIDIsRefused(t *testing.T) {
	var seed [invariants.SeedLen]byte
	seed[0] = 1
	key := invariants.NewSigningKeyFromSeed(&seed)
	_, err := invariants.SignWrappedJSON("chio.unregistered-fixture.v1", `{"a":1}`, key)
	assertInvariantError(t, err, "unregistered_schema_id", "unregistered signed-artifact schema id: chio.unregistered-fixture.v1")
	signed, err := invariants.SignWrappedJSON(invariants.ReceiptSchema, `{"a":1}`, key)
	if err != nil {
		t.Fatalf("SignWrappedJSON returned error: %v", err)
	}
	err = invariants.VerifyWrappedJSON("chio.unregistered-fixture.v1", `{"a":1}`, key.PublicKey(), signed.Signature)
	assertInvariantError(t, err, "unregistered_schema_id", "unregistered signed-artifact schema id: chio.unregistered-fixture.v1")
	err = invariants.VerifyWrappedJSON(invariants.CapabilitySchema, `{"a":1}`, key.PublicKey(), signed.Signature)
	assertInvariantError(t, err, "signature_rejected", "signature rejected")
}

func TestCapabilityWithAlgorithmOrRootAnchorMemberIsRefused(t *testing.T) {
	var vectors capabilityVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "capability", "v1.json"), &vectors)
	for _, member := range []string{"algorithm", "root_anchor"} {
		capability := cloneMap(t, vectors.Cases[0].Capability)
		capability[member] = "x"
		encoded, err := json.Marshal(capability)
		if err != nil {
			t.Fatalf("marshal capability: %v", err)
		}
		_, err = invariants.ParseCapabilityJSON(string(encoded))
		assertInvariantError(t, err, "json", "capability has unknown member "+member)
	}
}

func TestCapabilityRefusesDuplicateMembers(t *testing.T) {
	var vectors capabilityVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "capability", "v1.json"), &vectors)
	encoded, err := json.Marshal(vectors.Cases[0].Capability)
	if err != nil {
		t.Fatalf("marshal capability: %v", err)
	}
	input := strings.Replace(string(encoded), `{`, `{"id":"cap-duplicate",`, 1)
	_, err = invariants.ParseCapabilityJSON(input)
	assertInvariantError(t, err, "json", "input contains duplicate object key: id")
}

func assertInvariantError(t *testing.T, err error, code string, message string) {
	t.Helper()
	var invariantError *invariants.InvariantError
	if !errors.As(err, &invariantError) || invariantError.Code != code || invariantError.Message != message {
		t.Fatalf("expected %s error %q, got %v", code, message, err)
	}
}

func TestReceiptVectors(t *testing.T) {
	var vectors receiptVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "receipt", "v1.json"), &vectors)
	trust := vectors.Trust.policy(t)
	for _, testCase := range vectors.Cases {
		t.Run(testCase.ID, func(t *testing.T) {
			renderedBody, err := invariants.ReceiptSigningBodyCanonicalJSON(testCase.Receipt)
			if err != nil {
				t.Fatalf("ReceiptSigningBodyCanonicalJSON returned error: %v", err)
			}
			if renderedBody != testCase.ReceiptBodyCanonicalJSON {
				t.Fatalf("unexpected receipt signing body: %s", renderedBody)
			}
			verification, err := invariants.VerifyReceipt(testCase.Receipt, trust)
			assertOutcome(t, verification, err, testCase.Expected)
		})
	}
}

func allowReceipt(t *testing.T, vectors receiptVectors) map[string]any {
	t.Helper()
	for _, testCase := range vectors.Cases {
		if testCase.ID == "allow_receipt" {
			return cloneMap(t, testCase.Receipt)
		}
	}
	t.Fatalf("allow_receipt vector not found")
	return nil
}

func TestReceiptVerificationNeedsAPinnedSigner(t *testing.T) {
	var vectors receiptVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "receipt", "v1.json"), &vectors)
	receipt := allowReceipt(t, vectors)
	var seed [invariants.SeedLen]byte
	seed[0] = 42
	other := invariants.NewSigningKeyFromSeed(&seed).PublicKey()
	untrusted, err := invariants.NewTrustedKeys(
		[][2]string{{other.ID().Hex(), other.Text()}},
		[][2]string{{invariants.RoleReceipt, other.ID().Hex()}},
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = invariants.VerifyReceipt(receipt, untrusted)
	assertInvariantError(t, err, "unresolved_signer", "signer is not pinned for role receipt")
	wrongRole, err := invariants.NewTrustedKeys(vectors.Trust.Keys, [][2]string{{invariants.RoleCapability, vectors.Trust.Pins[0][1]}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = invariants.VerifyReceipt(receipt, wrongRole)
	assertInvariantError(t, err, "unresolved_signer", "signer is not pinned for role receipt")
}

func TestTrustPolicyRefusesMalformedTables(t *testing.T) {
	var vectors receiptVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "receipt", "v1.json"), &vectors)
	entry := vectors.Trust.Keys[0]
	cases := []struct {
		keys [][2]string
		pins [][2]string
		code string
	}{
		{[][2]string{entry}, nil, "invalid_key_id"},
		{[][2]string{entry, entry}, vectors.Trust.Pins, "invalid_key_id"},
		{[][2]string{{strings.Repeat("0", 64), entry[1]}}, vectors.Trust.Pins, "invalid_key_id"},
		{nil, vectors.Trust.Pins, "unresolved_signer"},
		{[][2]string{entry}, [][2]string{vectors.Trust.Pins[0], {invariants.RoleCapability, entry[0]}}, "invalid_key_id"},
	}
	for index, testCase := range cases {
		_, err := invariants.NewTrustedKeys(testCase.keys, testCase.pins)
		var invariantError *invariants.InvariantError
		if !errors.As(err, &invariantError) || invariantError.Code != testCase.code {
			t.Fatalf("case %d: expected %s, got %v", index, testCase.code, err)
		}
	}
}

func TestReceiptSemanticsIgnoreLegacyMetadataPayloads(t *testing.T) {
	var vectors receiptVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "receipt", "v1.json"), &vectors)
	receipt := allowReceipt(t, vectors)
	receipt["metadata"] = map[string]any{
		"receipt_semantics": map[string]any{
			"receiptKind":   "trace_observation",
			"boundaryClass": "detect_only",
		},
	}
	_, err := invariants.VerifyReceipt(receipt, vectors.Trust.policy(t))
	assertInvariantError(t, err, "signature_rejected", "signature rejected")
}

func TestReceiptFailsWhenContentAddressedIDMismatches(t *testing.T) {
	var vectors receiptVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "receipt", "v1.json"), &vectors)
	receipt := allowReceipt(t, vectors)
	receipt["id"] = strings.Repeat("0", 64)
	body, err := invariants.ReceiptSigningBodyCanonicalJSON(receipt)
	if err != nil {
		t.Fatalf("ReceiptSigningBodyCanonicalJSON returned error: %v", err)
	}
	signer := invariants.NewSigningKeyFromSeed(seedFromHex(t, vectors.SigningKeySeedHex))
	signed, err := invariants.SignWrappedJSON(invariants.ReceiptSchema, body, signer)
	if err != nil {
		t.Fatalf("SignWrappedJSON returned error: %v", err)
	}
	receipt["signature"] = signed.Signature
	_, err = invariants.VerifyReceipt(receipt, vectors.Trust.policy(t))
	assertInvariantError(t, err, "signature_verification_failed", "receipt parameter hash or id does not match its body")
}

func TestCapabilityVectors(t *testing.T) {
	var vectors capabilityVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "capability", "v1.json"), &vectors)
	trust := vectors.Trust.policy(t)
	for _, testCase := range vectors.Cases {
		t.Run(testCase.ID, func(t *testing.T) {
			renderedBody, err := invariants.CapabilitySigningBodyCanonicalJSON(testCase.Capability)
			if err != nil {
				t.Fatalf("CapabilitySigningBodyCanonicalJSON returned error: %v", err)
			}
			if renderedBody != testCase.CapabilitySigningBodyCanonical {
				t.Fatalf("unexpected capability signing body: %s", renderedBody)
			}
			verification, err := invariants.VerifyCapability(testCase.Capability, trust, testCase.VerifyAt, noMaxDelegationDepth)
			assertOutcome(t, verification, err, testCase.Expected)
		})
	}
}

func cloneMap(t *testing.T, input map[string]any) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("failed to marshal clone input: %v", err)
	}
	var output map[string]any
	if err := json.Unmarshal(encoded, &output); err != nil {
		t.Fatalf("failed to unmarshal clone output: %v", err)
	}
	return output
}

func loadVectorFile(t *testing.T, path string, target any) {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("failed to open %s: %v", path, err)
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		t.Fatalf("failed to decode %s: %v", path, err)
	}
}

func TestCapabilityWithoutV1SchemaIsRefused(t *testing.T) {
	for _, payload := range []string{`{"id":"cap"}`, `{"id":"cap","schema":"chio.capability.v2"}`} {
		if _, err := invariants.ParseCapabilityJSON(payload); err == nil || !strings.Contains(err.Error(), `capability schema must be "chio.capability.v1"`) {
			t.Fatalf("expected schema refusal for %s, got %v", payload, err)
		}
	}
	if _, err := invariants.CapabilitySigningBodyCanonicalJSON(map[string]any{"id": "cap"}); err == nil {
		t.Fatalf("expected signing body refusal without schema")
	}
}

func paddedReceipt(t *testing.T, receipt map[string]any, pointer string) map[string]any {
	t.Helper()
	switch pointer {
	case "/actor_chain/0":
		receipt["actor_chain"] = []any{map[string]any{"actor_id": "agent-1", "pad": float64(0)}}
		return receipt
	}
	var target any = receipt
	for _, part := range strings.Split(pointer, "/")[1:] {
		switch node := target.(type) {
		case map[string]any:
			target = node[part]
		case []any:
			target = node[0]
		}
	}
	object, ok := target.(map[string]any)
	if !ok {
		t.Fatalf("pointer %q does not name an object", pointer)
	}
	object["pad"] = float64(0)
	return receipt
}

func assertReceiptMemberRefused(t *testing.T, receipt map[string]any, member string) {
	t.Helper()
	_, err := invariants.VerifyReceipt(receipt, nil)
	invariantErr, ok := err.(*invariants.InvariantError)
	if !ok {
		t.Fatalf("%s: expected InvariantError, got %v", member, err)
	}
	if invariantErr.Code != "receipt" || invariantErr.Message != "unknown receipt member: "+member {
		t.Fatalf("%s: unexpected refusal %#v", member, invariantErr)
	}
}

func TestEveryReceiptRecordRefusesAnUnknownMember(t *testing.T) {
	var vectors receiptVectors
	loadVectorFile(t, filepath.Join(vectorRoot, "receipt", "v1.json"), &vectors)
	byID := map[string]map[string]any{}
	for _, testCase := range vectors.Cases {
		byID[testCase.ID] = testCase.Receipt
	}
	for _, padding := range []struct{ caseID, pointer string }{
		{"allow_receipt", ""},
		{"allow_receipt", "/action"},
		{"allow_receipt", "/decision"},
		{"deny_receipt", "/decision"},
		{"allow_receipt", "/evidence/0"},
		{"allow_receipt", "/actor_chain/0"},
	} {
		source, ok := byID[padding.caseID]
		if !ok {
			t.Fatalf("%s vector not found", padding.caseID)
		}
		receipt := paddedReceipt(t, cloneMap(t, source), padding.pointer)
		assertReceiptMemberRefused(t, receipt, padding.pointer+"/pad")
	}
	allow := cloneMap(t, byID["allow_receipt"])
	allow["schema"] = "chio.receipt.v1"
	assertReceiptMemberRefused(t, allow, "/schema")
}

func TestProtocolPrimitivesUnknownFieldReceiptIsRefused(t *testing.T) {
	var corpus struct {
		Cases []struct {
			Name     string         `json:"name"`
			Valid    bool           `json:"valid"`
			Instance map[string]any `json:"instance"`
		} `json:"cases"`
	}
	loadVectorFile(t, "../../../../tests/bindings/fixtures/protocol-primitives-v1.json", &corpus)
	for _, testCase := range corpus.Cases {
		if testCase.Name != "receipt-unknown-field" {
			continue
		}
		if testCase.Valid {
			t.Fatalf("receipt-unknown-field must be an invalid case")
		}
		if _, prePQ := testCase.Instance["kernel_key"]; prePQ {
			// Same rule as WAVE8_PENDING in chio-binding-helpers: this corpus is still
			// in the pre-PQ wire form until wave 8 regenerates it.
			t.Skip("protocol-primitives corpus is pre-PQ until wave 8 regenerates it")
		}
		assertReceiptMemberRefused(t, testCase.Instance, "/unsigned_extension")
		return
	}
	t.Fatalf("receipt-unknown-field case not found")
}
