package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// kernelSigner emulates an authoritative Chio kernel that issues capability
// tokens for testing. Tests instantiate a kernelSigner per scenario.
type kernelSigner struct {
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
	issuerHex  string
}

func newKernelSigner(t *testing.T) kernelSigner {
	t.Helper()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate kernel signer key: %v", err)
	}

	return kernelSigner{
		publicKey:  publicKey,
		privateKey: privateKey,
		issuerHex:  hex.EncodeToString(publicKey),
	}
}

// signedTokenWith builds and signs a capability token with the given scope and
// validity window. Any optional parameter binding can be supplied through
// the binding argument.
func signedTokenWith(
	t *testing.T,
	signer kernelSigner,
	scope CapabilityScope,
	issuedAt, expiresAt time.Time,
	binding *ParameterBinding,
) string {
	t.Helper()

	body := map[string]any{
		"schema":     capabilitySchema,
		"id":         "cap-webhook-test",
		"issuer":     signer.issuerHex,
		"subject":    signer.issuerHex,
		"scope":      scope,
		"issued_at":  issuedAt.Unix(),
		"expires_at": expiresAt.Unix(),
	}
	if binding != nil {
		body["parameter_binding"] = binding
	}

	canonical, err := canonicalJSON(body)
	if err != nil {
		t.Fatalf("failed to canonicalize token: %v", err)
	}

	body["signature"] = hex.EncodeToString(ed25519.Sign(signer.privateKey, signingWrapper(capabilitySchema, canonical)))

	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("failed to marshal token: %v", err)
	}
	return string(encoded)
}

// signedToolToken builds a tool-scoped capability with a fresh validity window
// and no parameter binding.
func signedToolToken(t *testing.T, signer kernelSigner, tool string, ops ...string) string {
	t.Helper()
	now := time.Now().UTC()
	return signedTokenWith(t,
		signer,
		CapabilityScope{
			Grants: []ToolGrant{
				{ServerID: "*", ToolName: tool, Operations: ops},
			},
		},
		now.Add(-1*time.Minute),
		now.Add(1*time.Hour),
		nil,
	)
}

// trustingConfig returns a verifier config that trusts the given signer and
// requires the given scopes.
func trustingConfig(t *testing.T, signer kernelSigner, scopes ...string) VerifierConfig {
	t.Helper()
	config, err := NewVerifierConfig([]string{signer.issuerHex}, scopes)
	if err != nil {
		t.Fatalf("failed to build verifier config: %v", err)
	}
	return config
}

// buildPodReview returns an AdmissionReview wire payload for a pod with the
// given annotations and admission context.
func buildPodReview(t *testing.T, annotations map[string]string, operation, namespace string) []byte {
	t.Helper()

	pod := PodSpec{
		APIVersion: "v1",
		Kind:       "Pod",
		Metadata: Metadata{
			Name:        "test-pod",
			Namespace:   namespace,
			Annotations: annotations,
		},
	}
	pod.Spec.Containers = []Container{{Name: "app", Image: "myapp:latest"}}

	podBytes, err := json.Marshal(pod)
	if err != nil {
		t.Fatalf("failed to marshal pod: %v", err)
	}

	review := AdmissionReview{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Request: AdmissionRequest{
			UID:       "test-uid-001",
			Kind:      GroupKind{Group: "", Version: "v1", Kind: "Pod"},
			Resource:  GroupKind{Group: "", Version: "v1", Resource: "pods"},
			Namespace: namespace,
			Name:      "test-pod",
			Operation: operation,
			Object:    RawObject{Raw: podBytes},
		},
	}
	reviewBytes, err := json.Marshal(review)
	if err != nil {
		t.Fatalf("failed to marshal review: %v", err)
	}
	return reviewBytes
}

func decodeResponse(t *testing.T, rec *httptest.ResponseRecorder) AdmissionReview {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var review AdmissionReview
	if err := json.NewDecoder(rec.Body).Decode(&review); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if review.Response == nil {
		t.Fatal("expected response in admission review")
	}
	return review
}

// TestAdmissionFailsClosedWithoutCapability covers the case where a pod has no
// capability annotation at all. The webhook must deny.
func TestAdmissionFailsClosedWithoutCapability(t *testing.T) {
	signer := newKernelSigner(t)
	server := NewServer(trustingConfig(t, signer, "tool:*:db:invoke"), nil)

	body := buildPodReview(t, map[string]string{}, "CREATE", "default")
	req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.HandleValidate(rec, req)
	review := decodeResponse(t, rec)

	if review.Response.Allowed {
		t.Fatal("expected admission to be denied when capability is missing")
	}
	if !strings.Contains(review.Response.Result.Message, "missing capability token") {
		t.Fatalf("expected missing-capability denial, got %q", review.Response.Result.Message)
	}
	if review.Response.UID != "test-uid-001" {
		t.Fatalf("expected UID to be echoed, got %q", review.Response.UID)
	}
}

// TestAdmissionFailsClosedWithUnsignedCapability covers a token whose
// signature does not verify. The webhook must deny.
func TestAdmissionFailsClosedWithUnsignedCapability(t *testing.T) {
	signer := newKernelSigner(t)
	server := NewServer(trustingConfig(t, signer, "tool:*:db:invoke"), nil)

	// Build a token with a real shape but a tampered signature.
	token := signedToolToken(t, signer, "db", "invoke")
	var parsed map[string]any
	if err := json.Unmarshal([]byte(token), &parsed); err != nil {
		t.Fatalf("failed to parse token: %v", err)
	}
	parsed["signature"] = strings.Repeat("0", ed25519.SignatureSize*2)
	tampered, err := json.Marshal(parsed)
	if err != nil {
		t.Fatalf("failed to marshal tampered token: %v", err)
	}

	body := buildPodReview(t,
		map[string]string{AnnotationCapabilityToken: string(tampered)},
		"CREATE",
		"default",
	)
	req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.HandleValidate(rec, req)
	review := decodeResponse(t, rec)

	if review.Response.Allowed {
		t.Fatal("expected admission to be denied for tampered signature")
	}
	if !strings.Contains(review.Response.Result.Message, "signature verification failed") {
		t.Fatalf("expected signature-failure denial, got %q", review.Response.Result.Message)
	}
}

// TestAdmissionFailsClosedWithUntrustedSigner covers a token signed by a
// well-formed but untrusted key. The webhook must deny.
func TestAdmissionFailsClosedWithUntrustedSigner(t *testing.T) {
	trusted := newKernelSigner(t)
	untrusted := newKernelSigner(t)

	server := NewServer(trustingConfig(t, trusted, "tool:*:db:invoke"), nil)

	token := signedToolToken(t, untrusted, "db", "invoke")
	body := buildPodReview(t,
		map[string]string{AnnotationCapabilityToken: token},
		"CREATE",
		"default",
	)
	req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.HandleValidate(rec, req)
	review := decodeResponse(t, rec)

	if review.Response.Allowed {
		t.Fatal("expected admission to be denied for untrusted signer")
	}
	if !strings.Contains(review.Response.Result.Message, "trusted kernel key set") {
		t.Fatalf("expected untrusted-signer denial, got %q", review.Response.Result.Message)
	}
}

// TestAdmissionAdmitsWithVerifiedCapability is the happy path: signature
// verifies, signer is trusted, parameter binding matches, scopes cover the
// requirement. The webhook must allow.
func TestAdmissionAdmitsWithVerifiedCapability(t *testing.T) {
	signer := newKernelSigner(t)
	server := NewServer(trustingConfig(t, signer, "tool:*:db:invoke"), nil)

	now := time.Now().UTC()
	token := signedTokenWith(t,
		signer,
		CapabilityScope{
			Grants: []ToolGrant{
				{ServerID: "*", ToolName: "db", Operations: []string{"invoke"}},
			},
		},
		now.Add(-1*time.Minute),
		now.Add(1*time.Hour),
		&ParameterBinding{
			Operations: []string{"CREATE"},
			Namespaces: []string{"default"},
			Resources:  []string{"pods"},
		},
	)

	body := buildPodReview(t,
		map[string]string{AnnotationCapabilityToken: token},
		"CREATE",
		"default",
	)
	req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.HandleValidate(rec, req)
	review := decodeResponse(t, rec)

	if !review.Response.Allowed {
		t.Fatalf("expected admission to be allowed, got denial %q", review.Response.Result.Message)
	}
}

// signedRawToken signs the canonical form of signed, then emits emitted with
// that signature attached.
func signedRawToken(t *testing.T, signer kernelSigner, signed, emitted map[string]any) string {
	t.Helper()
	canonical, err := canonicalJSON(signed)
	if err != nil {
		t.Fatalf("failed to canonicalize token: %v", err)
	}
	out := make(map[string]any, len(emitted)+1)
	for key, value := range emitted {
		out[key] = value
	}
	out["signature"] = hex.EncodeToString(ed25519.Sign(signer.privateKey, signingWrapper(capabilitySchema, canonical)))
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("failed to marshal token: %v", err)
	}
	return string(encoded)
}

func schemaLessTokenBody(signer kernelSigner) map[string]any {
	now := time.Now().UTC()
	return map[string]any{
		"id":      "cap-webhook-schema",
		"issuer":  signer.issuerHex,
		"subject": signer.issuerHex,
		"scope": CapabilityScope{
			Grants: []ToolGrant{{ServerID: "*", ToolName: "db", Operations: []string{"invoke"}}},
		},
		"issued_at":  now.Add(-1 * time.Minute).Unix(),
		"expires_at": now.Add(1 * time.Hour).Unix(),
	}
}

func withSchema(body map[string]any, schema string) map[string]any {
	out := make(map[string]any, len(body)+1)
	for key, value := range body {
		out[key] = value
	}
	out["schema"] = schema
	return out
}

func TestVerifyCapabilityRefusesSignatureWithoutSchema(t *testing.T) {
	signer := newKernelSigner(t)
	body := schemaLessTokenBody(signer)
	raw := signedRawToken(t, signer, body, withSchema(body, capabilitySchema))

	err := VerifyCapability(raw, AdmissionContext{}, trustingConfig(t, signer, "tool:*:db:invoke"), time.Now().UTC())
	if err == nil || !strings.Contains(err.Error(), "capability signature verification failed") {
		t.Fatalf("expected signature refusal, got %v", err)
	}
}

func TestVerifyCapabilityRejectsTokenWithoutSchema(t *testing.T) {
	signer := newKernelSigner(t)
	body := schemaLessTokenBody(signer)
	raw := signedRawToken(t, signer, withSchema(body, capabilitySchema), body)

	err := VerifyCapability(raw, AdmissionContext{}, trustingConfig(t, signer, "tool:*:db:invoke"), time.Now().UTC())
	if err == nil || !strings.Contains(err.Error(), `schema must be "chio.capability.v1"`) {
		t.Fatalf("expected schema refusal, got %v", err)
	}
}

func TestVerifyCapabilityRejectsUnknownSchema(t *testing.T) {
	signer := newKernelSigner(t)
	body := withSchema(schemaLessTokenBody(signer), "chio.capability.v0")
	raw := signedRawToken(t, signer, body, body)

	err := VerifyCapability(raw, AdmissionContext{}, trustingConfig(t, signer, "tool:*:db:invoke"), time.Now().UTC())
	if err == nil || !strings.Contains(err.Error(), `schema must be "chio.capability.v1"`) {
		t.Fatalf("expected schema refusal, got %v", err)
	}
}

// TestAdmissionFailsClosedWhenTrustedKeysMissing ensures that an empty trust
// set is not silently treated as permissive.
func TestAdmissionFailsClosedWhenTrustedKeysMissing(t *testing.T) {
	signer := newKernelSigner(t)
	emptyConfig := VerifierConfig{
		TrustedKernelKeys: map[string]struct{}{},
		RequiredScopes:    []string{"tool:*:db:invoke"},
	}
	server := NewServer(emptyConfig, nil)

	token := signedToolToken(t, signer, "db", "invoke")
	body := buildPodReview(t,
		map[string]string{AnnotationCapabilityToken: token},
		"CREATE",
		"default",
	)
	req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.HandleValidate(rec, req)
	review := decodeResponse(t, rec)

	if review.Response.Allowed {
		t.Fatal("expected admission to be denied with empty trust set")
	}
	if !strings.Contains(review.Response.Result.Message, "no trusted kernel keys") {
		t.Fatalf("expected empty-trust-set denial, got %q", review.Response.Result.Message)
	}
}

// TestAdmissionFailsClosedWithExpiredCapability verifies that expired tokens
// are denied even when the signature and signer are valid.
func TestAdmissionFailsClosedWithExpiredCapability(t *testing.T) {
	signer := newKernelSigner(t)
	server := NewServer(trustingConfig(t, signer, "tool:*:db:invoke"), nil)

	now := time.Now().UTC()
	token := signedTokenWith(t,
		signer,
		CapabilityScope{
			Grants: []ToolGrant{
				{ServerID: "*", ToolName: "db", Operations: []string{"invoke"}},
			},
		},
		now.Add(-2*time.Hour),
		now.Add(-1*time.Hour),
		nil,
	)

	body := buildPodReview(t,
		map[string]string{AnnotationCapabilityToken: token},
		"CREATE",
		"default",
	)
	req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.HandleValidate(rec, req)
	review := decodeResponse(t, rec)

	if review.Response.Allowed {
		t.Fatal("expected admission to be denied for expired capability")
	}
	if !strings.Contains(review.Response.Result.Message, "expired") {
		t.Fatalf("expected expired-token denial, got %q", review.Response.Result.Message)
	}
}

// TestAdmissionFailsClosedWhenBindingMismatches ensures parameter bindings are
// enforced: a token bound to namespace "system" must not authorize admission
// into namespace "default".
func TestAdmissionFailsClosedWhenBindingMismatches(t *testing.T) {
	signer := newKernelSigner(t)
	server := NewServer(trustingConfig(t, signer, "tool:*:db:invoke"), nil)

	now := time.Now().UTC()
	token := signedTokenWith(t,
		signer,
		CapabilityScope{
			Grants: []ToolGrant{
				{ServerID: "*", ToolName: "db", Operations: []string{"invoke"}},
			},
		},
		now.Add(-1*time.Minute),
		now.Add(1*time.Hour),
		&ParameterBinding{
			Namespaces: []string{"system"},
		},
	)

	body := buildPodReview(t,
		map[string]string{AnnotationCapabilityToken: token},
		"CREATE",
		"default",
	)
	req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.HandleValidate(rec, req)
	review := decodeResponse(t, rec)

	if review.Response.Allowed {
		t.Fatal("expected admission to be denied for namespace binding mismatch")
	}
	if !strings.Contains(review.Response.Result.Message, "namespace") {
		t.Fatalf("expected binding-mismatch denial, got %q", review.Response.Result.Message)
	}
}

// TestAdmissionRejectsPodSuppliedRequiredScopes guards against scope policy
// being controlled by the workload itself.
func TestAdmissionRejectsPodSuppliedRequiredScopes(t *testing.T) {
	signer := newKernelSigner(t)
	server := NewServer(trustingConfig(t, signer, "tool:*:db:invoke"), nil)

	token := signedToolToken(t, signer, "db", "invoke")
	body := buildPodReview(t,
		map[string]string{
			AnnotationCapabilityToken: token,
			AnnotationRequiredScopes:  "tool:*:db:invoke",
		},
		"CREATE",
		"default",
	)
	req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.HandleValidate(rec, req)
	review := decodeResponse(t, rec)

	if review.Response.Allowed {
		t.Fatal("expected pod-supplied scope override to be rejected")
	}
	if !strings.Contains(review.Response.Result.Message, EnvRequiredScopes) {
		t.Fatalf("expected denial to reference webhook config env, got %q", review.Response.Result.Message)
	}
}

// TestAdmissionRejectsSelfAssertedExemption guards against exemption being
// declared by the workload.
func TestAdmissionRejectsSelfAssertedExemption(t *testing.T) {
	signer := newKernelSigner(t)
	server := NewServer(trustingConfig(t, signer, "tool:*:db:invoke"), nil)

	body := buildPodReview(t,
		map[string]string{AnnotationExempt: "true"},
		"CREATE",
		"default",
	)
	req := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.HandleValidate(rec, req)
	review := decodeResponse(t, rec)

	if review.Response.Allowed {
		t.Fatal("expected self-asserted exemption to be denied")
	}
	if !strings.Contains(review.Response.Result.Message, "exemptions") {
		t.Fatalf("expected exemption denial, got %q", review.Response.Result.Message)
	}
}

// TestMutateDeniesWhenValidationFails ensures the mutating webhook does not
// silently permit pods that the validating webhook would reject.
func TestMutateDeniesWhenValidationFails(t *testing.T) {
	signer := newKernelSigner(t)
	server := NewServer(trustingConfig(t, signer, "tool:*:db:invoke"), nil)

	body := buildPodReview(t, map[string]string{}, "CREATE", "default")
	req := httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.HandleMutate(rec, req)
	review := decodeResponse(t, rec)

	if review.Response.Allowed {
		t.Fatal("expected mutation to be denied without a verified capability")
	}
}

// TestHealthz verifies the readiness endpoint.
func TestHealthz(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handleHealthz(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

// TestLoadVerifierConfigFromEnvRejectsEmptyTrust ensures the config loader
// requires explicit trusted keys.
func TestLoadVerifierConfigFromEnvRejectsEmptyTrust(t *testing.T) {
	t.Setenv(EnvTrustedKernelKeys, "")
	t.Setenv(EnvRequiredScopes, "tool:*:db:invoke")

	if _, err := LoadVerifierConfigFromEnv(); err == nil {
		t.Fatal("expected loader to reject empty trusted-key configuration")
	}
}

// TestLoadVerifierConfigFromEnvRejectsEmptyScopes ensures the config loader
// requires explicit required scopes.
func TestLoadVerifierConfigFromEnvRejectsEmptyScopes(t *testing.T) {
	signer := newKernelSigner(t)
	t.Setenv(EnvTrustedKernelKeys, signer.issuerHex)
	t.Setenv(EnvRequiredScopes, "")

	if _, err := LoadVerifierConfigFromEnv(); err == nil {
		t.Fatal("expected loader to reject empty required-scopes configuration")
	}
}

// TestLoadVerifierConfigFromEnvAcceptsValid covers the success path of the
// config loader.
func TestLoadVerifierConfigFromEnvAcceptsValid(t *testing.T) {
	signer := newKernelSigner(t)
	t.Setenv(EnvTrustedKernelKeys, signer.issuerHex)
	t.Setenv(EnvRequiredScopes, "tool:*:db:invoke")

	config, err := LoadVerifierConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(config.TrustedKernelKeys) != 1 {
		t.Fatalf("expected 1 trusted key, got %d", len(config.TrustedKernelKeys))
	}
	if len(config.RequiredScopes) != 1 {
		t.Fatalf("expected 1 required scope, got %d", len(config.RequiredScopes))
	}
}

func TestParseRequiredScopeRejectsAliasesAndShorthand(t *testing.T) {
	for _, raw := range []string{
		"db:invoke",
		"db:read",
		"tool:*:db:call",
		"tool:*:db:exec",
		"tool:*:db:execute",
		"tool:*:db:watch",
		"tool:*:db:result",
		"tool:*:db:write",
		"tool:*:db:Invoke",
	} {
		if _, err := parseRequiredScope(raw); err == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}
	for _, raw := range []string{
		"tool:*:db:invoke",
		"tool:srv:db:read_result",
		"resource:logs:read",
		"prompt:summarize:get",
	} {
		if _, err := parseRequiredScope(raw); err != nil {
			t.Fatalf("expected %q to parse: %v", raw, err)
		}
	}
}

func TestVerifyCapabilityRefusesAlgorithmMember(t *testing.T) {
	signer := newKernelSigner(t)
	body := withSchema(schemaLessTokenBody(signer), capabilitySchema)
	body["algorithm"] = "ed25519"
	raw := signedRawToken(t, signer, body, body)

	err := VerifyCapability(raw, AdmissionContext{}, trustingConfig(t, signer, "tool:*:db:invoke"), time.Now().UTC())
	if err == nil || err.Error() != `webhook denies admission: malformed capability token: unknown member "algorithm"` {
		t.Fatalf("expected algorithm member refusal, got %v", err)
	}
}

func rootAnchorFixture() map[string]any {
	return map[string]any{
		"kind":               "oidc_jwt",
		"context_digest":     "sha256:" + strings.Repeat("a", 64),
		"root_policy_digest": "sha256:" + strings.Repeat("b", 64),
		"anchored_at":        1700000000,
		"assertion_exp":      1700000600,
	}
}

func TestVerifyCapabilityAdmitsSignedRootAnchor(t *testing.T) {
	signer := newKernelSigner(t)
	body := withSchema(schemaLessTokenBody(signer), capabilitySchema)
	body["root_anchor"] = rootAnchorFixture()
	raw := signedRawToken(t, signer, body, body)

	err := VerifyCapability(raw, AdmissionContext{}, trustingConfig(t, signer, "tool:*:db:invoke"), time.Now().UTC())
	if err != nil {
		t.Fatalf("expected the anchored token to verify, got %v", err)
	}
}

func TestVerifyCapabilityRefusesSignedRootAnchorPadding(t *testing.T) {
	signer := newKernelSigner(t)
	anchor := rootAnchorFixture()
	anchor["padding"] = "x"
	body := withSchema(schemaLessTokenBody(signer), capabilitySchema)
	body["root_anchor"] = anchor
	raw := signedRawToken(t, signer, body, body)

	err := VerifyCapability(raw, AdmissionContext{}, trustingConfig(t, signer, "tool:*:db:invoke"), time.Now().UTC())
	if err == nil || err.Error() != `webhook denies admission: malformed capability token: root_anchor has unknown member "padding"` {
		t.Fatalf("expected root_anchor padding refusal, got %v", err)
	}
}

func TestVerifyCapabilityRefusesNullRootAnchor(t *testing.T) {
	signer := newKernelSigner(t)
	body := withSchema(schemaLessTokenBody(signer), capabilitySchema)
	emitted := withSchema(schemaLessTokenBody(signer), capabilitySchema)
	emitted["root_anchor"] = nil
	raw := signedRawToken(t, signer, body, emitted)

	err := VerifyCapability(raw, AdmissionContext{}, trustingConfig(t, signer, "tool:*:db:invoke"), time.Now().UTC())
	if err == nil || err.Error() != `webhook denies admission: malformed capability token: root_anchor must be a JSON object` {
		t.Fatalf("expected null root_anchor refusal, got %v", err)
	}
}

func TestVerifyCapabilityRefusesRepeatedMembers(t *testing.T) {
	signer := newKernelSigner(t)
	body := withSchema(schemaLessTokenBody(signer), capabilitySchema)
	body["root_anchor"] = rootAnchorFixture()
	raw := signedRawToken(t, signer, body, body)
	cases := []struct {
		from, to, key string
	}{
		{`"root_anchor":{`, `"root_anchor":{"kind":"oidc_jwt",`, "kind"},
		{`{`, `{"root_anchor":null,`, "root_anchor"},
	}
	for _, testCase := range cases {
		repeated := strings.Replace(raw, testCase.from, testCase.to, 1)
		if repeated == raw {
			t.Fatalf("%s did not apply", testCase.from)
		}
		err := VerifyCapability(repeated, AdmissionContext{}, trustingConfig(t, signer, "tool:*:db:invoke"), time.Now().UTC())
		want := "webhook denies admission: malformed capability token: input contains duplicate object key: " + testCase.key
		if err == nil || err.Error() != want {
			t.Fatalf("expected %q, got %v", want, err)
		}
	}
}

func TestVerifyCapabilityRefusesSignedUnknownAnchorKind(t *testing.T) {
	signer := newKernelSigner(t)
	anchor := rootAnchorFixture()
	anchor["kind"] = "spiffe"
	body := withSchema(schemaLessTokenBody(signer), capabilitySchema)
	body["root_anchor"] = anchor
	raw := signedRawToken(t, signer, body, body)

	err := VerifyCapability(raw, AdmissionContext{}, trustingConfig(t, signer, "tool:*:db:invoke"), time.Now().UTC())
	if err == nil || err.Error() != `webhook denies admission: malformed capability token: root_anchor kind is not a known anchor kind` {
		t.Fatalf("expected unknown anchor kind refusal, got %v", err)
	}
}

func TestVerifyCapabilityRefusesRawBodySignature(t *testing.T) {
	signer := newKernelSigner(t)
	body := withSchema(schemaLessTokenBody(signer), capabilitySchema)
	canonical, err := canonicalJSON(body)
	if err != nil {
		t.Fatalf("failed to canonicalize token: %v", err)
	}
	body["signature"] = hex.EncodeToString(ed25519.Sign(signer.privateKey, canonical))
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("failed to marshal token: %v", err)
	}

	err = VerifyCapability(string(encoded), AdmissionContext{}, trustingConfig(t, signer, "tool:*:db:invoke"), time.Now().UTC())
	if err == nil || err.Error() != "webhook denies admission: capability signature verification failed" {
		t.Fatalf("expected raw body signature refusal, got %v", err)
	}
}

// TestWebhookTLSConfigIsTLS13Only pins the listener to TLS 1.3 with Go's
// default cipher suites and curve preferences (which keep the
// X25519MLKEM768 hybrid key exchange on).
func TestWebhookTLSConfigIsTLS13Only(t *testing.T) {
	cfg := webhookTLSConfig()
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected MinVersion TLS 1.3, got %#x", cfg.MinVersion)
	}
	if cfg.CipherSuites != nil {
		t.Fatalf("expected nil CipherSuites, got %v", cfg.CipherSuites)
	}
	if cfg.CurvePreferences != nil {
		t.Fatalf("expected nil CurvePreferences, got %v", cfg.CurvePreferences)
	}
}

// startWebhookTLSServer starts the webhook routes on a loopback httptest
// server that uses webhookTLSConfig. The server is closed when the test ends.
func startWebhookTLSServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	NewServer(VerifierConfig{}, nil).Routes(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = webhookTLSConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// TestTLS12ClientIsRefused checks that a client limited to TLS 1.2 cannot
// complete a handshake with the webhook listener.
func TestTLS12ClientIsRefused(t *testing.T) {
	srv := startWebhookTLSServer(t)

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected the TLS 1.2 handshake to fail")
	}
}

// TestTLS13ClientIsServed checks that a default Go client reaches /healthz
// over TLS 1.3 and negotiates the X25519MLKEM768 hybrid key exchange.
func TestTLS13ClientIsServed(t *testing.T) {
	srv := startWebhookTLSServer(t)

	resp, err := srv.Client().Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if resp.TLS == nil {
		t.Fatal("expected a TLS connection state")
	}
	if resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %#x", resp.TLS.Version)
	}
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768 key exchange, got %v", resp.TLS.CurveID)
	}
}

// TestRunServerRefusesWithoutCertificate checks that RunServer refuses to
// start unless both TLS_CERT_FILE and TLS_KEY_FILE are set. The TLS check
// runs before config loading and before any listener is created; the verifier
// config variables are cleared so that a regression which got past the check
// would fail on config loading rather than open a listener.
func TestRunServerRefusesWithoutCertificate(t *testing.T) {
	cases := []struct {
		name string
		cert string
		key  string
	}{
		{name: "both unset", cert: "", key: ""},
		{name: "cert only", cert: "/nonexistent/tls.crt", key: ""},
		{name: "key only", cert: "", key: "/nonexistent/tls.key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TLS_CERT_FILE", tc.cert)
			t.Setenv("TLS_KEY_FILE", tc.key)
			t.Setenv(EnvTrustedKernelKeys, "")
			t.Setenv(EnvRequiredScopes, "")

			err := RunServer()
			if err == nil {
				t.Fatal("expected RunServer to refuse without a certificate and key")
			}
			if !errors.Is(err, errWebhookTLSUnconfigured) {
				t.Fatalf("expected errWebhookTLSUnconfigured, got %v", err)
			}
			if !strings.HasPrefix(err.Error(), "webhook_tls_unconfigured") {
				t.Fatalf("expected webhook_tls_unconfigured prefix, got %q", err.Error())
			}
		})
	}
}
