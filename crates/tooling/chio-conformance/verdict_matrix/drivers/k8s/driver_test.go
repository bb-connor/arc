// k8s admission-webhook driver smoke tests.
//
// Cover the scenario-corpus loader, the verdict-tuple normalizer, the
// /chio/evaluate response decoder, the set-but-unreachable fail gate, the
// unsupported-without-sidecar path, and the evaluate credential. Live execution against a running Chio
// sidecar is covered by the operator-supplied CHIO_VERDICT_MATRIX_SIDECAR_URL
// integration path.

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testEvaluateToken = "test-sidecar-evaluate-token"

func TestDriverConstants(t *testing.T) {
	if driverName != "k8s-admission-webhook" {
		t.Fatalf("driverName = %q, want %q", driverName, "k8s-admission-webhook")
	}
	if matrixRole != "deployment-shape" {
		t.Fatalf("matrixRole = %q, want %q", matrixRole, "deployment-shape")
	}
	if underlyingDriver != "rust-kernel" {
		t.Fatalf("underlyingDriver = %q, want %q", underlyingDriver, "rust-kernel")
	}
}

func TestNormalizeSortsScopes(t *testing.T) {
	tuple := verdictTuple{
		Verdict:    "allow",
		ReasonCode: "urn:chio:error:none",
		ScopeSet:   []string{"tool:write", "tool:read"},
	}
	got := normalize(tuple)
	want := []string{"tool:read", "tool:write"}
	if len(got.ScopeSet) != len(want) {
		t.Fatalf("got len %d, want %d", len(got.ScopeSet), len(want))
	}
	for i, scope := range want {
		if got.ScopeSet[i] != scope {
			t.Fatalf("scope_set[%d] = %q, want %q", i, got.ScopeSet[i], scope)
		}
	}
}

func TestRunDriverReportsUnsupportedWithoutSidecar(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Skipf("not running inside the chio repository: %v", err)
	}
	scenarioRoot := root + "/crates/tooling/chio-conformance/verdict_matrix/scenarios"
	r, err := runDriver(scenarioRoot, "", "")
	if err != nil {
		t.Fatalf("runDriver failed: %v", err)
	}
	if r.Driver != driverName {
		t.Fatalf("driver = %q, want %q", r.Driver, driverName)
	}
	if r.Total == 0 {
		t.Fatal("expected scenarios to load from the corpus")
	}
	if r.Unsupported != r.Total {
		t.Fatalf("unsupported = %d, want %d", r.Unsupported, r.Total)
	}
	if r.Passed != 0 || r.Failed != 0 {
		t.Fatalf("expected 0 passed and 0 failed; got passed=%d failed=%d", r.Passed, r.Failed)
	}
	first := r.Outcomes[0]
	if first.Status != "unsupported" {
		t.Fatalf("first outcome status = %q, want %q", first.Status, "unsupported")
	}
	if !strings.Contains(first.Diagnostic, sidecarEnv) {
		t.Fatalf("diagnostic %q must name the sidecar env var", first.Diagnostic)
	}
}

func TestRunDriverRecordsFailWhenSidecarIsSetButUnreachable(t *testing.T) {
	// A sidecar URL pointing at a closed port must surface as fail, never a
	// silent skip: a set-but-broken sidecar cannot pass. Capability and
	// revocation scenarios stay unsupported because the relay cannot build a
	// signed CapabilityToken.
	root, err := repoRoot()
	if err != nil {
		t.Skipf("not running inside the chio repository: %v", err)
	}
	scenarioRoot := root + "/crates/tooling/chio-conformance/verdict_matrix/scenarios"
	scenarios, err := loadScenarios(scenarioRoot)
	if err != nil {
		t.Fatalf("loadScenarios failed: %v", err)
	}
	r, err := runDriver(scenarioRoot, "http://127.0.0.1:1", testEvaluateToken)
	if err != nil {
		t.Fatalf("runDriver failed: %v", err)
	}
	if r.Total == 0 || r.Total != len(scenarios) {
		t.Fatalf("total = %d, want %d loaded scenarios", r.Total, len(scenarios))
	}
	unsupported := 0
	for i, o := range r.Outcomes {
		category := scenarios[i].Category
		if category == "capability" || category == "revocation" {
			unsupported++
			if o.Status != "unsupported" {
				t.Fatalf("%s (%s) status = %q, want unsupported", o.ScenarioID, category, o.Status)
			}
			if !strings.Contains(o.Diagnostic, "signed CapabilityToken") {
				t.Fatalf("%s diagnostic %q must name the missing signed CapabilityToken", o.ScenarioID, o.Diagnostic)
			}
			continue
		}
		if o.Status != "fail" {
			t.Fatalf("%s (%s) status = %q, want fail", o.ScenarioID, category, o.Status)
		}
	}
	if r.Passed != 0 {
		t.Fatalf("passed = %d, want 0", r.Passed)
	}
	if r.Unsupported != unsupported {
		t.Fatalf("unsupported = %d, want %d", r.Unsupported, unsupported)
	}
	if r.Failed != r.Total-unsupported || r.Failed == 0 {
		t.Fatalf("failed = %d, want %d (> 0)", r.Failed, r.Total-unsupported)
	}
}

func TestTupleFromEvaluateResponseAllowWithMatrixMetadata(t *testing.T) {
	raw := []byte(`{"verdict":{"verdict":"allow"},"receipt":{"metadata":{"verdict_matrix":` +
		`{"reason_code":"urn:chio:error:none","scope_set":["tool:write","tool:read"]}}}}`)
	tuple, err := tupleFromEvaluateResponse(raw)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if tuple.Verdict != "allow" {
		t.Fatalf("verdict = %q, want allow", tuple.Verdict)
	}
	if tuple.ReasonCode != "urn:chio:error:none" {
		t.Fatalf("reason_code = %q, want urn:chio:error:none", tuple.ReasonCode)
	}
	want := []string{"tool:read", "tool:write"}
	if len(tuple.ScopeSet) != len(want) {
		t.Fatalf("scope_set len = %d, want %d", len(tuple.ScopeSet), len(want))
	}
	for i, scope := range want {
		if tuple.ScopeSet[i] != scope {
			t.Fatalf("scope_set[%d] = %q, want %q", i, tuple.ScopeSet[i], scope)
		}
	}
}

func TestTupleFromEvaluateResponseDenyFallsBackToReason(t *testing.T) {
	raw := []byte(`{"verdict":{"verdict":"deny","reason":"urn:chio:error:capability:revoked",` +
		`"guard":"capability"},"receipt":{"metadata":{}}}`)
	tuple, err := tupleFromEvaluateResponse(raw)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if tuple.Verdict != "deny" {
		t.Fatalf("verdict = %q, want deny", tuple.Verdict)
	}
	if tuple.ReasonCode != "urn:chio:error:capability:revoked" {
		t.Fatalf("reason_code = %q, want urn:chio:error:capability:revoked", tuple.ReasonCode)
	}
	if len(tuple.ScopeSet) != 0 {
		t.Fatalf("scope_set len = %d, want 0", len(tuple.ScopeSet))
	}
}

func TestScenarioToHTTPRequestSetsToolCallFieldsAndGetForRead(t *testing.T) {
	s := scenario{
		ID: "capability-subset-001-read-exact",
		Script: scenarioScript{
			Operation:        "tool.call",
			Tool:             "files.read",
			InputJSON:        "{}",
			CapabilityScopes: []string{"tool:read"},
		},
	}
	req := scenarioToHTTPRequest(s)
	if req["method"] != "GET" {
		t.Fatalf("method = %v, want GET", req["method"])
	}
	if req["tool_server"] != matrixServerID {
		t.Fatalf("tool_server = %v, want %q", req["tool_server"], matrixServerID)
	}
	if req["tool_name"] != "files.read" {
		t.Fatalf("tool_name = %v, want files.read", req["tool_name"])
	}
	if req["path"] != "/chio/tools/verdict-matrix/files.read" {
		t.Fatalf("path = %v, want reserved /chio/tools path", req["path"])
	}
	if req["route_pattern"] != req["path"] {
		t.Fatalf("route_pattern = %v, want path-derived route", req["route_pattern"])
	}
	if _, ok := req["body_hash"]; ok {
		t.Fatal("GET request must not carry a body hash")
	}
}

func TestEvaluateScenarioSendsEvaluateCredential(t *testing.T) {
	observed := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != evaluatePath {
			http.NotFound(w, r)
			return
		}
		observed = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"verdict":{"verdict":"allow"},"receipt":{"metadata":{"verdict_matrix":` +
			`{"reason_code":"urn:chio:error:none","scope_set":["tool:read"]}}}}`))
	}))
	defer srv.Close()

	s := scenario{
		ID: "credential-001",
		Script: scenarioScript{
			Operation:        "tool.call",
			Tool:             "files.read",
			InputJSON:        "{}",
			CapabilityScopes: []string{"tool:read"},
		},
		Expected: verdictTuple{Verdict: "allow", ReasonCode: reasonNone, ScopeSet: []string{"tool:read"}},
	}
	o := evaluateScenario(srv.Client(), srv.URL, testEvaluateToken, s)
	if o.Status != "pass" {
		t.Fatalf("status = %q (%s), want pass", o.Status, o.Diagnostic)
	}
	if want := "Bearer " + testEvaluateToken; observed != want {
		t.Fatalf("Authorization = %q, want %q", observed, want)
	}
}

func TestEvaluateScenarioFailsWithoutEvaluateTokenBeforeAnyRequest(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	s := scenario{ID: "credential-002", Script: scenarioScript{Operation: "tool.call", Tool: "files.read", InputJSON: "{}"}}
	for _, token := range []string{"", "   "} {
		o := evaluateScenario(srv.Client(), srv.URL, token, s)
		if o.Status != "fail" {
			t.Fatalf("status = %q, want fail", o.Status)
		}
		if !strings.Contains(o.Diagnostic, evaluateTokenEnv) {
			t.Fatalf("diagnostic %q must name %s", o.Diagnostic, evaluateTokenEnv)
		}
	}
	if requests != 0 {
		t.Fatalf("expected no request to the sidecar, got %d", requests)
	}
}
