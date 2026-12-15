package invariants

// CapabilityVerification is direct-issuance evidence at the supplied time only: the pinned
// issuer signed the token and the token is inside its validity window. It mirrors
// chio-binding-helpers CapabilityVerification.
type CapabilityVerification struct {
	Issuer    string `json:"issuer"`
	Subject   string `json:"subject"`
	CheckedAt uint64 `json:"checked_at"`
}

// CapabilitySchema is the only accepted capability token schema and its wrapper id.
const CapabilitySchema = "chio.capability.v1"

var capabilityMembers = map[string]struct{}{
	"schema": {}, "id": {}, "issuer": {}, "subject": {}, "scope": {}, "issued_at": {},
	"expires_at": {}, "delegation_chain": {}, "aggregate_invocation_budget": {}, "caveats": {},
	"scope_attenuations": {}, "attenuation_proof": {}, "budget_share_bps": {}, "signature": {},
	"keys": {},
}

func rejectUnknownMembers(value map[string]any, allowed map[string]struct{}, kind string) error {
	for key := range value {
		if _, ok := allowed[key]; !ok {
			return newInvariantError("json", kind+" has unknown member "+key)
		}
	}
	return nil
}

func ParseCapabilityJSON(input string) (map[string]any, error) {
	value, err := ParseJSONText(input)
	if err != nil {
		return nil, err
	}
	capability, ok := value.(map[string]any)
	if !ok {
		return nil, newInvariantError("json", "capability must be a JSON object")
	}
	if err := validateCapabilitySchema(capability); err != nil {
		return nil, err
	}
	return capability, nil
}

func validateCapabilitySchema(capability map[string]any) error {
	if schema, ok := capability["schema"].(string); !ok || schema != CapabilitySchema {
		return newInvariantError("json", `capability schema must be "chio.capability.v1"`)
	}
	return rejectUnknownMembers(capability, capabilityMembers, "capability")
}

func capabilityBody(capability map[string]any) map[string]any {
	omitted := map[string]struct{}{
		"attenuation_proof":  {},
		"budget_share_bps":   {},
		"caveats":            {},
		"schema":             {},
		"scope_attenuations": {},
		"signature":          {},
		"keys":               {},
	}
	body := make(map[string]any, len(capability))
	for key, value := range capability {
		if _, ok := omitted[key]; ok {
			continue
		}
		body[key] = value
	}
	return body
}

func isNonEmptyArray(value any) bool {
	array, ok := value.([]any)
	return ok && len(array) > 0
}

func CapabilitySigningBody(capability map[string]any) map[string]any {
	body := capabilityBody(capability)
	signingBody := make(map[string]any, len(body)+4)
	if schema, ok := capability["schema"]; ok {
		signingBody["schema"] = schema
	}
	for key, value := range body {
		if key == "delegation_chain" && !isNonEmptyArray(value) {
			continue
		}
		signingBody[key] = value
	}
	if isNonEmptyArray(capability["caveats"]) {
		signingBody["caveats"] = capability["caveats"]
	}
	if isNonEmptyArray(capability["scope_attenuations"]) {
		signingBody["scope_attenuations"] = capability["scope_attenuations"]
	}
	if value, ok := capability["attenuation_proof"]; ok && value != nil {
		signingBody["attenuation_proof"] = value
	}
	if value, ok := capability["budget_share_bps"]; ok && value != nil {
		signingBody["budget_share_bps"] = value
	}
	return signingBody
}

func CapabilitySigningBodyCanonicalJSON(capability map[string]any) (string, error) {
	if err := validateCapabilitySchema(capability); err != nil {
		return "", err
	}
	return CanonicalizeJSON(CapabilitySigningBody(capability))
}

// VerifyCapability verifies a directly issued capability against the caller's trust policy
// at now: the issuer must be pinned for the capability role, the token must carry no
// delegation chain, key table or chain-binding fields, its signature must verify, and now
// must fall inside its window. maxDelegationDepth bounds the chain length first, as the Rust
// verifier does.
func VerifyCapability(capability map[string]any, trust *TrustedKeys, now uint64, maxDelegationDepth uint32) (CapabilityVerification, error) {
	if err := validateCapabilitySchema(capability); err != nil {
		return CapabilityVerification{}, err
	}
	issuer, err := stringField(capability, "issuer")
	if err != nil {
		return CapabilityVerification{}, err
	}
	key, err := trust.resolve(RoleCapability, issuer)
	if err != nil {
		return CapabilityVerification{}, err
	}
	depth := 0
	if chain, ok := capability["delegation_chain"]; ok {
		entries, isArray := chain.([]any)
		if !isArray {
			return CapabilityVerification{}, newInvariantError("json", "delegation_chain must be an array")
		}
		depth = len(entries)
	}
	if uint64(depth) > uint64(maxDelegationDepth) {
		return CapabilityVerification{}, newInvariantError("delegation_depth_exceeded", "delegation depth exceeds the maximum")
	}
	if depth != 0 || capability["keys"] != nil || requiresChainBinding(capability) {
		return CapabilityVerification{}, newInvariantError(
			"delegation_chain_broken",
			"direct issuance requires no link table or parent proof",
		)
	}
	if capability["aggregate_invocation_budget"] != nil || isNonEmptyArray(capability["caveats"]) {
		return CapabilityVerification{}, newInvariantError(
			"unsupported_capability",
			"aggregate budgets and caveats need the Rust verifier",
		)
	}
	body, err := CanonicalizeJSON(CapabilitySigningBody(capability))
	if err != nil {
		return CapabilityVerification{}, err
	}
	signature, err := stringField(capability, "signature")
	if err != nil {
		return CapabilityVerification{}, err
	}
	if err := verifyWrappedCanonical(CapabilitySchema, body, key, signature); err != nil {
		return CapabilityVerification{}, err
	}
	id, err := stringField(capability, "id")
	if err != nil {
		return CapabilityVerification{}, err
	}
	issuedAt, err := uint64Field(capability, "issued_at")
	if err != nil {
		return CapabilityVerification{}, err
	}
	expiresAt, err := uint64Field(capability, "expires_at")
	if err != nil {
		return CapabilityVerification{}, err
	}
	if id == "" || issuedAt >= expiresAt {
		return CapabilityVerification{}, newInvariantError("attenuation_violation", "capability id or window is malformed")
	}
	if now < issuedAt {
		return CapabilityVerification{}, newInvariantError("capability_not_yet_valid", "capability is not yet valid")
	}
	if now >= expiresAt {
		return CapabilityVerification{}, newInvariantError("capability_expired", "capability has expired")
	}
	subject, err := stringField(capability, "subject")
	if err != nil {
		return CapabilityVerification{}, err
	}
	return CapabilityVerification{Issuer: issuer, Subject: subject, CheckedAt: now}, nil
}

// VerifyCapabilityJSON parses input and verifies it as VerifyCapability does.
func VerifyCapabilityJSON(input string, trust *TrustedKeys, now uint64, maxDelegationDepth uint32) (CapabilityVerification, error) {
	capability, err := ParseCapabilityJSON(input)
	if err != nil {
		return CapabilityVerification{}, err
	}
	return VerifyCapability(capability, trust, now, maxDelegationDepth)
}

func requiresChainBinding(capability map[string]any) bool {
	return capability["attenuation_proof"] != nil ||
		isNonEmptyArray(capability["scope_attenuations"]) ||
		capability["budget_share_bps"] != nil
}
