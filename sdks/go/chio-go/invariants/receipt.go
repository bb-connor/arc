package invariants

import (
	"sort"
	"strconv"
)

// ReceiptVerification is signature and body integrity evidence only, with no archive,
// replay or execution authority. It mirrors chio-binding-helpers ReceiptVerification.
type ReceiptVerification struct {
	Signer        string `json:"signer"`
	Decision      string `json:"decision"`
	ReceiptKind   string `json:"receipt_kind"`
	BoundaryClass string `json:"boundary_class"`
	TrustLevel    string `json:"trust_level"`
	Result        string `json:"result"`
}

// ReceiptSchema is the wrapper id of a Chio receipt signature.
const ReceiptSchema = "chio.receipt.v1"

var (
	receiptMembers = memberSet(
		"action", "actor_chain", "boundary_class", "capability_id", "content_hash", "decision",
		"evidence", "id", "metadata", "observation_outcome", "policy_hash", "receipt_kind",
		"redaction_mode", "signature", "signer", "subject", "tenant_id", "timestamp",
		"tool_name", "tool_origin", "tool_server", "trust_level",
	)
	receiptActionMembers   = memberSet("parameters", "parameter_hash")
	receiptActorMembers    = memberSet("actor_id", "actor_kind")
	receiptEvidenceMembers = memberSet("guard_name", "verdict", "details")
	receiptDecisionMembers = map[string]map[string]struct{}{
		"allow":      memberSet("verdict"),
		"deny":       memberSet("verdict", "reason", "guard"),
		"cancelled":  memberSet("verdict", "reason"),
		"incomplete": memberSet("verdict", "reason"),
	}
)

func memberSet(names ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(names))
	for _, name := range names {
		set[name] = struct{}{}
	}
	return set
}

func requireMembers(value any, allowed map[string]struct{}, path string) error {
	object, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, ok := allowed[key]; !ok {
			return newInvariantError("receipt", "unknown receipt member: "+path+"/"+key)
		}
	}
	return nil
}

// requireClosedReceipt refuses any member the signed receipt shape does not define.
func requireClosedReceipt(receipt map[string]any) error {
	if err := requireMembers(receipt, receiptMembers, ""); err != nil {
		return err
	}
	if err := requireMembers(receipt["action"], receiptActionMembers, "/action"); err != nil {
		return err
	}
	if decision, ok := receipt["decision"].(map[string]any); ok {
		verdict, _ := decision["verdict"].(string)
		allowed, known := receiptDecisionMembers[verdict]
		if !known {
			allowed = memberSet("verdict")
		}
		if err := requireMembers(decision, allowed, "/decision"); err != nil {
			return err
		}
	}
	for _, list := range []struct {
		name    string
		allowed map[string]struct{}
	}{
		{"actor_chain", receiptActorMembers},
		{"evidence", receiptEvidenceMembers},
	} {
		entries, ok := receipt[list.name].([]any)
		if !ok {
			continue
		}
		for index, entry := range entries {
			if err := requireMembers(entry, list.allowed, "/"+list.name+"/"+strconv.Itoa(index)); err != nil {
				return err
			}
		}
	}
	return nil
}

func ParseReceiptJSON(input string) (map[string]any, error) {
	value, err := ParseJSONText(input)
	if err != nil {
		return nil, err
	}
	receipt, ok := value.(map[string]any)
	if !ok {
		return nil, newInvariantError("json", "receipt must be a JSON object")
	}
	if err := rejectUnknownMembers(receipt, receiptMembers, "receipt"); err != nil {
		return nil, err
	}
	return receipt, nil
}

func ReceiptSigningBodyCanonicalJSON(receipt map[string]any) (string, error) {
	receiptID, err := stringField(receipt, "id")
	if err != nil {
		return "", err
	}
	idInput, err := receiptIDInput(receipt)
	if err != nil {
		return "", err
	}
	return CanonicalizeJSON(map[string]any{
		"id":   receiptID,
		"body": idInput,
	})
}

// VerifyReceipt verifies a receipt against the caller's trust policy: its signer must be
// pinned for the receipt role, its signature must verify over the signing body, its body
// must be semantically signable, and its parameter hash and content-addressed id must hold.
func VerifyReceipt(receipt map[string]any, trust *TrustedKeys) (ReceiptVerification, error) {
	if err := requireClosedReceipt(receipt); err != nil {
		return ReceiptVerification{}, err
	}
	signer, err := stringField(receipt, "signer")
	if err != nil {
		return ReceiptVerification{}, err
	}
	key, err := trust.resolve(RoleReceipt, signer)
	if err != nil {
		return ReceiptVerification{}, err
	}
	body, err := ReceiptSigningBodyCanonicalJSON(receipt)
	if err != nil {
		return ReceiptVerification{}, err
	}
	signature, err := stringField(receipt, "signature")
	if err != nil {
		return ReceiptVerification{}, err
	}
	if err := verifyWrappedCanonical(ReceiptSchema, body, key, signature); err != nil {
		return ReceiptVerification{}, err
	}
	verdict := "none"
	if decision, ok := receipt["decision"]; ok && decision != nil {
		decisionMap, ok := decision.(map[string]any)
		if !ok {
			return ReceiptVerification{}, newInvariantError("receipt", "field decision must be an object")
		}
		verdict, err = stringField(decisionMap, "verdict")
		if err != nil {
			return ReceiptVerification{}, err
		}
	}
	if !semanticallySignable(receipt, verdict) {
		return ReceiptVerification{}, newInvariantError("canonical_json", "receipt semantics are not signable")
	}
	action, err := mapField(receipt, "action")
	if err != nil {
		return ReceiptVerification{}, err
	}
	parameters, ok := action["parameters"]
	if !ok {
		return ReceiptVerification{}, newInvariantError("receipt", "missing field parameters")
	}
	renderedParameters, err := CanonicalizeJSON(parameters)
	if err != nil {
		return ReceiptVerification{}, err
	}
	actualParameterHash, err := stringField(action, "parameter_hash")
	if err != nil {
		return ReceiptVerification{}, err
	}
	receiptID, err := stringField(receipt, "id")
	if err != nil {
		return ReceiptVerification{}, err
	}
	computedReceiptID, err := contentAddressedReceiptID(receipt)
	if err != nil {
		return ReceiptVerification{}, err
	}
	if actualParameterHash != SHA256HexUTF8(renderedParameters) || receiptID != computedReceiptID {
		return ReceiptVerification{}, newInvariantError("signature_verification_failed", "receipt parameter hash or id does not match its body")
	}
	receiptKind, boundaryClass := receiptSemantics(receipt)
	trustLevel, _ := receipt["trust_level"].(string)
	semanticAuthorized := receiptKind == "mediated_decision" &&
		boundaryClass == "prevent" &&
		trustLevel == "mediated" &&
		receipt["observation_outcome"] == nil &&
		verdict == "allow"
	return ReceiptVerification{
		Signer:        signer,
		Decision:      verdict,
		ReceiptKind:   receiptKind,
		BoundaryClass: boundaryClass,
		TrustLevel:    trustLevel,
		Result:        resultLabel(semanticAuthorized, receiptKind, verdict),
	}, nil
}

// VerifyReceiptJSON parses input and verifies it as VerifyReceipt does.
func VerifyReceiptJSON(input string, trust *TrustedKeys) (ReceiptVerification, error) {
	receipt, err := ParseReceiptJSON(input)
	if err != nil {
		return ReceiptVerification{}, err
	}
	return VerifyReceipt(receipt, trust)
}

func contentAddressedReceiptID(receipt map[string]any) (string, error) {
	input, err := receiptIDInput(receipt)
	if err != nil {
		return "", err
	}
	canonical, err := CanonicalizeJSON(input)
	if err != nil {
		return "", err
	}
	return SHA256HexUTF8(canonical), nil
}

func receiptIDInput(receipt map[string]any) (map[string]any, error) {
	input := map[string]any{}
	for _, key := range []string{
		"timestamp",
		"capability_id",
		"tool_server",
		"tool_name",
		"action",
		"receipt_kind",
		"boundary_class",
		"tool_origin",
		"redaction_mode",
		"content_hash",
		"policy_hash",
		"signer",
	} {
		value, ok := receipt[key]
		if !ok {
			return nil, newInvariantError("receipt_id", "missing field "+key)
		}
		input[key] = value
	}
	if decision, ok := receipt["decision"]; ok && decision != nil {
		input["decision"] = decision
	}
	if observationOutcome, ok := receipt["observation_outcome"]; ok && observationOutcome != nil {
		input["observation_outcome"] = observationOutcome
	}
	if actorChain, ok := receipt["actor_chain"]; ok {
		if values, ok := actorChain.([]any); ok && len(values) > 0 {
			input["actor_chain"] = actorChain
		}
	}
	if evidence, ok := receipt["evidence"]; ok {
		if values, ok := evidence.([]any); ok && len(values) > 0 {
			input["evidence"] = evidence
		}
	}
	if metadata, ok := receipt["metadata"]; ok && metadata != nil {
		input["metadata"] = metadata
	}
	input["trust_level"] = receipt["trust_level"]
	if tenantID, ok := receipt["tenant_id"]; ok && tenantID != nil {
		input["tenant_id"] = tenantID
	}
	if subject, ok := receipt["subject"]; ok && subject != nil {
		input["subject"] = subject
	}
	return input, nil
}

func receiptSemantics(receipt map[string]any) (string, string) {
	receiptKind, _ := receipt["receipt_kind"].(string)
	boundaryClass, _ := receipt["boundary_class"].(string)
	return receiptKind, boundaryClass
}

func resultLabel(semanticAuthorized bool, receiptKind string, decision string) string {
	if semanticAuthorized {
		return "Authorized"
	}
	switch receiptKind {
	case "trace_observation":
		return "Observed"
	case "advisory_evaluation":
		return "Advisory"
	}
	switch decision {
	case "allow":
		return "Allowed"
	case "deny":
		return "Denied"
	case "cancelled":
		return "Cancelled"
	case "none":
		return "Invalid"
	default:
		return "Incomplete"
	}
}

func validObservationOutcome(value any) bool {
	outcome, ok := value.(string)
	if !ok {
		return false
	}
	switch outcome {
	case "observed", "evaluated", "dropped":
		return true
	default:
		return false
	}
}

func semanticallySignable(receipt map[string]any, decision string) bool {
	receiptKind, boundaryClass := receiptSemantics(receipt)
	trustLevel, _ := receipt["trust_level"].(string)
	observationOutcome := receipt["observation_outcome"]
	switch receiptKind {
	case "mediated_decision":
		return boundaryClass == "prevent" &&
			trustLevel == "mediated" &&
			decision != "none" &&
			observationOutcome == nil
	case "trace_observation":
		return boundaryClass == "detect_only" &&
			trustLevel == "verified" &&
			decision == "none" &&
			validObservationOutcome(observationOutcome)
	case "advisory_evaluation":
		return boundaryClass == "advisory_only" &&
			trustLevel == "advisory" &&
			decision == "none" &&
			validObservationOutcome(observationOutcome)
	default:
		return false
	}
}
