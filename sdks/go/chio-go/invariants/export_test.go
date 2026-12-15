package invariants

// SignWrappedJSONDeterministic signs with rnd fixed to zero (FIPS 204 deterministic
// variant). Test-only: it exists to compare against the Rust KAT vectors and is never
// part of the exported signing surface.
func SignWrappedJSONDeterministic(schemaID string, input string, key SigningKey) (WrappedSignature, error) {
	return signWrappedJSON(schemaID, input, key, false)
}
