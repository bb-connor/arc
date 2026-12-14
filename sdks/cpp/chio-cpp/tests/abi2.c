#include "chio/chio_ffi.h"
#include <string.h>

_Static_assert(CHIO_FFI_ABI_VERSION == 2, "ABI");
_Static_assert(CHIO_FFI_ERROR_NONE == 0, "None");
_Static_assert(CHIO_FFI_ERROR_INVALID_PUBLIC_KEY == 1, "InvalidPublicKey");
_Static_assert(CHIO_FFI_ERROR_INVALID_HEX == 2, "InvalidHex");
_Static_assert(CHIO_FFI_ERROR_INVALID_SIGNATURE == 3, "InvalidSignature");
_Static_assert(CHIO_FFI_ERROR_JSON == 4, "Json");
_Static_assert(CHIO_FFI_ERROR_CANONICAL_JSON == 5, "CanonicalJson");
_Static_assert(CHIO_FFI_ERROR_CAPABILITY_EXPIRED == 6, "CapabilityExpired");
_Static_assert(CHIO_FFI_ERROR_CAPABILITY_NOT_YET_VALID == 7, "CapabilityNotYetValid");
_Static_assert(CHIO_FFI_ERROR_CAPABILITY_REVOKED == 8, "CapabilityRevoked");
_Static_assert(CHIO_FFI_ERROR_DELEGATION_CHAIN_BROKEN == 9, "DelegationChainBroken");
_Static_assert(CHIO_FFI_ERROR_ATTENUATION_VIOLATION == 10, "AttenuationViolation");
_Static_assert(CHIO_FFI_ERROR_SCOPE_MISMATCH == 11, "ScopeMismatch");
_Static_assert(CHIO_FFI_ERROR_SIGNATURE_VERIFICATION_FAILED == 12, "SignatureVerificationFailed");
_Static_assert(CHIO_FFI_ERROR_DELEGATION_DEPTH_EXCEEDED == 13, "DelegationDepthExceeded");
_Static_assert(CHIO_FFI_ERROR_INVALID_HASH_LENGTH == 14, "InvalidHashLength");
_Static_assert(CHIO_FFI_ERROR_MERKLE_PROOF_FAILED == 15, "MerkleProofFailed");
_Static_assert(CHIO_FFI_ERROR_EMPTY_TREE == 16, "EmptyTree");
_Static_assert(CHIO_FFI_ERROR_INVALID_PROOF_INDEX == 17, "InvalidProofIndex");
_Static_assert(CHIO_FFI_ERROR_EMPTY_MANIFEST == 18, "EmptyManifest");
_Static_assert(CHIO_FFI_ERROR_DUPLICATE_TOOL_NAME == 19, "DuplicateToolName");
_Static_assert(CHIO_FFI_ERROR_UNSUPPORTED_SCHEMA == 20, "UnsupportedSchema");
_Static_assert(CHIO_FFI_ERROR_MANIFEST_VERIFICATION_FAILED == 21, "ManifestVerificationFailed");
_Static_assert(CHIO_FFI_ERROR_DUPLICATE_SERVER_TOOL == 22, "DuplicateServerTool");
_Static_assert(CHIO_FFI_ERROR_INVALID_TOOL_NAME == 23, "InvalidToolName");
_Static_assert(CHIO_FFI_ERROR_INVALID_INPUT_SCHEMA == 24, "InvalidInputSchema");
_Static_assert(CHIO_FFI_ERROR_INVALID_OUTPUT_SCHEMA == 25, "InvalidOutputSchema");
_Static_assert(CHIO_FFI_ERROR_INVALID_MANIFEST_FIELD == 26, "InvalidManifestField");
_Static_assert(CHIO_FFI_ERROR_INVALID_REQUIRED_PERMISSION == 27, "InvalidRequiredPermission");
_Static_assert(CHIO_FFI_ERROR_DUPLICATE_REQUIRED_PERMISSION == 28, "DuplicateRequiredPermission");
_Static_assert(CHIO_FFI_ERROR_UNTRUSTED_INPUT == 29, "UntrustedInput");
_Static_assert(CHIO_FFI_ERROR_UNREGISTERED_SCHEMA_ID == 30, "UnregisteredSchemaId");
_Static_assert(CHIO_FFI_ERROR_SIGNATURE_REJECTED == 32, "SignatureRejected");
_Static_assert(CHIO_FFI_ERROR_SIGNER_KEY_MISMATCH == 33, "SignerKeyMismatch");
_Static_assert(CHIO_FFI_ERROR_ROLE_REFUSED_SCHEMA == 34, "RoleRefusedSchema");
_Static_assert(CHIO_FFI_ERROR_NOT_OWN_CUSTODY_SCHEMA == 35, "NotOwnCustodySchema");
_Static_assert(CHIO_FFI_ERROR_SIGNING_FAILED == 36, "SigningFailed");
_Static_assert(CHIO_FFI_ERROR_ENTROPY_UNAVAILABLE == 37, "EntropyUnavailable");
_Static_assert(CHIO_FFI_ERROR_INVALID_KEY_ID == 38, "InvalidKeyId");
_Static_assert(CHIO_FFI_ERROR_EXEMPT_FORMAT_REJECTED == 39, "ExemptFormatRejected");
_Static_assert(CHIO_FFI_ERROR_THRESHOLD_APPROVAL_REFUSED == 40, "ThresholdApprovalRefused");
_Static_assert(CHIO_FFI_ERROR_UNRESOLVED_SIGNER == 41, "UnresolvedSigner");
_Static_assert(CHIO_FFI_ERROR_INTERNAL == 255, "Internal");

#ifdef CHIO_FFI_ERROR_SIGNATURE_ALGORITHM_MISMATCH
#error "ABI 2 reserves error 31"
#endif

static int refused(ChioFfiResult result, int status, int code) {
  const int matches = result.status == status && result.error_code == code &&
                      result.error_code != 31 && result.data.len != 0;
  chio_buffer_free(result.data);
  return matches;
}

static int missing_pin_bytes(void) {
  const char *id = "0000000000000000000000000000000000000000000000000000000000000000";
  const char *pins = "[[\"receipt\",\"0000000000000000000000000000000000000000000000000000000000000000\"]]";
  ChioFfiResult result = chio_verify_json("chio.receipt.v1", "{}", "receipt", id, "[]", pins, "bad");
  const char *expected = "unresolved signer";
  const int matches = result.status == 1 && result.error_code == 41 &&
                      result.data.len == strlen(expected) &&
                      memcmp(result.data.ptr, expected, result.data.len) == 0;
  chio_buffer_free(result.data);
  return matches;
}

int abi2_c_checks(void) {
  return chio_ffi_abi_version() == 2 && missing_pin_bytes() &&
         refused(chio_verify_receipt_json("{}", "[]", NULL), 3, 255) &&
         refused(chio_verify_signed_manifest_json("{}", "\xff", "[]", "[]"), 1, 255) &&
         refused(chio_verify_json("chio.receipt.v1", "{}", "receipt", "bad", "[]", "[]", "bad"), 1, 38) &&
         refused(chio_verify_capability_json("{}", "{", "[]", 0, 0), 1, 4);
}
