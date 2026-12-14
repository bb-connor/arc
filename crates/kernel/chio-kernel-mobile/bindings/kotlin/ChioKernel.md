# Kotlin API reference: `uniffi.chio_kernel_mobile`

## Module

```kotlin
import uniffi.chio_kernel_mobile.*
```

The generated Kotlin file lives under
`out/kotlin/uniffi/chio_kernel_mobile/chio_kernel_mobile.kt`; drop it
into the Gradle module's `src/main/java` tree alongside your app
code. Package `libchio_kernel_mobile.so` under
`src/main/jniLibs/<abi>/`. Add `net.java.dev.jna:jna:5.14.0@aar` to
the module's dependencies so UniFFI's Kotlin glue can load the
shared library.

## PortableKernel

Keep one instance alive for the replay store. See the
[configuration and request fields](../README.md#portablekernel).
The generated binding takes the host configuration once. The platform
clock supplies all verification times.

```kotlin
val kernel = PortableKernel(configJson)
val base = kernel.verifyCapability(tokenJson)
val verified = kernel.verifyCapabilityWithContext(contextJson)
val responseJson = kernel.evaluate(requestJson)
```

The base check covers issuer, signature and time. The contextual check
also requires independently pinned issuer scope hashes and any delegated
budget or family evidence. Evaluation requires the subject public key
and a fresh `chio.dpop_proof.v1` proof bound to the subject, capability,
tool, arguments, replay authority, nonce and issuance time. The kernel
derives the caller ID after proof verification.

Read the JSON `verdict` field and dispatch only on `"allow"`. A denial
can include `reason` and `matched_grant_index`. Unsupported authorization
extensions, malformed inputs and failed proofs raise errors. The offline
gate denies grants that require mediated enforcement.

## Receipt signing

```kotlin
fun signDisplayed(bodyJson: String, contentHex: String, seed: ByteArray): String =
    try {
        signReceipt(bodyJson, contentHex, seed)
    } finally {
        seed.fill(0)
    }

fun relayTrusted(bodyJson: String, seed: ByteArray): String =
    try {
        signReceiptRelayingTrustedBody(bodyJson, seed)
    } finally {
        seed.fill(0)
    }
```

The host owns the Kotlin `ByteArray` and any copies.
Use a nonzero 32-byte seed. Rust wipes the vector it receives. The host
must also wipe its buffers on every return or error. Keep copies to a
minimum. `signReceipt` recomputes the content hash from the canonical hex
preimage. Use the relay only when a trusted producer already authenticated
the body. Both calls check the signer ID and refuse any supplied subject.

## Platform evidence

### `attestAppAttest`

```kotlin
@Throws(ChioMobileException::class)
fun attestAppAttest(keyId: String, challengeHex: String): String
```

Produces an App Attest challenge envelope bound to `challengeHex`. The
iOS host app still calls DeviceCheck to produce the platform attestation
object; this entry point only returns the server challenge envelope
that object must bind to before `verifyAppAttestEvidence` accepts it.
Exposed on the Kotlin surface for cross-platform parity.

### `verifyAppAttestEvidence`

```kotlin
@Throws(ChioMobileException::class)
fun verifyAppAttestEvidence(
    keyId: String,
    challengeHex: String,
    appId: String,
    attestationCborHex: String,
    previousCounter: Long
): String
```

Verifies Apple App Attest platform evidence against the issued challenge:
validates the certificate chain to the pinned Apple App Attestation root,
binds the server challenge, checks the app id hash, binds the
attestation leaf key to the credential public key, and enforces counter
monotonicity. Pass `previousCounter = -1` when no prior counter exists,
otherwise pass the last accepted counter; the verifier rejects
same-or-lower counters fail-closed. Throws
`ChioMobileException.AttestationRejected` on any verification failure.

### `attestPlayIntegrity`

```kotlin
@Throws(ChioMobileException::class)
fun attestPlayIntegrity(nonceHex: String): String
```

Produces a Play Integrity challenge envelope bound to `nonceHex`. The
Android host app still calls the Play Integrity API to produce the JWS;
this entry point only returns the nonce envelope the JWS must bind to
before `verifyPlayIntegrityEvidence` accepts it.

### `verifyPlayIntegrityEvidence`

```kotlin
@Throws(ChioMobileException::class)
fun verifyPlayIntegrityEvidence(
    token: String,
    expectedNonce: String,
    expectedPackageName: String,
    expectedAudience: String,
    jwksJson: String
): String
```

The verifier checks Play Integrity evidence against the configured Google
trust root, audience, nonce, package and recognition verdicts. The mobile
adapter disables caller-supplied keys regardless of `jwksJson`. Production
verification fails closed while the pinned Google key is a fixture.

### `inspectMobileReceiptEnvelopes`

```kotlin
@Throws(ChioMobileException::class)
fun inspectMobileReceiptEnvelopes(receiptJson: String, evidenceJson: String): String
```

Shape-checks a mobile receipt against App Attest or Play Integrity
evidence before it is handed to the hosted oracle. This does not
authorize a capability or prove device integrity: the returned JSON
status is explicitly non-authoritative (`"authoritative": false`,
`"authorized": false`) until full receipt-chain verification is wired to
trusted issuer pins and challenge binding. Throws
`ChioMobileException.AttestationRejected` when either envelope fails to
parse or the evidence platform is neither `app_attest` nor
`play_integrity`.

## Records

### `CapabilityVerificationRecord`

```kotlin
data class CapabilityVerificationRecord(
    val id: String,
    val subjectKeyId: String,
    val issuerKeyId: String,
    val scopeJson: String,
    val issuedAt: ULong,
    val expiresAt: ULong,
    val evaluatedAt: ULong,
)
```

Both key IDs are 64 lowercase hexadecimal characters. `scopeJson` is the
serialized scope. Verification records contain no public key text.

## Error handling

Catch `ChioMobileException` and inspect the case's `detail` field.
Invalid configuration, invalid key text and an occupied replay store
prevent construction. A refused subject proof or a full proof store
prevents admission. A signer mismatch or content mismatch produces no
receipt. UniFFI converts an unwinding panic to an unexpected error.
If the replay mutex is poisoned all later calls return `Internal`.
Discard the instance and provision a new replay domain before resuming.

The app owns the receipt queue and synchronization. See
[offline receipt sync](../README.md#offline-receipt-sync-pattern).
