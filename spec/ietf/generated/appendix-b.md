Both probes use the exact body in {{examples}}. To reproduce each key
pair, append the lowercase role to `chio.public.wrapper-probe.v2/` and
use the SHA-256 digest of the resulting UTF-8 string as the seed for
ML-DSA-87 KeyGen_internal. For these known answers only, use
deterministic pure ML-DSA-87 signing with an empty context and 32 zero
octets for `rnd`. Randomized signatures can differ.

Each block gives the role, schema identifier, seed, key identifier,
SHA-256 of the binary wrapper and SHA-256 of the raw signature, in that
order. The last four lines are hexadecimal. The two SHA-256 checksums
aid comparison and are outside the signed input.

~~~
capability
chio.capability.v1
44b306022999947c271399e4d679590aeabe94212a52e6c3c6f4861097259eef
6534c7e1037bd4c35b5906f161741ab04f87bdc2dd6860ead0c219721e25071d
8b0a1f85b42fc2f1153351a683e54eb6f402665a6a6ae8005b7f01b111b53454
ac6fa50522101c68d6abfe278cd6382c7a5582a63accc34a6e418a8ce5e544a1
~~~

~~~
receipt
chio.receipt.v1
94f5cac062ebf10998440d88454dfef78cfba14431a227723c09d815f5155b39
9646e692f021ca87277011f6dc063da0cef3f66c5c9025add4f28ea027448975
af924c31148f1336961ce7ae833376d945ffe9bbd799b4b6c52a3af01958847a
1ed094692678211a1f73a9903fac0adaf6d30b50526f2006718ed198caa97d0c
~~~

## Expected Results {#probe-results}

For each role, verification of the corresponding detached signature
should succeed. Starting from the original inputs each time,
verification should fail if the verifier substitutes the other schema
identifier, changes the body to `{"a":2}`, uses the raw body as the
message or toggles the low bit of the last signature octet. Rebuild the
wrapper after each schema or body change.

For a downgrade control, construct an 88-octet message using
`chio.signing-wrapper.v1` followed by a zero octet and the SHA-256
digests of the schema identifier and body in that order. A signature
made over this message with the same test key should verify against that
message in isolation and fail against the 152-octet message. A protocol
verifier never retries the old input.

For the capability probe, independently substitute the receipt role, key
identifier or public key while retaining the expected capability
binding. Each substitution should fail. Appending an equals sign to the
encoded signature or supplying a space after the opening brace of the
canonical body should also fail the vector format checks.
