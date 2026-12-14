/*
 * Chio C++ kernel FFI ABI.
 *
 * This header is generated from crates/sdk/chio-cpp-kernel-ffi with cbindgen.
 * ABI 2 uses opaque kernels, NUL-terminated inputs and Rust-owned results.
 * Release every result data buffer with chio_kernel_buffer_free.
 * Supply signing seeds in exclusive mutable buffers that are wiped on return.
 */


#ifndef CHIO_CPP_KERNEL_FFI_H
#define CHIO_CPP_KERNEL_FFI_H

#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

/**
 * C ABI version of this kernel FFI surface. Clients gate on
 * `chio_kernel_ffi_abi_version()` before calling any other symbol.
 */
#define CHIO_CPP_KERNEL_FFI_ABI_VERSION 2

#define CHIO_KERNEL_FFI_STATUS_OK 0

#define CHIO_KERNEL_FFI_STATUS_ERROR 1

#define CHIO_KERNEL_FFI_STATUS_PANIC 2

#define CHIO_KERNEL_FFI_STATUS_NULL_ARGUMENT 3

#define CHIO_KERNEL_FFI_ERROR_NONE 0

#define CHIO_KERNEL_FFI_ERROR_INVALID_JSON 1

#define CHIO_KERNEL_FFI_ERROR_INVALID_HEX 2

#define CHIO_KERNEL_FFI_ERROR_INVALID_CAPABILITY 3

#define CHIO_KERNEL_FFI_ERROR_SIGNER_KEY_MISMATCH 5

#define CHIO_KERNEL_FFI_ERROR_SIGNING_FAILED 6

#define CHIO_KERNEL_FFI_ERROR_INVALID_KEY 7

#define CHIO_KERNEL_FFI_ERROR_SUBJECT_PROOF_REFUSED 8

#define CHIO_KERNEL_FFI_ERROR_PROOF_STORE_UNAVAILABLE 9

#define CHIO_KERNEL_FFI_ERROR_INVALID_CONFIG 10

#define CHIO_KERNEL_FFI_ERROR_WEAK_ENTROPY 11

#define CHIO_KERNEL_FFI_ERROR_INVALID_SEED 12

#define CHIO_KERNEL_FFI_ERROR_INTERNAL 255

/**
 * Opaque kernel instance. Use chio_kernel_new and chio_kernel_free.
 */
typedef struct ChioKernel ChioKernel;

typedef struct ChioKernelFfiBuffer {
  uint8_t *ptr;
  size_t len;
} ChioKernelFfiBuffer;

typedef struct ChioKernelFfiResult {
  int32_t status;
  int32_t error_code;
  struct ChioKernelFfiBuffer data;
} ChioKernelFfiResult;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * Check this value before using any other symbol.
 */
uint32_t chio_kernel_ffi_abi_version(void);

struct ChioKernelFfiResult chio_kernel_build_info(void);

/**
 * Release the data buffer of any result, including an error. Empty is a no-op.
 *
 * # Safety
 * Return the original pointer and length exactly once after the last use.
 */
void chio_kernel_buffer_free(struct ChioKernelFfiBuffer buffer);

/**
 * Reserve a replay store and construct a kernel. The output is written only
 * on success. The host must use a fresh replay authority for each deployment.
 *
 * # Safety
 * Non-null config_json must be a readable NUL-terminated C string. UTF-8 is checked here.
 * Non-null out_kernel must be writable, aligned and disjoint from the input.
 */
struct ChioKernelFfiResult chio_kernel_new(const char *config_json, struct ChioKernel **out_kernel);

/**
 * Release a kernel and its replay reservation. NULL is a no-op.
 *
 * # Safety
 * Free a live handle from chio_kernel_new exactly once, after all users
 * have finished. Concurrent or subsequent calls with that handle are invalid.
 */
void chio_kernel_free(struct ChioKernel *kernel);

/**
 * Evaluate a proof-bound invocation. The host supplies authenticated scope roots and budget snapshots.
 *
 * # Safety
 * Non-null kernel must remain live for this call. Non-null request_json
 * must name a readable NUL-terminated C string for the duration of the call.
 */
struct ChioKernelFfiResult chio_kernel_evaluate_json(const struct ChioKernel *kernel,
                                                     const char *request_json);

/**
 * Inspect capability signature and time bounds without authorizing an invocation.
 *
 * # Safety
 * Non-null kernel must remain live for this call. Non-null token_json
 * must name a readable NUL-terminated C string for the duration of the call.
 */
struct ChioKernelFfiResult chio_kernel_verify_capability_json(const struct ChioKernel *kernel,
                                                              const char *token_json);

/**
 * Verify a capability with negotiated features, scope roots and parent budgets.
 *
 * # Safety
 * Non-null kernel must remain live for this call. Non-null request_json
 * must name a readable NUL-terminated C string for the duration of the call.
 */
struct ChioKernelFfiResult chio_kernel_verify_capability_with_context_json(const struct ChioKernel *kernel,
                                                                           const char *request_json);

/**
 * Recompute content_hash over the exact hex-encoded content before signing.
 * The entire non-null signing_seed buffer is zeroed on every return, including
 * an invalid length, a null string argument or an error.
 *
 * # Safety
 * Non-null strings must be readable and NUL-terminated. A non-null seed must
 * be an exclusive writable range of signing_seed_len initialized bytes within
 * one allocation, no longer than PTRDIFF_MAX and disjoint from both strings.
 */
struct ChioKernelFfiResult chio_kernel_sign_receipt_json(const char *body_json,
                                                         const char *canonical_content_hex,
                                                         uint8_t *signing_seed,
                                                         size_t signing_seed_len);

/**
 * Relay an upstream-trusted receipt body without recomputing its content hash.
 * The entire non-null signing_seed buffer is zeroed on every return, including
 * an invalid length, a null body or an error.
 *
 * # Safety
 * Non-null body_json must be readable and NUL-terminated. A non-null seed
 * must be an exclusive writable range of signing_seed_len initialized bytes
 * within one allocation, no longer than PTRDIFF_MAX and disjoint from the body.
 */
struct ChioKernelFfiResult chio_kernel_sign_receipt_relaying_trusted_body_json(const char *body_json,
                                                                               uint8_t *signing_seed,
                                                                               size_t signing_seed_len);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* CHIO_CPP_KERNEL_FFI_H */
