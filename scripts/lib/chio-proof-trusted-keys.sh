#!/usr/bin/env bash
# Fixture trust configuration for Chio Proof Room verification lanes.
# Single source of truth for the passport gate and the source quickstart.
# Key pins are the public keys of the fixed fixture seeds. `chio proof
# fixture regenerate` writes them to fixtures/proof-room/trust-pins.env; a
# value already set in the environment wins.
_chio_proof_trust_pins="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/fixtures/proof-room/trust-pins.env"
if [[ ! -f "$_chio_proof_trust_pins" ]]; then
  echo "chio-proof-trusted-keys.sh: missing $_chio_proof_trust_pins; run chio proof fixture regenerate" >&2
  return 1 2>/dev/null || exit 1
fi
while IFS='=' read -r _chio_pin_name _chio_pin_value; do
  [[ -z "$_chio_pin_name" || "$_chio_pin_name" == \#* ]] && continue
  if [[ -z "${!_chio_pin_name:-}" ]]; then
    export "$_chio_pin_name=$_chio_pin_value"
  fi
done <"$_chio_proof_trust_pins"
unset _chio_proof_trust_pins _chio_pin_name _chio_pin_value
export CHIO_PUBLIC_SETTLEMENT_TRUSTED_CONTRACT_PACKAGE_ID="${CHIO_PUBLIC_SETTLEMENT_TRUSTED_CONTRACT_PACKAGE_ID:-chio.official-web3-contracts}"
export CHIO_PUBLIC_SETTLEMENT_TRUSTED_REVIEWED_MANIFEST_HASH="${CHIO_PUBLIC_SETTLEMENT_TRUSTED_REVIEWED_MANIFEST_HASH:-0x454a9a92b54a835a2776750196b171501bff6e5c02df1a192616194fc0a095cc}"
export CHIO_PUBLIC_SETTLEMENT_TRUSTED_ROOT_REGISTRY_RUNTIME_CODEHASH="${CHIO_PUBLIC_SETTLEMENT_TRUSTED_ROOT_REGISTRY_RUNTIME_CODEHASH:-0xfc5d76d87b02096c6ae32ce644a2b98ca0bdf3c56700ad16731fad2062e6bd7f}"
export CHIO_PUBLIC_SETTLEMENT_TRUSTED_IDENTITY_REGISTRY_RUNTIME_CODEHASH="${CHIO_PUBLIC_SETTLEMENT_TRUSTED_IDENTITY_REGISTRY_RUNTIME_CODEHASH:-0xd4f87cc63c00d0640c8f232c8fac5e5cb99bc6cf185ef912225e07fa438614cc}"
export CHIO_PUBLIC_SETTLEMENT_TRUSTED_ESCROW_RUNTIME_CODEHASH="${CHIO_PUBLIC_SETTLEMENT_TRUSTED_ESCROW_RUNTIME_CODEHASH:-0x03d8f545c330922a33db6473430c50eafd527e04474f31abee2dc1f8c6ab2d36}"
export CHIO_PUBLIC_SETTLEMENT_TRUSTED_BOND_VAULT_RUNTIME_CODEHASH="${CHIO_PUBLIC_SETTLEMENT_TRUSTED_BOND_VAULT_RUNTIME_CODEHASH:-0x17f7936469584b38404765ac44bd7e2384337983e4bc6448a3500d0637711f09}"
export CHIO_PUBLIC_SETTLEMENT_ALLOWED_CHAIN_IDS="${CHIO_PUBLIC_SETTLEMENT_ALLOWED_CHAIN_IDS:-eip155:8453,eip155:42161}"
export CHIO_PUBLIC_SETTLEMENT_MINIMUM_CONFIRMATIONS="${CHIO_PUBLIC_SETTLEMENT_MINIMUM_CONFIRMATIONS:-1}"
export CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON="${CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON:-{\"chain_id\":\"eip155:8453\",\"observed_block_number\":12345678,\"observed_block_hash\":\"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"latest_block_number\":12345701}}"
export CHIO_PUBLIC_SETTLEMENT_VERIFIER_NOW_UNIX_SECONDS="${CHIO_PUBLIC_SETTLEMENT_VERIFIER_NOW_UNIX_SECONDS:-1743293560}"
