#!/usr/bin/env bash
# The schema-generated wire bindings in chio-core-types derive Hash and Ord
# on newtypes that carry signature text. Signing is hedged, so those
# derives must never reach a library build. Keep the bindings test-only:
# no crate source under src/ may include or declare them as a module.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

pattern='#\[path *= *"[^"]*_generated/chio_wire_v1\.rs"\]|include!\([^)]*chio_wire_v1\.rs|\bmod +(_generated|chio_wire_v1)\b'

status=0
hits="$(git grep -nE "$pattern" -- 'crates/**/src/**' 'sdks/**/src/**')" || status=$?
case "$status" in
  0)
    printf '%s\n' "$hits" >&2
    echo "generated chio_wire_v1 bindings must stay test-only; a src/ file includes them" >&2
    exit 1
    ;;
  1) ;;
  *)
    echo "git grep failed with status $status" >&2
    exit 2
    ;;
esac
echo "generated chio_wire_v1 bindings are test-only"
