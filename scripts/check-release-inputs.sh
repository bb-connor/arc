#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

matches=()
while IFS= read -r path; do
  case "${path}" in
    */__pycache__/*|*.pyc|*.pyo|*.pyd|sdks/python/chio-py/build/*|sdks/python/chio-py/src/*.egg-info|sdks/python/chio-py/src/*.egg-info/*|sdks/typescript/chio-ts/dist/*|sdks/typescript/chio-ts/node_modules/*|crates/products/chio-cli/dashboard/dist/*|crates/products/chio-cli/dashboard/node_modules/*|tests/conformance/results/generated/*|tests/conformance/reports/generated/*)
      matches+=("${path}")
      ;;
  esac
done < <(git ls-files)

if ((${#matches[@]} > 0)); then
  echo "tracked generated or cache artifacts must not be part of release inputs:" >&2
  printf '  %s\n' "${matches[@]}" >&2
  exit 1
fi

if ! grep -qF "m08_internal_readiness_draft:" releases.toml; then
  echo "release-audit evidence must use the m08_internal_readiness_draft key" >&2
  exit 1
fi

echo "release input inventory clean"
