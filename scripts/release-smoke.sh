#!/usr/bin/env bash
# End-to-end smoke of the release binary: build chio, generate role keys,
# start the trust service, check its health route, and shut it down.
# Every step fails the release gate on error. Runs in a private temporary
# directory that is removed on exit, together with the trust service.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trust_pid=""

cleanup() {
  if [[ -n "${trust_pid}" ]] && kill -0 "${trust_pid}" 2>/dev/null; then
    kill "${trust_pid}" 2>/dev/null || true
    wait "${trust_pid}" 2>/dev/null || true
  fi
  rm -rf "${work}"
}
trap cleanup EXIT

cargo build --locked -p chio-cli --bin chio --manifest-path "${root}/Cargo.toml"
chio="${root}/target/debug/chio"
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  chio="${CARGO_TARGET_DIR}/debug/chio"
fi
"${chio}" --version

# Per-role kernel seed files, as the README documents.
mkdir -m 700 "${work}/keys"
for role in receipt dispatch capability; do
  "${chio}" key generate --role "${role}" --out "${work}/keys/${role}.seed"
done
receipt_key="$("${chio}" key show --seed-file "${work}/keys/receipt.seed" | awk '$1 == "public_key" { print $2 }')"
if [[ "${receipt_key}" != pk1.* ]]; then
  echo "release smoke: chio key show printed no pk1 receipt key" >&2
  exit 1
fi

# Trust service on a free loopback port with a digest-only access config.
# shellcheck source=examples/_shared/trust-access.sh
source "${root}/examples/_shared/trust-access.sh"
control_secret="release-smoke-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
write_trust_access_config "${chio}" "${work}/trust-access.toml" "${control_secret}"
port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
"${chio}" trust serve --listen "127.0.0.1:${port}" \
  --access-config "${work}/trust-access.toml" \
  --trusted-receipt-key "${receipt_key}" >"${work}/trust.log" 2>&1 &
trust_pid=$!

healthy=""
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${port}/health" >"${work}/health.json" 2>/dev/null; then
    healthy=1
    break
  fi
  if ! kill -0 "${trust_pid}" 2>/dev/null; then
    break
  fi
  sleep 1
done
if [[ -z "${healthy}" ]]; then
  echo "release smoke: trust service never answered /health" >&2
  cat "${work}/trust.log" >&2
  exit 1
fi
cat "${work}/health.json"
echo "release smoke: passed"
