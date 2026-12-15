# Integrations

This directory holds the layers that wrap Chio's core crates for specific
third-party hosts and editors. The runtime logic lives in `crates/`; the code
here is the thin glue that turns a core crate into something a particular
platform can load.

## Contents

- `editors/`: editor extensions. `editors/zed-chio` is a workspace member.
- `required-agents/`: qualification harnesses for the host agents Chio must
  govern.

The registry-listed MCP server packaging (`chio-mcp-adapter-integration`) lives
with the other protocol crates in `crates/protocol/chio-mcp-adapter-integration`.

## Conventions

- Code in this tree must keep the same fail-closed posture as the core crates:
  if a policy, guard or receipt step fails, the request is denied.
- Integration wrappers should not fork core logic. They depend on the
  canonical crate under `crates/` and re-export or extend it.
