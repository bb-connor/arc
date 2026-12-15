# Integrations

This directory holds the layers that wrap Chio's core crates for specific
third-party hosts and editors. The runtime logic lives in `crates/`; the code
here is the thin glue that turns a core crate into something a particular
platform can load.

## Contents

- `mcp-adapter/` (`chio-mcp-adapter-integration`, a Cargo workspace member):
  the distribution packaging for Chio's registry-listed MCP server. It extends
  the core MCP edge transport with Streamable HTTP, OAuth 2.1 + PKCE, and
  RFC 9728 Protected Resource Metadata. The core MCP edge transport lives in
  `crates/protocol/chio-mcp-edge`.
- `editors/`: editor extensions. `editors/zed-chio` is a workspace member.
- `required-agents/`: qualification harnesses for the host agents Chio must
  govern.

## Conventions

- Code in this tree must keep the same fail-closed posture as the core crates:
  if a policy, guard or receipt step fails, the request is denied.
- Integration wrappers should not fork core logic. They depend on the
  canonical crate under `crates/` and re-export or extend it.
