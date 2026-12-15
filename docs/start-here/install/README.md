# Install Chio

Install the signed release with the installer:

```bash
curl -fsSL https://www.chio.computer/install.sh | sh
chio --help
```

The installer downloads the release archive for your platform from the
`backbay-labs/chio` GitHub release and checks its SHA-256 checksum. To
authenticate the signature as well, follow [VERIFY.md](VERIFY.md). Pin a version
with `CHIO_VERSION`, for example `CHIO_VERSION=0.2.0`.

To build from source instead, install Rust with `rustup` and the Protocol
Buffers compiler (`protoc`) first; the checkout's `rust-toolchain.toml` selects
Rust.

```bash
git clone https://github.com/backbay-labs/chio.git
cd chio
cargo build --locked --release -p chio-cli --bin chio
export PATH="$PWD/target/release:$PATH"
chio --help
```

For the process host with Python and Node workers, use the
[process preview guide](PROCESS_PREVIEW.md). It builds from the same checkout.

## Release status

The current release is `v0.2.0`, the post-quantum release: every Chio signature
is ML-DSA-87. It is published as a signed GitHub release on `backbay-labs/chio`,
and the website installer serves it. Releases before 1.0 carry no format
compatibility with each other; see
[Format Stability](../../release/FORMAT_STABILITY.md).

> **Deprecated artifacts.** Do not use the `v0.1.0` GitHub release, the `0.1.0`
> packages on npm (`@chio-protocol/*`) and PyPI (`chio-sdk`), or the `chio-*`
> 0.1.x crates on crates.io. They predate the post-quantum cutover, do not match
> the current protocol, receipt format or CLI, and are unsigned under the
> [VERIFY.md](VERIFY.md) policy.

## Release distribution contract

The binary, checksum, container and Homebrew pages describe the contract a
preview must satisfy before those install paths are advertised. They are not
publication evidence.

- Signer policy and verification: [VERIFY.md](VERIFY.md)
- Planned binary and image shape: [BINARY_DISTRIBUTION.md](./BINARY_DISTRIBUTION.md)
- Planned Homebrew formula flow: [homebrew.md](./homebrew.md)
- Format stability rule: [../release/FORMAT_STABILITY.md](../../release/FORMAT_STABILITY.md)
- Repo-local Docker demo stack: [../../examples/docker/README.md](../../../examples/docker/README.md)
- Proof Room quickstart smoke: [../start-here/PROOF_ROOM_QUICKSTART.md](../PROOF_ROOM_QUICKSTART.md)

## Next Step

After install, choose the supported path that matches your use case:

1. Guided walkthrough: [../PROGRESSIVE_TUTORIAL.md](../PROGRESSIVE_TUTORIAL.md)
2. MCP migration and coding agents: [../guides/MIGRATING-FROM-MCP.md](../../guides/MIGRATING-FROM-MCP.md)
3. Web backends: [../guides/WEB_BACKEND_QUICKSTART.md](../../guides/WEB_BACKEND_QUICKSTART.md)
4. Native Chio servers: [../NATIVE_ADOPTION_GUIDE.md](../NATIVE_ADOPTION_GUIDE.md)
