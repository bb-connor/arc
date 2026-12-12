# Enforced native launches in examples

Native MCP tools launch only under a signed reference-runtime policy bound to a
registered enterprise migration ledger head.
The shared shell helper, Python process SDK helper, Docker entrypoint and native
conformance runner all use the same explicit operator configuration:

| Variable | Required value |
| --- | --- |
| `CHIO_CAGE_INIT` | Absolute path to the reviewed static `chio-cage-init` executable for this host. |
| `CHIO_RECEIPT_ANCHOR_ROOT` | Absolute path to the independently provisioned receipt rollback anchor directory. |
| `CHIO_CAGE_READ_PATHS_FILE` | Absolute path to a UTF-8 file listing reviewed absolute read paths, one per line. Empty lines are skipped. |
| `CHIO_CAGE_RUNTIME_FILES_FILE` | Absolute path to a UTF-8 file listing the loader, shared objects and interpreter files a dynamic target retains, one per line, each also a read path. Required by the shell helper, where a static target uses an empty file. |
| `CHIO_CAGE_SYSCALL_PROFILE` | `native-minimal-v1` for a static target or `native-standard-v1` for a dynamic interpreter. Required by the shell helper; the Python helper defaults to the minimal profile. |

Follow the [reference runtime deployment](../../deploy/reference-runtime/README.md)
for helper, execution identity, storage and Linux enforcement requirements.
The receipt anchor must satisfy the native store's independent-filesystem and
private-directory checks. The read-grants file is operator input, not a script;
its lines are passed as literal `--read-path` arguments. Include the specific
interpreter, shared-library and module paths a dynamic target needs. Prefer the
static reference tools when a Python runtime is unnecessary. Only read grants
and runtime files are synthesized by these helpers; networked or write-capable
tools require an operator policy that explicitly supports those effects.

With those variables exported on a qualified host, invoke the existing helper:

```bash
source scripts/lib/provision-mcp-launch.sh
chio_provision_mcp_launch "$(command -v chio)" "$PWD/reader-security" \
  reference-reader "Reference Reader" 1 "$PWD" \
  /absolute/path/to/chio-tool-repo-reader --root /absolute/reviewed/repository
```

The helper uses `security provision-reference-runtime` and
confines live tool discovery. It binds the invoking user with its supplementary
groups, binds every target argument that names a regular file as a read path
and retained runtime file at its canonical path, and signs an artifact bound
equal to the largest retained artifact. It preserves existing signed material and asks
the provisioner to revalidate it on restart. A changed executable or contract
requires deliberate new provisioning; the helper does not delete old authority
or replace it with a weaker launch mode.

The Python `provision_native_demo` helper uses the same configuration and returns
the signed policy path and signer to the process host. Its separate `environment`
argument still controls the provisioning subprocess environment. The operator
configuration is read by the calling Python process before that subprocess runs.

For a static tool using an authenticated prepared broker stream,
`chio_process.broker_launch.provision_brokered_demo` instead requires explicit
`tools_fixture` and `broker_binding` files. It provisions the reviewed manifest
without live discovery, filesystem grants or provider environment inheritance.
The process host still requires the original signed broker request and durable
admission. This helper alone does not integrate Docker or a model provider.

Discovery excludes the provisioner's output, runtime authority and receipt anchor
paths. Retained launch policies exclude runtime authority and anchors. A staging
output directory may be removed after deploying the signed artifacts; it is not
a retained runtime dependency. Read grants must fit the 64-resource policy bound;
a recursive `/usr` grant is not a qualified interpreter dependency closure.

## Bounded Python applications and SQLite

`scripts/prepare-native-python-runtime.py` captures the selected standard-library
archive, isolated import path, extensions and ELF libraries. Set
`CHIO_CAGE_RUNTIME_FILES_FILE` to its runtime-file manifest,
`CHIO_CAGE_READ_PATHS_FILE` to its exact read inventory and
`CHIO_CAGE_SYSCALL_PROFILE=native-standard-v1`. Do not replace that inventory
with a recursive system or checkout grant.

`chio_process.python_application` captures explicitly named application modules
in a deterministic archive. Provision the returned isolated Python command and
content-bound runtime file. Capture rejects writable, aliased and replaced
inputs. SQLite consumers initialize their database and PERSIST journal outside
the cage, then request read and write access to those two exact files. Serving
opens an existing database; no containing-directory write is granted. The
standard profile allows the audited positioned-write, synchronization, effective
UID and SQLite lock operations; it continues to deny network creation and
unbounded descriptor manipulation.

## Prepared provider and repository consumers

The `prepared-native-broker` CI action builds `chio-docker-adapter`,
`chio-repository-adapter`, the static `chio-broker-mcp` proxy and the native
qualification service helper. The mini-SWE campaigns require their absolute
paths in `CHIO_DOCKER_ADAPTER`, `CHIO_REPOSITORY_ADAPTER`,
`CHIO_BROKER_MCP_TOOL` and `CHIO_BROKER_TEST_BINARY`, respectively.
The last binary provisions disposable qualification identities; production
operators supply their own retained authority and independently pinned policies.

Only prepared proxy streams enter cages. Host-owned TLS transports retain
provider secrets and Docker authority. They take their configuration from
`chio-tls` `Profile::External`; the provider's PKI is boundary-register row 12
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 16). Repository exports retain original
command envelopes and bind them to signed requests and receipt content hashes.
See the [session contract](../../sdks/python/chio-mini-swe/SESSION.md).

## Native qualification fixtures

Build the helper for the static musl target and install an executable copy with
mode 0755. A dynamically linked or group-writable cache artifact cannot be used
as the enforced helper. The `enforced-native-fixture` CI action performs the
privileged discovery probe before preparing consumer inputs.

`scripts/prepare-enforced-native-fixture.py` requires `--anchor-parent` to name an
existing independently mounted filesystem. CI uses `/dev/shm` for disposable
qualification. Persistent worker qualification uses its retained anchor volume.
The script creates a private child directory and rejects anchors on the runtime
filesystem; it never formats or mounts a device.

Process-host recovery qualification uses the static
`chio-reference-tools` example `process-report-fixture`. Build it for
`x86_64-unknown-linux-musl`, install a mode-0755 copy, and set
`CHIO_PROCESS_REPORT_TOOL` to its absolute path. Its read-grants file is empty:
each invocation supplies only exact source/control file reads and an exact
output-file write. The fixture persists effects with `fsync` before the recovery
campaign kills the owner. Python orchestrates the campaign outside the cage.

The September 29 OCI campaign passed discovery and both process recovery tests,
including denied descriptor duplication and denied clearing of close-on-exec.
See the [execution record](../reviews/2026-09-29-native-consumers-acp-errors-openapi-execution.md)
for source identity, terminal evidence and the still-open mini-SWE transports.

For containers, the helper, grants and anchor paths must exist inside the
container with the required ownership, independent storage and enforcement
support. The Docker example's `enforced-native` profile requires a qualified
host override. The default Compose topology starts the trust service and proof
viewer without attempting an unconfigured native launch.

Argument-builder and rejection tests establish local configuration behavior.
They do not qualify a native host, container confinement, protocol conformance
campaign or secure-swarm deployment. Existing historical demo results do not
substitute for those checks against the current runtime.
