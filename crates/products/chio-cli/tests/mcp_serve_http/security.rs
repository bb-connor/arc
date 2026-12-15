use super::{mcp_security, ServerGuard};
use chio_test_support::ctx::TestUnwrap;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

pub(super) fn http_security_material(
    dir: &Path,
    script_path: &Path,
    startup_marker: Option<&Path>,
    observation_log: Option<&Path>,
) -> mcp_security::NativeMcpSecurityMaterial {
    static MATERIALS: OnceLock<
        Mutex<HashMap<PathBuf, Arc<OnceLock<mcp_security::NativeMcpSecurityMaterial>>>>,
    > = OnceLock::new();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .test_unwrap("secure remote MCP test directory permissions");
    }
    let canonical_dir = fs::canonicalize(dir).test_unwrap("canonicalize remote MCP test directory");
    let material = {
        let mut materials = MATERIALS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            materials
                .entry(canonical_dir.clone())
                .or_insert_with(|| Arc::new(OnceLock::new())),
        )
    };

    material
        .get_or_init(|| {
            let target_command = mcp_security::resolve_executable("/usr/bin/python3");
            let script_path =
                fs::canonicalize(script_path).test_unwrap("canonicalize mock MCP server script");
            let mut target_args = vec![script_path
                .to_str()
                .test_unwrap("mock MCP server path is UTF-8")
                .to_string()];
            let mut write_paths = Vec::new();
            for (flag, path) in [
                ("--startup-marker", startup_marker),
                ("--observation-log", observation_log),
            ] {
                let Some(path) = path else {
                    continue;
                };
                let mut options = fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                options
                    .open(path)
                    .test_unwrap("create private wrapped-server log");
                let path = fs::canonicalize(path).test_unwrap("canonicalize wrapped-server log");
                target_args.extend([
                    flag.to_string(),
                    path.to_str()
                        .test_unwrap("wrapped-server log UTF-8")
                        .to_string(),
                ]);
                write_paths.push(path);
            }
            let material = mcp_security::materialize_mcp_security(
                &canonical_dir.join("security"),
                Path::new(env!("CARGO_BIN_EXE_chio")),
                &target_command,
                &target_args,
                &canonical_dir,
                "wrapped-http-mock",
                "Wrapped HTTP Mock",
                "0.1.0",
                &write_paths,
            );
            // Discovery used the same signed command. Keep only the actual
            // edge's launches and traffic.
            for path in [startup_marker, observation_log].into_iter().flatten() {
                fs::write(path, b"").test_unwrap("clear discovery wrapped-server log");
            }
            material
        })
        .clone()
}

/// The edge kernel's Receipt, Dispatch and Capability role seed files in
/// `dir`, created once per directory as `chio key generate` would, and the
/// serve-http flags naming each file with its enrolled key.
pub(super) fn kernel_role_args(dir: &Path) -> Vec<String> {
    use chio_core::crypto::AuthorityRole;
    let mut args = Vec::new();
    for role in [
        AuthorityRole::Receipt,
        AuthorityRole::Dispatch,
        AuthorityRole::Capability,
    ] {
        let (path, key) = kernel_role_seed(dir, role);
        let name = role.as_str();
        args.push(format!("--kernel-{name}-seed-file"));
        args.push(
            path.to_str()
                .test_unwrap("kernel role seed path")
                .to_string(),
        );
        args.push(format!("--kernel-{name}-key"));
        args.push(key.to_text());
    }
    args
}

/// The edge kernel's enrolled Receipt key in `dir`: the key its receipts carry.
pub(super) fn kernel_receipt_key(dir: &Path) -> chio_core::crypto::PublicKey {
    kernel_role_seed(dir, chio_core::crypto::AuthorityRole::Receipt).1
}

fn kernel_role_seed(
    dir: &Path,
    role: chio_core::crypto::AuthorityRole,
) -> (PathBuf, chio_core::crypto::PublicKey) {
    use chio_keyring::seed_file::{RoleSeed, SeedBinding};
    let path = dir.join(format!("kernel-{}.seed", role.as_str()));
    let seed = if path.exists() {
        RoleSeed::parse(&fs::read(&path).test_unwrap("read kernel role seed"))
            .test_unwrap("parse kernel role seed")
    } else {
        chio_keyring::write_new_seed_file(&path, SeedBinding::Role(role))
            .test_unwrap("write kernel role seed")
    };
    (path, seed.public_key())
}

pub(super) fn spawn_secured_http_command(
    mut command: Command,
    dir: &Path,
    script_path: &Path,
    label: &str,
) -> ServerGuard {
    let startup_marker = command.get_envs().find_map(|(name, value)| {
        (name == "CHIO_MCP_STARTUP_MARKER_PATH")
            .then(|| value.map(PathBuf::from))
            .flatten()
    });
    let observation_log = command.get_envs().find_map(|(name, value)| {
        (name == "CHIO_MCP_OBSERVATION_LOG_PATH")
            .then(|| value.map(PathBuf::from))
            .flatten()
    });
    command.env_remove("CHIO_MCP_STARTUP_MARKER_PATH");
    command.env_remove("CHIO_MCP_OBSERVATION_LOG_PATH");
    let security = http_security_material(
        dir,
        script_path,
        startup_marker.as_deref(),
        observation_log.as_deref(),
    );
    command
        .current_dir(dir)
        .args([
            "--server-version",
            "0.1.0",
            "--signed-manifest",
            security
                .signed_manifest_path
                .to_str()
                .test_unwrap("signed manifest path"),
            "--manifest-public-key",
            &security.manifest_public_key,
            "--cage-policy",
            security
                .cage_policy_path
                .to_str()
                .test_unwrap("cage policy path"),
            "--cage-policy-signer",
            &security.cage_policy_signer,
        ])
        .args(kernel_role_args(dir))
        .args([
            "--",
            security
                .target_command
                .to_str()
                .test_unwrap("MCP target command path"),
        ])
        .args(&security.target_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = command
        .spawn()
        .unwrap_or_else(|error| panic!("{label}: {error}"));
    ServerGuard { child }
}
