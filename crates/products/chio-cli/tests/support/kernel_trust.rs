// Enrolled kernel identity for integration tests that start `trust serve`
// with a receipt database or cluster peers. Nothing is enrolled implicitly,
// so a test enrolls the kernel whose receipts it expects to be admitted.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use chio_core::crypto::Keypair;

const ENROLLED_KERNEL_SEED: [u8; 32] = [0x6b; 32];

/// The kernel key the tests enroll.
pub(crate) fn enrolled_kernel() -> Keypair {
    Keypair::from_seed(&ENROLLED_KERNEL_SEED)
}

/// `--trusted-kernel-key` for [`enrolled_kernel`].
pub(crate) fn enrolled_kernel_args() -> [String; 2] {
    [
        "--trusted-kernel-key".to_string(),
        enrolled_kernel().public_key().to_hex(),
    ]
}

/// Give a durable-admission kernel host the enrolled identity. The host loads
/// the seed beside its admission database instead of creating a new one.
/// Call before the host first opens that database.
pub(crate) fn provision_enrolled_durable_admission_kernel(admission_db: &Path) {
    let mut name = admission_db
        .file_name()
        .expect("admission database path names a file")
        .to_os_string();
    name.push(".kernel.seed");
    let seed_path: PathBuf = admission_db.with_file_name(name);
    // A restarted host reuses the identity provisioned on first start.
    if seed_path.exists() {
        return;
    }
    write_private(&seed_path, enrolled_kernel().seed_hex().as_bytes());
}

fn write_private(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).expect("create private kernel seed");
    file.write_all(bytes).expect("write private kernel seed");
    file.sync_all().expect("sync private kernel seed");
}
