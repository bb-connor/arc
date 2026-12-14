//! One independent test enrollment for initialization, restarts and journal verification.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use chio_control_plane::{load_role_seed, read_private_signing_custody, SeedBinding};
use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, PUBLIC_KEY_TEXT_LEN};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};
use chio_process::{ContainerLaunchRecord, SignedContainerLaunchRecord};

use super::Host;

const RECEIPT_SEED: [u8; 32] = [84; 32];

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
    file.write_all(bytes)?;
    file.sync_all()
}

pub(super) struct Enrollment {
    pub(super) trust: ReceiptTrustSource,
    pin: PublicKey,
}

impl Enrollment {
    pub(super) fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let pin = Keypair::from_seed(&RECEIPT_SEED).public_key();
        let roles = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, pin.clone())])?;
        let keys = TrustedKernelKeys::new([pin.clone()], &roles)?;
        Ok(Self {
            trust: ReceiptTrustSource::fixed(keys),
            pin,
        })
    }

    pub(super) fn provision(&self, state: &Path) -> Result<(), Box<dyn std::error::Error>> {
        DirBuilder::new().mode(0o700).create(state)?;
        assert_eq!(fs::metadata(state)?.permissions().mode() & 0o777, 0o700);
        let seed_path = state.join("authority.db.kernel.seed");
        let binding_path = state.join("authority.db.kernel.pub");
        let mut seed = zeroize::Zeroizing::new(Vec::with_capacity(
            chio_keyring::seed_file::SEED_FILE_MAX_BYTES,
        ));
        seed.extend_from_slice(b"chio-seed.v1 receipt ");
        for byte in RECEIPT_SEED {
            write!(seed, "{byte:02x}")?;
        }
        seed.push(b'\n');
        write_private(&seed_path, &seed)?;
        let binding = self.pin.to_text();
        write_private(&binding_path, binding.as_bytes())?;

        let slot = load_role_seed(&seed_path, SeedBinding::Role(AuthorityRole::Receipt))?;
        assert_eq!(slot.key_id(), self.pin.id());
        assert!(slot.public_key().as_bytes() == self.pin.as_bytes());
        let stored = read_private_signing_custody(&binding_path, PUBLIC_KEY_TEXT_LEN)?;
        assert_eq!(stored.as_slice(), binding.as_bytes());
        Ok(())
    }

    pub(super) fn launch_records(
        &self,
        state: &Path,
    ) -> Result<Vec<ContainerLaunchRecord>, Box<dyn std::error::Error>> {
        // Keep the host lease for the read. Only the preselected Receipt
        // key may verify the journal, even after the host is reopened.
        let _host = Host::open(state, true, &self.trust)?;
        let db = rusqlite::Connection::open(state.join("runner.db"))?;
        let mut statement = db.prepare(
            "SELECT attempt,record FROM run_container_launches WHERE process='root' ORDER BY attempt",
        )?;
        let mut records = Vec::new();
        for row in statement.query_map([], |row| {
            Ok((row.get::<_, u32>(0)?, row.get::<_, String>(1)?))
        })? {
            let (attempt, encoded) = row?;
            let signed: SignedContainerLaunchRecord = serde_json::from_str(&encoded)?;
            assert_eq!(signed.signer, self.pin.id());
            let record = signed.verify(&self.pin)?;
            assert_eq!(record.process_id, "root");
            assert_eq!(record.attempt, attempt);
            records.push(record.clone());
        }
        Ok(records)
    }
}
