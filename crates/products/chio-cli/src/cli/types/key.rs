use std::path::PathBuf;

use clap::Subcommand;

/// `chio key` (card w8k). A seed comes only from a file named by an option
/// ending `-seed-file`; no option has an environment form.
#[derive(Subcommand)]
pub(crate) enum KeyCommands {
    /// Create a new owner-only role seed file. Never overwrites.
    Generate {
        /// One of the signing role names, or key_log_bootstrap.
        #[arg(long, value_parser = parse_seed_binding)]
        role: chio_keyring::seed_file::SeedBinding,
        /// The new seed file. Its directory must exist.
        #[arg(long)]
        out: PathBuf,
    },
    /// Show the key id, binding and public key of a seed file, or the key id
    /// of a public key.
    Show {
        #[arg(
            long,
            conflicts_with = "public_key",
            required_unless_present = "public_key"
        )]
        seed_file: Option<PathBuf>,
        /// A public key in pk1. text form.
        #[arg(long)]
        public_key: Option<String>,
    },
    /// Check a prepared key-log event and sign one of its authorizations.
    Authorize {
        /// The prepared-event file.
        #[arg(long)]
        event: PathBuf,
        /// The public chio.key-log.policy.v1 document.
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, value_enum)]
        slot: KeySlot,
        /// The authorizer's own seed file.
        #[arg(long)]
        seed_file: PathBuf,
        /// The recovery authorizer id (the recovery slot only).
        #[arg(long)]
        authorizer_id: Option<String>,
        /// The new detached authorization file.
        #[arg(long)]
        out: PathBuf,
    },
    /// Prepare the next event of a local key log and write it to a new
    /// public file. Signs nothing.
    Prepare {
        /// The local key-log store. Absent only for an enrol (Genesis).
        #[arg(long)]
        store: PathBuf,
        /// The public chio.key-log.policy.v1 document.
        #[arg(long)]
        policy: PathBuf,
        /// The new prepared-event file.
        #[arg(long)]
        out: PathBuf,
        #[command(subcommand)]
        event: KeyEvent,
    },
    /// Append a prepared event with its detached authorizations to the
    /// local key log, signed by the log's operator. Refused, with nothing
    /// written, for a stale position or a missing, foreign or wrong-slot
    /// authorization.
    Submit {
        /// The local key-log store.
        #[arg(long)]
        store: PathBuf,
        /// The public chio.key-log.policy.v1 document.
        #[arg(long)]
        policy: PathBuf,
        /// The log operator's existing key_log_operator role seed file.
        #[arg(long)]
        operator_seed_file: PathBuf,
        /// The prepared-event file.
        #[arg(long)]
        event: PathBuf,
        /// A detached authorization file. Repeat for each slot.
        #[arg(long = "authorization")]
        authorizations: Vec<PathBuf>,
    },
}

/// The event `chio key prepare` builds.
#[derive(Subcommand)]
pub(crate) enum KeyEvent {
    /// Genesis for a new leaf key.
    Enrol {
        #[arg(long, value_name = "PK1_PUBLIC_KEY")]
        public_key: String,
        #[arg(long)]
        verify_until: Option<u64>,
    },
    /// Rotate from the active key to a new key.
    Rotate {
        #[arg(long, value_name = "PK1_PUBLIC_KEY")]
        public_key: String,
    },
    /// Abort the pending rotation.
    AbortRotation {
        /// The recovery policy, when the recovery quorum aborts.
        #[arg(long)]
        recovery_policy_id: Option<String>,
    },
    /// Retire a non-active key.
    Retire {
        #[arg(long)]
        key_id: String,
    },
    /// Revoke a non-active key.
    Revoke {
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        reason: String,
    },
    /// Suspend the active key by the recovery quorum.
    Suspend {
        #[arg(long)]
        recovery_policy_id: String,
        #[arg(long)]
        reason: String,
    },
    /// Recover to a new key by the recovery quorum.
    Recover {
        #[arg(long, value_name = "PK1_PUBLIC_KEY")]
        public_key: String,
        #[arg(long)]
        recovery_policy_id: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum KeySlot {
    Bootstrap,
    OldKey,
    NewKey,
    ActiveKey,
    Recovery,
}

impl KeySlot {
    pub(crate) const fn authorize_slot(self) -> chio_control_plane::key_admin::AuthorizeSlot {
        use chio_control_plane::key_admin::AuthorizeSlot;
        match self {
            Self::Bootstrap => AuthorizeSlot::Bootstrap,
            Self::OldKey => AuthorizeSlot::OldKey,
            Self::NewKey => AuthorizeSlot::NewKey,
            Self::ActiveKey => AuthorizeSlot::ActiveKey,
            Self::Recovery => AuthorizeSlot::Recovery,
        }
    }
}

/// The closed set: the 40 role names, or `key_log_bootstrap`.
fn parse_seed_binding(value: &str) -> Result<chio_keyring::seed_file::SeedBinding, String> {
    use chio_core::crypto::AuthorityRole;
    use chio_keyring::seed_file::SeedBinding;

    if value == SeedBinding::KeyLogBootstrap.as_str() {
        return Ok(SeedBinding::KeyLogBootstrap);
    }
    AuthorityRole::ALL
        .into_iter()
        .find(|role| role.as_str() == value)
        .map(SeedBinding::Role)
        .ok_or_else(|| {
            let names: Vec<&str> = AuthorityRole::ALL
                .iter()
                .map(|role| role.as_str())
                .chain([SeedBinding::KeyLogBootstrap.as_str()])
                .collect();
            format!(
                "unknown role {value:?}; expected one of: {}",
                names.join(", ")
            )
        })
}
