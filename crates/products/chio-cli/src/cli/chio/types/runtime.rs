use clap::Subcommand;
use std::path::PathBuf;

#[derive(Subcommand)]
pub(crate) enum ChioRuntimeCommands {
    /// Sign a strict runtime trust input from verifier-owned local material.
    SignTrustInput {
        /// Runtime trust input body JSON.
        #[arg(long, value_name = "PATH")]
        body: PathBuf,

        /// Existing `operator_config` role seed file (`chio key generate --role operator_config`).
        #[arg(long = "signing-seed-file", value_name = "PATH")]
        signing_seed_file: PathBuf,

        /// Output path for signed runtime trust input JSON.
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
    },

    /// Run production local Chio runtime orchestration checks.
    Orchestrate {
        #[command(subcommand)]
        command: ChioRuntimeOrchestrateCommands,
    },

    /// Run local Chio runtime operations supervision checks.
    Ops {
        #[command(subcommand)]
        command: ChioRuntimeOpsCommands,
    },

    /// Generate a local loopback runtime scenario report.
    RunLoopback {
        /// Runtime loopback scenario JSON.
        #[arg(long, value_name = "PATH")]
        scenario: PathBuf,

        /// Owner-only `chio.attest-loopback.role-seeds.v1` file: one seed
        /// per loopback role holder.
        #[arg(long, value_name = "PATH")]
        role_seeds_file: PathBuf,

        /// Static proof package used as the parity baseline.
        #[arg(
            long = "static-package",
            value_name = "PATH",
            requires = "static_report"
        )]
        static_package: Option<PathBuf>,

        /// Static verifier report used as the parity baseline.
        #[arg(
            long = "static-report",
            value_name = "PATH",
            requires = "static_package"
        )]
        static_report: Option<PathBuf>,

        /// Directory for local runtime stores.
        #[arg(long = "store-dir", value_name = "PATH")]
        store_dir: PathBuf,

        /// Scenario evaluation time in Unix milliseconds.
        #[arg(long)]
        now_unix_ms: u64,

        /// Output directory for generated runtime evidence.
        #[arg(long = "out-dir", value_name = "PATH")]
        out_dir: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum ChioRuntimeOpsCommands {
    /// Supervise local runtime operations and emit aggregate status.
    Supervise {
        #[arg(long = "supervisor-profile", value_name = "PATH")]
        supervisor_profile: PathBuf,

        #[arg(long, value_name = "PATH")]
        store: PathBuf,

        #[arg(long = "evidence-root", value_name = "DIR")]
        evidence_root: PathBuf,

        #[arg(long = "provider-bindings", value_name = "PATH")]
        provider_bindings: Option<PathBuf>,

        #[arg(long)]
        now_unix_ms: u64,

        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Run one bounded local scheduler tick.
    Tick {
        #[arg(long = "supervisor-profile", value_name = "PATH")]
        supervisor_profile: PathBuf,

        #[arg(long, value_name = "PATH")]
        store: PathBuf,

        #[arg(long = "evidence-root", value_name = "DIR")]
        evidence_root: PathBuf,

        #[arg(long = "owner-id")]
        owner_id: String,

        #[arg(long)]
        now_unix_ms: u64,

        #[arg(long = "max-runs")]
        max_runs: u64,

        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Summarize local runtime operations status.
    Status {
        #[arg(long = "supervisor-profile", value_name = "PATH")]
        supervisor_profile: PathBuf,

        #[arg(long, value_name = "PATH")]
        store: PathBuf,

        #[arg(long = "evidence-root", value_name = "DIR")]
        evidence_root: PathBuf,

        #[arg(long = "provider-bindings", value_name = "PATH")]
        provider_bindings: Option<PathBuf>,

        #[arg(long)]
        now_unix_ms: Option<u64>,

        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Dry-run local recovery classification for a runtime run.
    RecoveryDrill {
        #[arg(long = "supervisor-profile", value_name = "PATH")]
        supervisor_profile: PathBuf,

        #[arg(long = "run-id")]
        run_id: String,

        #[arg(long, value_name = "PATH")]
        store: PathBuf,

        #[arg(long = "evidence-root", value_name = "DIR")]
        evidence_root: PathBuf,

        #[arg(long)]
        now_unix_ms: u64,

        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Verify local runtime evidence sink health for one run.
    EvidenceHealth {
        #[arg(long = "supervisor-profile", value_name = "PATH")]
        supervisor_profile: PathBuf,

        #[arg(long = "run-id")]
        run_id: String,

        #[arg(long, value_name = "PATH")]
        store: PathBuf,

        #[arg(long = "evidence-root", value_name = "DIR")]
        evidence_root: PathBuf,

        #[arg(long)]
        now_unix_ms: Option<u64>,

        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Verify static local provider bindings.
    ProviderHealth {
        #[arg(long = "supervisor-profile", value_name = "PATH")]
        supervisor_profile: PathBuf,

        #[arg(long = "provider-bindings", value_name = "PATH")]
        provider_bindings: PathBuf,

        #[arg(long)]
        now_unix_ms: Option<u64>,

        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Plan runtime artifact retention without mutating evidence.
    Retention {
        #[command(subcommand)]
        command: ChioRuntimeOpsRetentionCommands,
    },
}

#[derive(Subcommand)]
pub(crate) enum ChioRuntimeOpsRetentionCommands {
    /// Plan dry-run runtime artifact retention.
    Plan {
        #[arg(long = "retention-profile", value_name = "PATH")]
        retention_profile: PathBuf,

        #[arg(long, value_name = "PATH")]
        store: PathBuf,

        #[arg(long = "evidence-root", value_name = "DIR")]
        evidence_root: PathBuf,

        #[arg(long)]
        now_unix_ms: u64,

        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum ChioRuntimeOrchestrateCommands {
    /// Validate a runtime orchestration profile.
    Lint {
        /// Runtime orchestration profile JSON.
        #[arg(long, value_name = "PATH")]
        profile: PathBuf,

        /// Output path for schema-valid status report JSON.
        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Build a local runtime orchestration plan.
    Plan {
        /// Runtime orchestration profile JSON.
        #[arg(long, value_name = "PATH")]
        profile: PathBuf,

        /// Runtime run contract JSON.
        #[arg(long = "run-contract", value_name = "PATH")]
        run_contract: PathBuf,

        /// SQLite runtime orchestration store path.
        #[arg(long, value_name = "PATH")]
        store: PathBuf,

        /// Runtime evidence directory.
        #[arg(long = "evidence-dir", value_name = "DIR")]
        evidence_dir: PathBuf,

        /// Plan time in Unix milliseconds.
        #[arg(long)]
        now_unix_ms: u64,

        /// Output path for orchestration plan JSON.
        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Record a local runtime orchestration run from verifier-accepted evidence.
    Run {
        /// Runtime orchestration profile JSON.
        #[arg(long, value_name = "PATH")]
        profile: PathBuf,

        /// Runtime run contract JSON.
        #[arg(long = "run-contract", value_name = "PATH")]
        run_contract: PathBuf,

        /// SQLite runtime orchestration store path.
        #[arg(long, value_name = "PATH")]
        store: PathBuf,

        /// Runtime evidence directory produced by run-loopback.
        #[arg(long = "evidence-dir", value_name = "DIR")]
        evidence_dir: PathBuf,

        /// Run time in Unix milliseconds.
        #[arg(long)]
        now_unix_ms: u64,

        /// Output path for orchestration run report JSON.
        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Build a local runtime orchestration resume plan.
    Resume {
        /// Runtime orchestration profile JSON.
        #[arg(long, value_name = "PATH")]
        profile: PathBuf,

        /// Runtime orchestration resume plan input JSON.
        #[arg(long = "resume-plan", value_name = "PATH")]
        resume_plan: PathBuf,

        /// SQLite runtime orchestration store path.
        #[arg(long, value_name = "PATH")]
        store: PathBuf,

        /// Runtime evidence directory.
        #[arg(long = "evidence-dir", value_name = "DIR")]
        evidence_dir: PathBuf,

        /// Resume time in Unix milliseconds.
        #[arg(long)]
        now_unix_ms: u64,

        /// Output path for resolved resume plan JSON.
        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Summarize local runtime orchestration state.
    Status {
        /// Runtime orchestration profile JSON.
        #[arg(long, value_name = "PATH")]
        profile: PathBuf,

        /// SQLite runtime orchestration store path.
        #[arg(long, value_name = "PATH")]
        store: PathBuf,

        /// Runtime evidence directory.
        #[arg(long = "evidence-dir", value_name = "DIR")]
        evidence_dir: PathBuf,

        /// Status time in Unix milliseconds. Defaults to current wall time.
        #[arg(long)]
        now_unix_ms: Option<u64>,

        /// Output path for status report JSON.
        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },

    /// Compare repeated local runtime proof regeneration outputs.
    Drift {
        /// Runtime orchestration profile JSON.
        #[arg(long, value_name = "PATH")]
        profile: PathBuf,

        /// Directory containing per-run runtime evidence directories.
        #[arg(long = "runs-dir", value_name = "DIR")]
        runs_dir: PathBuf,

        /// Inclusive lower time bound in Unix milliseconds.
        #[arg(long)]
        since_unix_ms: u64,

        /// Inclusive upper time bound in Unix milliseconds.
        #[arg(long)]
        until_unix_ms: u64,

        /// Output path for proof drift report JSON.
        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },
}
