// Dispatch handlers for the `chio pki` command group.

use super::*;

const SECS_PER_DAY: u64 = 24 * 60 * 60;
const ROOT_KEY_MAX_BYTES: usize = 64 * 1024;
const PINNED_LEAF_MAX_DAYS: u64 = 90;

pub(crate) fn dispatch_pki(command: PkiCommands, json_output: bool) -> Result<(), CliError> {
    match command {
        PkiCommands::InitRoot {
            common_name,
            validity_days,
            out_cert,
            out_key,
        } => {
            refuse_existing(&[&out_cert, &out_key])?;
            let validity_secs = days_to_secs(validity_days)?;
            let now = unix_now()?;
            let root =
                chio_pki::RootCa::generate(&common_name, now, validity_secs).map_err(pki_error)?;
            write_key_then_public(
                &out_key,
                root.private_key_pem().as_bytes(),
                &out_cert,
                root.certificate_pem().as_bytes(),
            )?;
            let not_after = now.checked_add(validity_secs).ok_or_else(time_range)?;
            print_issued(
                json_output,
                &out_cert,
                &out_key,
                not_after,
                &root.certificate_sha256(),
            )
        }
        PkiCommands::IssueLeaf {
            root_cert,
            root_key,
            dns_names,
            ip_addresses,
            usage,
            validity_days,
            out_cert,
            out_key,
        } => {
            refuse_existing(&[&out_cert, &out_key])?;
            let request = chio_pki::LeafRequest {
                dns_names,
                ip_addresses,
                usage: usage.into(),
                validity_secs: days_to_secs(validity_days)?,
            };
            let key_pem =
                chio_control_plane::read_private_signing_custody(&root_key, ROOT_KEY_MAX_BYTES)?;
            let key_pem = std::str::from_utf8(&key_pem).map_err(|_| {
                CliError::Other("the root private key file is not PEM text".to_owned())
            })?;
            let root_cert_pem = std::fs::read_to_string(&root_cert)?;
            let root = chio_pki::RootCa::from_pem(&root_cert_pem, key_pem).map_err(pki_error)?;
            let leaf = root.issue_leaf(&request, unix_now()?).map_err(pki_error)?;
            let chain = format!("{}{}", leaf.certificate_pem, root.certificate_pem());
            write_key_then_public(
                &out_key,
                leaf.private_key_pem.as_bytes(),
                &out_cert,
                chain.as_bytes(),
            )?;
            print_issued(
                json_output,
                &out_cert,
                &out_key,
                leaf.not_after,
                &leaf.certificate_sha256(),
            )
        }
        PkiCommands::PinnedLeaf {
            dns_names,
            ip_addresses,
            validity_days,
            out_cert,
            out_key,
        } => {
            if !(1..=PINNED_LEAF_MAX_DAYS).contains(&validity_days) {
                return Err(CliError::Other(format!(
                    "--validity-days {validity_days} is outside 1 to {PINNED_LEAF_MAX_DAYS}"
                )));
            }
            if dns_names.is_empty() && ip_addresses.is_empty() {
                return Err(pki_error(chio_pki::PkiError::NoSubjectName));
            }
            refuse_existing(&[&out_cert, &out_key])?;
            let request = chio_pki::LeafRequest {
                dns_names,
                ip_addresses,
                usage: chio_pki::LeafUsage::Server,
                validity_secs: days_to_secs(validity_days)?,
            };
            let leaf = chio_pki::self_signed_leaf(&request, unix_now()?).map_err(pki_error)?;
            write_key_then_public(
                &out_key,
                leaf.private_key_der.secret_pkcs8_der(),
                &out_cert,
                leaf.certificate_der.as_ref(),
            )?;
            let pin = leaf.certificate_sha256();
            if json_output {
                return print_issued(true, &out_cert, &out_key, leaf.not_after, &pin);
            }
            println!("{}", hex::encode(pin));
            Ok(())
        }
        PkiCommands::PublicCsr {
            dns_names,
            out_key,
            out_csr,
        } => {
            refuse_existing(&[&out_csr, &out_key])?;
            let request = chio_pki::public_listener_request(&dns_names).map_err(pki_error)?;
            write_key_then_public(
                &out_key,
                request.private_key_pem.as_bytes(),
                &out_csr,
                request.csr_pem.as_bytes(),
            )?;
            if json_output {
                let report = serde_json::json!({
                    "certificateRequest": out_csr,
                    "privateKey": out_key,
                });
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("wrote certificate request {}", out_csr.display());
                println!("wrote private key {}", out_key.display());
            }
            Ok(())
        }
    }
}

impl From<PkiLeafUsage> for chio_pki::LeafUsage {
    fn from(usage: PkiLeafUsage) -> Self {
        match usage {
            PkiLeafUsage::Server => Self::Server,
            PkiLeafUsage::Client => Self::Client,
            PkiLeafUsage::Both => Self::ServerAndClient,
        }
    }
}

fn pki_error(error: chio_pki::PkiError) -> CliError {
    CliError::Other(error.to_string())
}

fn time_range() -> CliError {
    pki_error(chio_pki::PkiError::Time)
}

fn days_to_secs(days: u64) -> Result<u64, CliError> {
    days.checked_mul(SECS_PER_DAY).ok_or_else(time_range)
}

fn unix_now() -> Result<u64, CliError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| time_range())
}

/// A convenience so the usual refusal generates nothing. The writers open
/// with `create_new`, which is what guarantees nothing is overwritten.
fn refuse_existing(paths: &[&Path]) -> Result<(), CliError> {
    for path in paths {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(CliError::Other(format!(
                "refusing to overwrite an existing file: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Write the private key first, then the public file. If the public write
/// fails, remove the key this run created so no orphan key is left.
fn write_key_then_public(
    key_path: &Path,
    key: &[u8],
    public_path: &Path,
    public: &[u8],
) -> Result<(), CliError> {
    chio_pki::write_private_new(key_path, key).map_err(|error| write_error(key_path, error))?;
    if let Err(error) = chio_pki::write_public_new(public_path, public) {
        // The write error is the one to report; a key file that could not
        // be removed is named so the operator can delete it.
        let primary = write_error(public_path, error);
        return Err(match std::fs::remove_file(key_path) {
            Ok(()) => primary,
            Err(remove) => CliError::Other(format!(
                "{primary}; the private key file at {} was left behind: {remove}",
                key_path.display()
            )),
        });
    }
    Ok(())
}

fn write_error(path: &Path, error: chio_pki::PkiError) -> CliError {
    CliError::Other(format!("{}: {error}", path.display()))
}

fn print_issued(
    json_output: bool,
    certificate: &Path,
    private_key: &Path,
    not_after: u64,
    certificate_sha256: &[u8; 32],
) -> Result<(), CliError> {
    if json_output {
        let report = serde_json::json!({
            "certificate": certificate,
            "privateKey": private_key,
            "notAfter": not_after,
            "certificateSha256": hex::encode(certificate_sha256),
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("wrote certificate {}", certificate.display());
        println!("wrote private key {}", private_key.display());
    }
    Ok(())
}
