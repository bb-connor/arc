use super::{seed_authority_status, seed_rotation_refusal, AuthorityRole, CliError, SeedBinding};
use axum::http::StatusCode;
use chio_keyring::seed_file::SeedFileError;
use std::os::unix::fs::OpenOptionsExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn configured_seed_status_refuses_missing_and_malformed_custody() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.seed");
    assert!(matches!(
        seed_authority_status(&path),
        Err(CliError::MissingSeed {
            binding: SeedBinding::Role(AuthorityRole::Capability),
            path: missing,
        }) if missing == path
    ));
    assert!(!path.try_exists()?);

    let empty = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    assert!(matches!(
        seed_authority_status(&path),
        Err(CliError::SeedFile(SeedFileError::Malformed))
    ));
    assert_eq!(empty.metadata()?.len(), 0);
    assert_eq!(std::fs::metadata(&path)?.len(), 0);
    Ok(())
}

#[tokio::test]
async fn seed_rotation_refuses_without_creating_or_replacing_a_file() -> TestResult {
    let directory = chio_test_support::private_tempdir()?;
    let path = directory.path().join("authority.seed");
    for existing in [false, true] {
        if existing {
            std::fs::write(&path, b"unchanged")?;
        }
        let response = seed_rotation_refusal(Some(&path));
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), 512).await?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body)?,
            serde_json::json!({
                "error": "seed-file authority rotates through the key log: chio key rotate"
            })
        );
        if existing {
            assert_eq!(std::fs::read(&path)?.as_slice(), b"unchanged");
        } else {
            assert!(!path.try_exists()?);
        }
    }
    Ok(())
}
