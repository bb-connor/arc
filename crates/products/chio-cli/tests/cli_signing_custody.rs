#![cfg(target_os = "linux")]
//! Signed exports are signed only by a running trust service: local issue and
//! export commands refuse and create no custody, and remote calls provision
//! nothing locally.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Fixture {
    directory: tempfile::TempDir,
    receipt: PathBuf,
    authority_parent: PathBuf,
    seed: PathBuf,
    database: PathBuf,
    input: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let directory = chio_test_support::private_tempdir()?;
        let receipt = directory.path().join("receipts.sqlite3");
        let authority_parent = directory.path().join("authority");
        let seed = authority_parent.join("authority.seed");
        let database = authority_parent.join("authority.sqlite3");
        let input = directory.path().join("provider.json");
        fs::write(&input, serde_json::to_vec(&provider_report())?)?;
        Ok(Self {
            directory,
            receipt,
            authority_parent,
            seed,
            database,
            input,
        })
    }

    fn command(&self, sqlite: bool) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_chio"));
        command
            .current_dir(self.directory.path())
            .args(["--json", "--receipt-db"]);
        command.arg(&self.receipt).arg(if sqlite {
            "--authority-db"
        } else {
            "--authority-seed-file"
        });
        command.arg(if sqlite { &self.database } else { &self.seed });
        command
    }

    fn issue(&self, sqlite: bool) -> std::io::Result<Output> {
        self.command(sqlite)
            .args(["trust", "liability-provider", "issue", "--input-file"])
            .arg(&self.input)
            .output()
    }

    fn export(&self, sqlite: bool) -> std::io::Result<Output> {
        self.command(sqlite)
            .args(["trust", "behavioral-feed", "export"])
            .output()
    }
}

fn provider_report() -> Value {
    json!({
        "schema": "chio.market.provider.v1",
        "displayName": "CLI Owner Carrier",
        "providerId": "cli-owner-carrier",
        "providerType": "admitted_carrier",
        "providerUrl": "https://carrier.example.com",
        "lifecycleState": "active",
        "supportBoundary": {
            "curatedRegistryOnly": true,
            "automaticTrustAdmission": false,
            "permissionlessFederationSupported": false,
            "boundCoverageSupported": false
        },
        "policies": [{
            "jurisdiction": "us-ny",
            "coverageClasses": ["tool_execution"],
            "supportedCurrencies": ["USD"],
            "requiredEvidence": ["credit_provider_risk_package"],
            "claimsSupported": true,
            "quoteTtlSeconds": 1800
        }],
        "provenance": {"sourceRef": "cli-owner-fixture", "configuredBy": "operator@example.com", "configuredAt": 1}
    })
}

fn refusal(output: &Output) -> Result<Value, Box<dyn std::error::Error>> {
    assert!(!output.status.success(), "refused command succeeded");
    assert!(
        output.stdout.is_empty(),
        "refusal emitted an artifact or signature"
    );
    Ok(serde_json::from_slice(&output.stderr)?)
}

fn refusal_message(output: &Output) -> Result<String, Box<dyn std::error::Error>> {
    refusal(output)?
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "missing refusal message".into())
}

#[test]
fn local_issue_and_export_refuse_and_create_no_custody() -> TestResult {
    for sqlite in [false, true] {
        let fixture = Fixture::new()?;
        for output in [fixture.issue(sqlite)?, fixture.export(sqlite)?] {
            let message = refusal_message(&output)?;
            assert!(
                message.contains("LOCAL_EXPORT_REQUIRES_TRUST_SERVICE")
                    && message.contains("--control-url"),
                "wrong refusal: {message}"
            );
        }
        assert!(
            !fixture.authority_parent.exists(),
            "refusal created custody"
        );
        assert!(!fixture.receipt.exists(), "refusal opened receipt storage");
    }
    Ok(())
}

#[test]
fn local_issue_refuses_before_reading_its_input() -> TestResult {
    let fixture = Fixture::new()?;
    fs::write(&fixture.input, b"{")?;
    let message = refusal_message(&fixture.issue(true)?)?;
    assert!(
        message.contains("LOCAL_EXPORT_REQUIRES_TRUST_SERVICE"),
        "wrong refusal: {message}"
    );
    Ok(())
}

#[test]
fn remote_issuance_does_not_provision_local_material() -> TestResult {
    let fixture = Fixture::new()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let server = std::thread::spawn(move || -> Result<String, String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(error) => return Err(error.to_string()),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|error| error.to_string())?;
        let mut buffer = [0; 8192];
        let count = stream
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        let request =
            String::from_utf8_lossy(buffer.get(..count).ok_or("request bound")?).into_owned();
        let body = r#"{"error":"remote fixture refused issuance"}"#;
        write!(stream, "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).map_err(|error| error.to_string())?;
        Ok(request)
    });
    let output = fixture
        .command(false)
        .arg("--authority-db")
        .arg(&fixture.database)
        .args([
            "--control-url",
            &format!("http://{address}"),
            "--control-token",
            "remote-fixture-token",
            "trust",
            "liability-provider",
            "issue",
            "--input-file",
        ])
        .arg(&fixture.input)
        .output()?;
    let request = server
        .join()
        .map_err(|_| "remote fixture panicked")?
        .map_err(std::io::Error::other)?;
    assert!(
        request.starts_with("POST /v1/liability/providers/issue "),
        "wrong remote call: {request}"
    );
    let error = refusal(&output)?;
    assert!(error
        .get("message")
        .and_then(Value::as_str)
        .is_some_and(|message| message.contains("409")
            && message.contains("remote fixture refused issuance")));
    assert!(!fixture.authority_parent.exists());
    assert!(!fixture.receipt.exists());
    Ok(())
}
