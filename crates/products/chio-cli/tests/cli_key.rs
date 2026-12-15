#![cfg(unix)]
//! `chio key generate` and `chio key show` through the binary (card w8k).

use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn chio(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new(env!("CARGO_BIN_EXE_chio")).args(args).output()
}

#[test]
fn generate_writes_mode_0600_and_prints_key_id_and_public_key() -> TestResult {
    let dir = chio_test_support::private_tempdir()?;
    let out = dir.path().join("receipt.seed");
    let out_text = out.to_str().ok_or("path is not UTF-8")?;
    let output = chio(&["key", "generate", "--role", "receipt", "--out", out_text])?;
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("binding receipt\n"), "{stdout}");
    assert!(stdout.contains("public_key pk1."), "{stdout}");
    assert!(stdout.ends_with("signed nothing\n"), "{stdout}");
    assert_eq!(std::fs::metadata(&out)?.permissions().mode() & 0o777, 0o600);
    let seed_line = std::fs::read_to_string(&out)?;
    let seed_hex = seed_line
        .trim_end()
        .rsplit(' ')
        .next()
        .ok_or("seed line has no hex")?;
    assert!(!stdout.contains(seed_hex));

    let shown = chio(&["key", "show", "--seed-file", out_text])?;
    assert!(shown.status.success(), "{shown:?}");
    let shown = String::from_utf8(shown.stdout)?;
    let key_id = stdout
        .lines()
        .find_map(|line| line.strip_prefix("key_id "))
        .ok_or("no key_id line")?;
    assert!(shown.contains(&format!("key_id {key_id}\n")), "{shown}");
    assert!(!shown.contains(seed_hex));
    Ok(())
}

#[test]
fn generate_refuses_an_existing_file_and_leaves_it_unchanged() -> TestResult {
    let dir = chio_test_support::private_tempdir()?;
    let out = dir.path().join("receipt.seed");
    std::fs::write(&out, b"keep")?;
    let output = chio(&[
        "key",
        "generate",
        "--role",
        "receipt",
        "--out",
        out.to_str().ok_or("path is not UTF-8")?,
    ])?;
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr)?.contains("refusing to overwrite"));
    assert_eq!(std::fs::read(&out)?, b"keep");
    Ok(())
}

#[test]
fn two_generates_give_distinct_keys() -> TestResult {
    let dir = chio_test_support::private_tempdir()?;
    let mut key_ids = Vec::new();
    for name in ["a.seed", "b.seed"] {
        let out = dir.path().join(name);
        let output = chio(&[
            "key",
            "generate",
            "--role",
            "receipt",
            "--out",
            out.to_str().ok_or("path is not UTF-8")?,
        ])?;
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout)?;
        key_ids.push(
            stdout
                .lines()
                .find_map(|line| line.strip_prefix("key_id "))
                .ok_or("no key_id line")?
                .to_string(),
        );
    }
    assert_ne!(key_ids[0], key_ids[1]);
    Ok(())
}
