//! Signing seeds reach chio-cli only as role-bound seed files. No source
//! file may name a `*_SEED_HEX` environment variable.

use std::path::Path;

fn visit(directory: &Path, offenders: &mut Vec<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            visit(&path, offenders)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let source = std::fs::read_to_string(&path)?;
            for (index, line) in source.lines().enumerate() {
                if line.contains("SEED_HEX") {
                    offenders.push(format!("{}:{}", path.display(), index + 1));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn chio_cli_source_reads_no_seed_from_the_environment() -> std::io::Result<()> {
    let mut offenders = Vec::new();
    visit(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut offenders,
    )?;
    assert!(
        offenders.is_empty(),
        "chio-cli must read signing seeds from role seed files, not SEED_HEX environment variables: {offenders:?}"
    );
    Ok(())
}
