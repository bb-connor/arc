use crate::CliError;
use std::fs;
use std::path::Path;

pub(crate) fn read_utf8_json_file(path: &Path, label: &str) -> Result<String, CliError> {
    let _ = label;
    let text = crate::input::read_text(path)?;
    let _: serde::de::IgnoredAny = crate::input::text(&text)?;
    Ok(text)
}

pub(crate) fn write_json_string(path: &Path, json: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                CliError::cli_io_error(format!(
                    "failed to create Chio output directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
    }
    fs::write(path, json).map_err(|error| {
        CliError::cli_io_error(format!(
            "failed to write Chio JSON {}: {error}",
            path.display()
        ))
    })
}

pub(crate) fn write_pretty_json<T: serde::Serialize>(
    path: &Path,
    value: &T,
    label: &str,
) -> Result<(), CliError> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|error| CliError::cli_other_error(format!("{label}: {error}")))?;
    write_json_string(path, &format!("{json}\n"))
}
