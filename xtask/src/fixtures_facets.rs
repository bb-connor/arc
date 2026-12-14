// Shared helpers for the runtime fixture handlers: scratch directories, file
// walking, JSON mutators and canonical hashing. Included into `fixtures.rs`
// via `include!` so the handlers share the module's private helpers.

/// A unique temp directory cleaned up on drop. `unwrap`/`expect` are denied, so
/// cleanup is best-effort and ignores errors in `Drop`.
struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(label: &str) -> Result<Self, XtaskError> {
        let mut path = std::env::temp_dir();
        let unique = format!(
            "chio-fixtures-{label}-{}-{}",
            std::process::id(),
            scratch_counter()
        );
        path.push(unique);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .map_err(|err| XtaskError::Io(display(&path), err))?;
        Ok(Self { path })
    }

    fn join(&self, child: &str) -> PathBuf {
        self.path.join(child)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn scratch_counter() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Recursively collect every regular file under a directory, sorted.
fn walk_files(dir: &Path) -> Result<Vec<PathBuf>, XtaskError> {
    let mut out = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        let entries = fs::read_dir(&current).map_err(|err| XtaskError::Io(display(&current), err))?;
        for entry in entries {
            let entry = entry.map_err(|err| XtaskError::Io(display(&current), err))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|err| XtaskError::Io(display(&path), err))?;
            if file_type.is_dir() {
                pending.push(path);
            } else if file_type.is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn invalid(message: &str) -> XtaskError {
    XtaskError::Validation(message.to_string())
}

/// Canonical sha256 over a JSON value with sorted keys and tight separators
/// (matches `json.dumps(value, sort_keys=True, separators=(",", ":"))`).
fn canonical_sha256(value: &Value) -> String {
    use sha2::{Digest, Sha256};
    let canonical = canonical_json(value);
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Render a JSON value with object keys sorted and no insignificant whitespace.
fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let body: Vec<String> = keys
                .into_iter()
                .map(|key| {
                    let rendered = canonical_json(&map[key]);
                    format!("{}:{}", json_string(key), rendered)
                })
                .collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(items) => {
            let body: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", body.join(","))
        }
        other => other.to_string(),
    }
}

fn json_string(raw: &str) -> String {
    Value::String(raw.to_string()).to_string()
}

fn set_str(value: &mut Value, key: &str, new: &str) {
    if let Some(obj) = value.as_object_mut() {
        obj.insert(key.to_string(), Value::String(new.to_string()));
    }
}

fn write_json(path: &Path, value: &Value) -> Result<(), XtaskError> {
    let pretty = serde_json::to_string_pretty(value)
        .map_err(|err| XtaskError::Json(display(path), err))?;
    fs::write(path, format!("{pretty}\n")).map_err(|err| XtaskError::Io(display(path), err))
}

// Seed fixtures are public test data, but their custody must exercise the same
// owner-only, regular, single-link file contract as the production reader.
fn write_private_fixture(path: &Path, bytes: &[u8]) -> Result<(), XtaskError> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|err| XtaskError::Io(display(path), err))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|err| XtaskError::Io(display(path), err))
}

fn stage_signing_fixture(source: &Path, destination: &Path) -> Result<(), XtaskError> {
    let bytes = fs::read(source).map_err(|err| XtaskError::Io(display(source), err))?;
    write_private_fixture(destination, &bytes)
}

fn to_owned(tail: &[&str]) -> Vec<String> {
    tail.iter().map(|s| (*s).to_string()).collect()
}
