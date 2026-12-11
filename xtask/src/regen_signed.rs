//! `cargo xtask regen-signed --check|--write`: regenerate every signed fixture
//! in a scratch copy of the checkout and compare the result with the working
//! tree.
//!
//! The scratch tree is a plain directory outside the checkout with its own Git
//! repository (never a linked worktree). Each run makes it hold exactly the
//! checkout's tracked and untracked, non-ignored files, commits that state, and
//! runs `cargo xtask gen signed-fixtures` followed by its `--check` mode inside
//! it. `git status` in the scratch tree is then the exact set of files a fresh
//! regeneration adds, modifies or deletes.
//!
//! `--check` reports that set and fails when it is not empty; it never writes
//! to the checkout. `--write` copies the set back only after the whole
//! regeneration has converged and checked in the scratch tree, and only when
//! the checkout did not change while it ran.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

use sha2::{Digest, Sha256};

use crate::signed_fixtures::{self, SOURCE_BOUND_FIXTURE_DIRS};
use crate::support::{digest_to_hex, display_path};
use crate::{workspace_root, XtaskError};

/// Marker file that identifies a directory as a regen-signed scratch tree.
const MARKER: &str = ".chio-regen-signed";

/// Top-level scratch entries that a sync keeps besides the listed files: the
/// scratch repository, the marker, and Cargo's default build directory (kept
/// so the next run reuses the build when no shared target directory is set).
const KEPT_TOP_LEVEL: &[&str] = &[".git", MARKER, "target"];

/// Configuration for every Git command run in the scratch tree. The global
/// and system configuration are not read (see `scratch_git_command`), so the
/// user's identity, hooks, filters and signing setup never apply.
const SCRATCH_GIT_CONFIG: &[&str] = &[
    "-c",
    "user.name=regen-signed",
    "-c",
    "user.email=regen-signed@invalid",
    "-c",
    "commit.gpgsign=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.autocrlf=false",
    "-c",
    "core.fileMode=true",
    "-c",
    "core.symlinks=true",
    "-c",
    "core.excludesFile=/dev/null",
    "-c",
    "status.renames=false",
];

/// Attributes that make the scratch repository track raw bytes: no line-ending
/// conversion, clean/smudge filter (such as Git LFS), ident expansion or
/// re-encoding. `$GIT_DIR/info/attributes` overrides every `.gitattributes`.
const SCRATCH_ATTRIBUTES: &str = "* -text -eol -filter -ident -working-tree-encoding\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Check,
    Write,
}

#[derive(Clone, Debug)]
pub(crate) struct Options {
    pub(crate) mode: Mode,
    pub(crate) require_complete: bool,
    /// Scratch directory. `None` selects `default_scratch(root)`.
    pub(crate) scratch: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ChangeKind {
    Added,
    Modified,
    Deleted,
}

impl ChangeKind {
    fn letter(self) -> char {
        match self {
            Self::Added => 'A',
            Self::Modified => 'M',
            Self::Deleted => 'D',
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Change {
    pub(crate) path: String,
    pub(crate) kind: ChangeKind,
}

/// One file of a tree as Git tracks it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    File { bytes: Vec<u8>, executable: bool },
    Symlink(PathBuf),
}

pub(crate) fn run(options: Options) -> Result<(), XtaskError> {
    let root = workspace_root()?;
    let requested = match options.scratch {
        Some(path) => path,
        None => default_scratch(&root),
    };
    let scratch = prepare_scratch(&root, &requested)?;

    let files = source_files(&root)?;
    let before = tree_digest(&root, &files)?;
    println!(
        "regen-signed: syncing {} file(s) into {}",
        files.len(),
        display_path(&scratch)
    );
    sync_scratch(&root, &scratch, &files)?;
    regenerate_in(&scratch, options.require_complete)?;
    let found = changes(&scratch)?;

    match options.mode {
        Mode::Check => {
            let reportable = drop_source_bound(found);
            for change in &reportable {
                println!("{}", report_line(change));
            }
            let count = reportable.len();
            println!("regen-signed: {count} file(s) would change");
            if count == 0 {
                Ok(())
            } else {
                Err(XtaskError::Drift(format!(
                    "regen-signed: {count} file(s) would change"
                )))
            }
        }
        Mode::Write => {
            let written = apply_if_unchanged(&root, &scratch, &before, &found)?;
            println!("regen-signed: wrote {written} file(s)");
            Ok(())
        }
    }
}

/// `<temp_dir>/chio-regen-signed-<first 16 hex of SHA-256(canonical root path)>`.
/// Stable per checkout so cargo reuses its build of the scratch tree.
fn default_scratch(root: &Path) -> PathBuf {
    let hex = digest_to_hex(&Sha256::digest(root.as_os_str().as_bytes()));
    let short = hex.get(..16).unwrap_or(hex.as_str());
    std::env::temp_dir().join(format!("chio-regen-signed-{short}"))
}

/// Resolves `requested` and makes it a usable scratch directory. Refuses a
/// path inside the workspace or containing it, and an existing non-empty
/// directory that does not carry the marker. Creates the directory and the
/// marker when they are missing.
fn prepare_scratch(root: &Path, requested: &Path) -> Result<PathBuf, XtaskError> {
    let root = fs::canonicalize(root).map_err(|err| XtaskError::Io(display_path(root), err))?;
    let scratch = resolve_path(requested)?;
    if scratch.starts_with(&root) || root.starts_with(&scratch) {
        return Err(XtaskError::Usage(format!(
            "scratch directory {} must lie outside the workspace {} and must not contain it",
            display_path(&scratch),
            display_path(&root)
        )));
    }
    let marker = scratch.join(MARKER);
    match fs::symlink_metadata(&scratch) {
        Ok(metadata) => {
            if !metadata.is_dir() {
                return Err(XtaskError::Usage(format!(
                    "scratch path {} is not a directory",
                    display_path(&scratch)
                )));
            }
            if !is_regular_file(&marker)? {
                let mut entries = fs::read_dir(&scratch)
                    .map_err(|err| XtaskError::Io(display_path(&scratch), err))?;
                if entries.next().is_some() {
                    return Err(XtaskError::Usage(format!(
                        "scratch directory {} is not empty and has no {MARKER} marker; \
                         refusing to overwrite it",
                        display_path(&scratch)
                    )));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(&scratch)
                .map_err(|err| XtaskError::Io(display_path(&scratch), err))?;
        }
        Err(err) => return Err(XtaskError::Io(display_path(&scratch), err)),
    }
    if !is_regular_file(&marker)? {
        fs::write(
            &marker,
            "Scratch tree of `cargo xtask regen-signed`. Safe to delete.\n",
        )
        .map_err(|err| XtaskError::Io(display_path(&marker), err))?;
    }
    Ok(scratch)
}

/// Makes `path` absolute and resolves every symlink in its existing prefix.
/// The missing tail must not contain `..`.
fn resolve_path(path: &Path) -> Result<PathBuf, XtaskError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| XtaskError::Io("current directory".into(), err))?
            .join(path)
    };
    let mut existing = absolute.as_path();
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(existing) {
            Ok(mut resolved) => {
                for name in missing.iter().rev() {
                    resolved.push(name);
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match (existing.parent(), existing.file_name()) {
                    (Some(parent), Some(name)) => {
                        missing.push(name.to_os_string());
                        existing = parent;
                    }
                    _ => return Err(XtaskError::Io(display_path(&absolute), err)),
                }
            }
            Err(err) => return Err(XtaskError::Io(display_path(&absolute), err)),
        }
    }
}

/// `git ls-files -z --cached --others --exclude-standard` in `root`, minus
/// paths that do not exist on disk. Sorted.
fn source_files(root: &Path) -> Result<Vec<String>, XtaskError> {
    let output = Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .current_dir(root)
        .output()
        .map_err(|err| XtaskError::Io("git ls-files".into(), err))?;
    let stdout = require_success(output, &format!("git ls-files in {}", display_path(root)))?;
    let mut files = BTreeSet::new();
    for raw in stdout.split(|byte| *byte == 0) {
        if raw.is_empty() {
            continue;
        }
        let path = utf8_path(raw)?;
        validate_relative(&path)?;
        match fs::symlink_metadata(root.join(&path)) {
            Ok(_) => {
                files.insert(path);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(err) => return Err(XtaskError::Io(path, err)),
        }
    }
    Ok(files.into_iter().collect())
}

/// SHA-256 over `path NUL kind NUL length NUL bytes` for every file, where
/// kind is `f`, `x` (executable) or `l` (symlink, bytes are the link target).
fn tree_digest(root: &Path, files: &[String]) -> Result<String, XtaskError> {
    let mut hasher = Sha256::new();
    for path in files {
        let entry = read_entry(&root.join(path))?;
        let (kind, bytes): (&str, &[u8]) = match &entry {
            Entry::File {
                bytes,
                executable: false,
            } => ("f", bytes.as_slice()),
            Entry::File {
                bytes,
                executable: true,
            } => ("x", bytes.as_slice()),
            Entry::Symlink(target) => ("l", target.as_os_str().as_bytes()),
        };
        hasher.update(path.as_bytes());
        hasher.update([0u8]);
        hasher.update(kind.as_bytes());
        hasher.update([0u8]);
        hasher.update(bytes.len().to_string().as_bytes());
        hasher.update([0u8]);
        hasher.update(bytes);
    }
    Ok(digest_to_hex(&hasher.finalize()))
}

/// Makes `scratch` hold exactly `files` with the bytes, executable bit and
/// symlink targets of `root`. Writes a file only when it differs, deletes
/// every other path except `.git`, and never follows a symlink out of
/// `scratch`. Then `git init` if needed, `git add -A`, and one commit so
/// that `git status` in `scratch` is empty.
fn sync_scratch(root: &Path, scratch: &Path, files: &[String]) -> Result<(), XtaskError> {
    let mut wanted_files = BTreeSet::new();
    let mut wanted_dirs = BTreeSet::new();
    for file in files {
        validate_relative(file)?;
        let path = PathBuf::from(file);
        let mut parent = path.parent();
        while let Some(dir) = parent {
            if dir.as_os_str().is_empty() {
                break;
            }
            wanted_dirs.insert(dir.to_path_buf());
            parent = dir.parent();
        }
        wanted_files.insert(path);
    }
    prune(scratch, Path::new(""), &wanted_files, &wanted_dirs)?;

    // After pruning, every symlink left in `scratch` sits at a listed file
    // path, which is never the parent of another listed file, so creating
    // parents below cannot leave `scratch`.
    for file in files {
        let entry = read_entry(&root.join(file))?;
        let target = scratch.join(file);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|err| XtaskError::Io(display_path(parent), err))?;
        }
        write_entry(&target, &entry)?;
    }

    commit_scratch(scratch, files)?;
    let left = changes(scratch)?;
    if left.is_empty() {
        Ok(())
    } else {
        Err(XtaskError::Process(format!(
            "scratch tree {} is not clean after sync: {}",
            display_path(scratch),
            left.iter()
                .map(|change| change.path.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }
}

/// Deletes every entry under `scratch/relative` that is neither a listed file
/// nor a parent directory of one. Symlinks are removed, never followed.
fn prune(
    scratch: &Path,
    relative: &Path,
    files: &BTreeSet<PathBuf>,
    dirs: &BTreeSet<PathBuf>,
) -> Result<(), XtaskError> {
    let dir = scratch.join(relative);
    let entries = fs::read_dir(&dir).map_err(|err| XtaskError::Io(display_path(&dir), err))?;
    for entry in entries {
        let entry = entry.map_err(|err| XtaskError::Io(display_path(&dir), err))?;
        let name = entry.file_name();
        if relative.as_os_str().is_empty()
            && KEPT_TOP_LEVEL
                .iter()
                .any(|kept| name.as_os_str() == OsStr::new(kept))
        {
            continue;
        }
        let rel = relative.join(&name);
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|err| XtaskError::Io(display_path(&path), err))?;
        if file_type.is_dir() {
            if dirs.contains(&rel) {
                prune(scratch, &rel, files, dirs)?;
            } else {
                fs::remove_dir_all(&path)
                    .map_err(|err| XtaskError::Io(display_path(&path), err))?;
            }
        } else if !files.contains(&rel) {
            // Files and symlinks alike; a symlink is removed, never followed.
            fs::remove_file(&path).map_err(|err| XtaskError::Io(display_path(&path), err))?;
        }
    }
    Ok(())
}

/// Initializes the scratch repository when needed, stages every listed file
/// (including files the scratch `.gitignore` would ignore) and every deletion,
/// and commits when anything is staged.
fn commit_scratch(scratch: &Path, files: &[String]) -> Result<(), XtaskError> {
    let git_dir = scratch.join(".git");
    if !path_present(&git_dir)? {
        scratch_git(
            scratch,
            &["init", "-q", "--template=", "-b", "regen-signed"],
        )?;
    }
    let info = git_dir.join("info");
    fs::create_dir_all(&info).map_err(|err| XtaskError::Io(display_path(&info), err))?;
    write_if_changed(&info.join("exclude"), format!("/{MARKER}\n").as_bytes())?;
    write_if_changed(&info.join("attributes"), SCRATCH_ATTRIBUTES.as_bytes())?;

    scratch_git(scratch, &["add", "-A"])?;
    if !files.is_empty() {
        let mut list = Vec::new();
        for file in files {
            list.extend_from_slice(file.as_bytes());
            list.push(0);
        }
        scratch_git_input(
            scratch,
            &[
                "--literal-pathspecs",
                "add",
                "-f",
                "--pathspec-from-file=-",
                "--pathspec-file-nul",
            ],
            &list,
        )?;
    }

    let has_head = scratch_git_code(scratch, &["rev-parse", "--verify", "-q", "HEAD"])? == Some(0);
    let staged = if has_head {
        match scratch_git_code(scratch, &["diff", "--cached", "--quiet"])? {
            Some(0) => false,
            Some(1) => true,
            other => {
                return Err(XtaskError::Process(format!(
                    "git diff --cached in {} exited {other:?}",
                    display_path(scratch)
                )))
            }
        }
    } else {
        true
    };
    if staged {
        scratch_git(
            scratch,
            &[
                "commit",
                "-q",
                "--no-verify",
                "--allow-empty",
                "-m",
                "regen-signed sync",
            ],
        )?;
    }
    Ok(())
}

/// Runs, with `scratch` as the current directory:
///   cargo xtask gen signed-fixtures [--require-complete]
///   cargo xtask gen signed-fixtures --check [--require-complete]
fn regenerate_in(scratch: &Path, require_complete: bool) -> Result<(), XtaskError> {
    for check in [false, true] {
        let mut args = vec!["xtask", "gen", "signed-fixtures"];
        if check {
            args.push("--check");
        }
        if require_complete {
            args.push("--require-complete");
        }
        let label = format!("cargo {} (in {})", args.join(" "), display_path(scratch));
        println!("regen-signed: {label}");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let status = Command::new(cargo)
            .args(&args)
            .current_dir(scratch)
            .status()
            .map_err(|err| XtaskError::Io(label.clone(), err))?;
        if !status.success() {
            return Err(XtaskError::Process(format!(
                "{label} exited {}",
                status
                    .code()
                    .map_or_else(|| "by signal".to_string(), |code| code.to_string())
            )));
        }
    }
    Ok(())
}

/// Parses `git status --porcelain=v1 -z --untracked-files=all` in `scratch`.
fn changes(scratch: &Path) -> Result<Vec<Change>, XtaskError> {
    let stdout = scratch_git(
        scratch,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--no-renames",
        ],
    )?;
    let mut found = Vec::new();
    for raw in stdout.split(|byte| *byte == 0) {
        if raw.is_empty() {
            continue;
        }
        let (code, path) = match (raw.get(..2), raw.get(2), raw.get(3..)) {
            (Some(code), Some(b' '), Some(path)) if !path.is_empty() => (code, utf8_path(path)?),
            _ => {
                return Err(XtaskError::Process(format!(
                    "unparseable git status entry `{}` in {}",
                    String::from_utf8_lossy(raw),
                    display_path(scratch)
                )))
            }
        };
        // Generators write the working tree and never the index, so the index
        // column is always blank; anything else is refused.
        let kind = match code {
            b"??" => ChangeKind::Added,
            b" M" | b" T" => ChangeKind::Modified,
            b" D" => ChangeKind::Deleted,
            _ => {
                return Err(XtaskError::Process(format!(
                    "unexpected git status `{}` for {path} in {}",
                    String::from_utf8_lossy(code),
                    display_path(scratch)
                )))
            }
        };
        validate_relative(&path)?;
        found.push(Change { path, kind });
    }
    found.sort();
    Ok(found)
}

/// Check mode drops every change under `SOURCE_BOUND_FIXTURE_DIRS`: their
/// bytes bind the SQLite file identity of the run and never match, and the
/// in-scratch `--check` pass has already verified them against their sources.
fn drop_source_bound(changes: Vec<Change>) -> Vec<Change> {
    changes
        .into_iter()
        .filter(|change| {
            !SOURCE_BOUND_FIXTURE_DIRS
                .iter()
                .any(|dir| change.path.starts_with(dir))
        })
        .collect()
}

fn report_line(change: &Change) -> String {
    let owners = signed_fixtures::owners(&change.path);
    let owner = if owners.is_empty() {
        "unowned".to_string()
    } else {
        owners.join(", ")
    };
    format!("{} {} {owner}", change.kind.letter(), change.path)
}

/// Write mode: refuses when the checkout no longer matches `before`, the
/// digest taken before the scratch run; otherwise applies every change.
/// Returns the number of files written or removed.
fn apply_if_unchanged(
    root: &Path,
    scratch: &Path,
    before: &str,
    changes: &[Change],
) -> Result<usize, XtaskError> {
    let now = tree_digest(root, &source_files(root)?)?;
    if now != before {
        return Err(XtaskError::Drift(
            "working tree changed during regeneration; nothing written".into(),
        ));
    }
    apply(root, scratch, changes)?;
    Ok(changes.len())
}

/// Copies Added and Modified files from `scratch` to `root` and removes
/// Deleted ones.
fn apply(root: &Path, scratch: &Path, changes: &[Change]) -> Result<(), XtaskError> {
    // Validate every change and read every source first, so a refusal
    // writes nothing.
    let mut planned = Vec::with_capacity(changes.len());
    for change in changes {
        validate_relative(&change.path)?;
        refuse_symlink_ancestor(root, &change.path)?;
        let target = root.join(&change.path);
        if let Ok(metadata) = fs::symlink_metadata(&target) {
            if metadata.is_dir() {
                return Err(XtaskError::Usage(format!(
                    "{} is a directory in the working tree; nothing written",
                    change.path
                )));
            }
        }
        let entry = match change.kind {
            ChangeKind::Added | ChangeKind::Modified => {
                Some(read_entry(&scratch.join(&change.path))?)
            }
            ChangeKind::Deleted => None,
        };
        planned.push((target, entry));
    }
    for (target, entry) in planned {
        match entry {
            Some(entry) => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|err| XtaskError::Io(display_path(parent), err))?;
                }
                write_entry(&target, &entry)?;
            }
            None => {
                match fs::remove_file(&target) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(XtaskError::Io(display_path(&target), err)),
                }
                remove_empty_parents(root, &target);
            }
        }
    }
    Ok(())
}

/// Refuses a path whose existing parent in `root` is a symlink or not a
/// directory, so `apply` never writes through a link.
fn refuse_symlink_ancestor(root: &Path, relative: &str) -> Result<(), XtaskError> {
    let mut current = root.to_path_buf();
    let path = Path::new(relative);
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    for component in parent.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(XtaskError::Usage(format!(
                    "{} has a parent that is not a plain directory: {}; nothing written",
                    relative,
                    display_path(&current)
                )))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(XtaskError::Io(display_path(&current), err)),
        }
    }
    Ok(())
}

/// Removes the now-empty directories between `path` and `root`. Stops at the
/// first directory that cannot be removed (it is not empty).
fn remove_empty_parents(root: &Path, path: &Path) {
    let mut parent = path.parent();
    while let Some(dir) = parent {
        if dir == root || !dir.starts_with(root) || fs::remove_dir(dir).is_err() {
            break;
        }
        parent = dir.parent();
    }
}

fn read_entry(path: &Path) -> Result<Entry, XtaskError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|err| XtaskError::Io(display_path(path), err))?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        let target = fs::read_link(path).map_err(|err| XtaskError::Io(display_path(path), err))?;
        Ok(Entry::Symlink(target))
    } else if file_type.is_file() {
        let bytes = fs::read(path).map_err(|err| XtaskError::Io(display_path(path), err))?;
        Ok(Entry::File {
            bytes,
            executable: metadata.permissions().mode() & 0o111 != 0,
        })
    } else {
        Err(XtaskError::Usage(format!(
            "{} is neither a regular file nor a symlink",
            display_path(path)
        )))
    }
}

/// Makes `target` equal to `entry`, writing only what differs. Never writes
/// through an existing symlink at `target`.
fn write_entry(target: &Path, entry: &Entry) -> Result<(), XtaskError> {
    let current = match fs::symlink_metadata(target) {
        Ok(_) => Some(read_entry(target)?),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(XtaskError::Io(display_path(target), err)),
    };
    if current.as_ref() == Some(entry) {
        return Ok(());
    }
    if let (
        Some(Entry::File {
            bytes: current_bytes,
            ..
        }),
        Entry::File { bytes, executable },
    ) = (&current, entry)
    {
        if current_bytes == bytes {
            return set_executable(target, *executable);
        }
    }
    if current.is_some() {
        fs::remove_file(target).map_err(|err| XtaskError::Io(display_path(target), err))?;
    }
    match entry {
        Entry::Symlink(link) => std::os::unix::fs::symlink(link, target)
            .map_err(|err| XtaskError::Io(display_path(target), err)),
        Entry::File { bytes, executable } => {
            fs::write(target, bytes).map_err(|err| XtaskError::Io(display_path(target), err))?;
            set_executable(target, *executable)
        }
    }
}

fn set_executable(path: &Path, executable: bool) -> Result<(), XtaskError> {
    let mode = if executable { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| XtaskError::Io(display_path(path), err))
}

fn write_if_changed(path: &Path, bytes: &[u8]) -> Result<(), XtaskError> {
    match fs::read(path) {
        Ok(current) if current == bytes => Ok(()),
        Ok(_) => fs::write(path, bytes).map_err(|err| XtaskError::Io(display_path(path), err)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::write(path, bytes).map_err(|err| XtaskError::Io(display_path(path), err))
        }
        Err(err) => Err(XtaskError::Io(display_path(path), err)),
    }
}

/// Refuses an empty, absolute or escaping path, one with a `.git` component,
/// and the marker itself.
fn validate_relative(path: &str) -> Result<(), XtaskError> {
    let unsafe_path = || XtaskError::Usage(format!("refusing unsafe path `{path}`"));
    if path.is_empty() || path == MARKER {
        return Err(unsafe_path());
    }
    for component in Path::new(path).components() {
        match component {
            Component::Normal(name) if name != ".git" => {}
            _ => return Err(unsafe_path()),
        }
    }
    Ok(())
}

fn utf8_path(raw: &[u8]) -> Result<String, XtaskError> {
    String::from_utf8(raw.to_vec()).map_err(|_| {
        XtaskError::Usage(format!(
            "path is not UTF-8: {}",
            String::from_utf8_lossy(raw)
        ))
    })
}

fn is_regular_file(path: &Path) -> Result<bool, XtaskError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(XtaskError::Io(display_path(path), err)),
    }
}

fn path_present(path: &Path) -> Result<bool, XtaskError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(XtaskError::Io(display_path(path), err)),
    }
}

/// A Git command for the scratch repository. Inherited `GIT_*` variables are
/// dropped, the system and global configuration are not read, and repository
/// discovery stops at the scratch directory.
fn scratch_git_command(scratch: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.as_bytes().starts_with(b"GIT_") {
            command.env_remove(key);
        }
    }
    command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(SCRATCH_GIT_CONFIG)
        .args(args)
        .current_dir(scratch);
    if let Some(parent) = scratch.parent() {
        command.env("GIT_CEILING_DIRECTORIES", parent);
    }
    command
}

fn scratch_git_label(scratch: &Path, args: &[&str]) -> String {
    format!("git {} (in {})", args.join(" "), display_path(scratch))
}

/// Runs a scratch Git command and returns its standard output.
fn scratch_git(scratch: &Path, args: &[&str]) -> Result<Vec<u8>, XtaskError> {
    let label = scratch_git_label(scratch, args);
    let output = scratch_git_command(scratch, args)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| XtaskError::Io(label.clone(), err))?;
    require_success(output, &label)
}

/// Runs a scratch Git command and returns its exit code.
fn scratch_git_code(scratch: &Path, args: &[&str]) -> Result<Option<i32>, XtaskError> {
    let label = scratch_git_label(scratch, args);
    let output = scratch_git_command(scratch, args)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| XtaskError::Io(label, err))?;
    Ok(output.status.code())
}

/// Runs a scratch Git command with `input` on its standard input.
fn scratch_git_input(scratch: &Path, args: &[&str], input: &[u8]) -> Result<(), XtaskError> {
    let label = scratch_git_label(scratch, args);
    let mut child = scratch_git_command(scratch, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| XtaskError::Io(label.clone(), err))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|err| XtaskError::Io(label.clone(), err))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| XtaskError::Io(label.clone(), err))?;
    require_success(output, &label).map(|_| ())
}

fn require_success(output: Output, label: &str) -> Result<Vec<u8>, XtaskError> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(XtaskError::Process(format!(
            "{label} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::fs::File;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    type TestResult = Result<(), Box<dyn Error>>;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    /// A fresh directory under the system temp dir, removed on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new(label: &str) -> Result<Self, Box<dyn Error>> {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
            let counter = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "chio-regen-signed-test-{label}-{}-{nanos}-{counter}",
                std::process::id()
            ));
            fs::create_dir(&path)?;
            match fs::canonicalize(&path) {
                Ok(canonical) => Ok(Self(canonical)),
                Err(err) => {
                    let _ = fs::remove_dir_all(&path);
                    Err(err.into())
                }
            }
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn x<T>(result: Result<T, XtaskError>) -> Result<T, Box<dyn Error>> {
        result.map_err(|err| err.to_string().into())
    }

    fn write(root: &Path, relative: &str, bytes: &str) -> TestResult {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, bytes)?;
        Ok(())
    }

    fn make_executable(path: &Path) -> TestResult {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    fn is_executable(path: &Path) -> Result<bool, Box<dyn Error>> {
        Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o111 != 0)
    }

    /// `git init` plus one commit of everything not ignored.
    fn git_repo(root: &Path) -> TestResult {
        x(scratch_git(
            root,
            &["init", "-q", "--template=", "-b", "main"],
        ))?;
        commit_all(root)
    }

    fn commit_all(root: &Path) -> TestResult {
        x(scratch_git(root, &["add", "-A"]))?;
        x(scratch_git(
            root,
            &["commit", "-q", "--no-verify", "--allow-empty", "-m", "test"],
        ))?;
        Ok(())
    }

    fn strings(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|path| (*path).to_string()).collect()
    }

    fn change(path: &str, kind: ChangeKind) -> Change {
        Change {
            path: path.to_string(),
            kind,
        }
    }

    #[test]
    fn source_files_lists_tracked_and_untracked_but_not_ignored() -> TestResult {
        let root = Dir::new("source-ignored")?;
        write(root.path(), ".gitignore", "ignored.txt\n")?;
        write(root.path(), "tracked.txt", "tracked\n")?;
        git_repo(root.path())?;
        write(root.path(), "untracked.txt", "untracked\n")?;
        write(root.path(), "ignored.txt", "ignored\n")?;

        let files = x(source_files(root.path()))?;
        assert_eq!(
            files,
            strings(&[".gitignore", "tracked.txt", "untracked.txt"])
        );
        Ok(())
    }

    #[test]
    fn source_files_omits_paths_deleted_from_disk() -> TestResult {
        let root = Dir::new("source-deleted")?;
        write(root.path(), "a.txt", "a\n")?;
        write(root.path(), "b.txt", "b\n")?;
        git_repo(root.path())?;
        fs::remove_file(root.path().join("b.txt"))?;

        assert_eq!(x(source_files(root.path()))?, strings(&["a.txt"]));
        Ok(())
    }

    #[test]
    fn sync_copies_bytes_executable_bit_and_symlinks() -> TestResult {
        let root = Dir::new("sync-copy-root")?;
        let scratch = Dir::new("sync-copy-scratch")?;
        write(root.path(), "bin/run.sh", "#!/bin/sh\necho hi\n")?;
        make_executable(&root.path().join("bin/run.sh"))?;
        write(root.path(), "data/a.json", "{\"signature\":\"00\"}\n")?;
        std::os::unix::fs::symlink("data/a.json", root.path().join("link"))?;
        let files = strings(&["bin/run.sh", "data/a.json", "link"]);

        x(sync_scratch(root.path(), scratch.path(), &files))?;

        assert_eq!(
            fs::read(scratch.path().join("bin/run.sh"))?,
            b"#!/bin/sh\necho hi\n"
        );
        assert!(is_executable(&scratch.path().join("bin/run.sh"))?);
        assert_eq!(
            fs::read(scratch.path().join("data/a.json"))?,
            b"{\"signature\":\"00\"}\n"
        );
        assert!(!is_executable(&scratch.path().join("data/a.json"))?);
        assert!(fs::symlink_metadata(scratch.path().join("link"))?
            .file_type()
            .is_symlink());
        assert_eq!(
            fs::read_link(scratch.path().join("link"))?,
            PathBuf::from("data/a.json")
        );
        Ok(())
    }

    #[test]
    fn sync_leaves_identical_files_untouched() -> TestResult {
        let root = Dir::new("sync-untouched-root")?;
        let scratch = Dir::new("sync-untouched-scratch")?;
        write(root.path(), "a.txt", "same\n")?;
        let files = strings(&["a.txt"]);
        x(sync_scratch(root.path(), scratch.path(), &files))?;

        let copy = scratch.path().join("a.txt");
        let old = UNIX_EPOCH + Duration::from_secs(1_000_000);
        File::options().write(true).open(&copy)?.set_modified(old)?;

        x(sync_scratch(root.path(), scratch.path(), &files))?;
        assert_eq!(fs::metadata(&copy)?.modified()?, old);
        Ok(())
    }

    #[test]
    fn sync_removes_paths_absent_from_source() -> TestResult {
        let root = Dir::new("sync-remove-root")?;
        let scratch = Dir::new("sync-remove-scratch")?;
        let outside = Dir::new("sync-remove-outside")?;
        write(outside.path(), "keep.txt", "outside\n")?;
        write(root.path(), "keep.txt", "keep\n")?;
        write(scratch.path(), MARKER, "marker\n")?;
        write(scratch.path(), "stale.txt", "stale\n")?;
        write(scratch.path(), "stale-dir/nested/x.txt", "stale\n")?;
        write(scratch.path(), "keep-dir/stale.txt", "stale\n")?;
        std::os::unix::fs::symlink(outside.path(), scratch.path().join("escape"))?;

        x(sync_scratch(
            root.path(),
            scratch.path(),
            &strings(&["keep.txt"]),
        ))?;

        assert!(!path_present(&scratch.path().join("stale.txt"))?);
        assert!(!path_present(&scratch.path().join("stale-dir"))?);
        assert!(!path_present(&scratch.path().join("keep-dir"))?);
        assert!(!path_present(&scratch.path().join("escape"))?);
        assert_eq!(fs::read(scratch.path().join("keep.txt"))?, b"keep\n");
        assert!(path_present(&scratch.path().join(MARKER))?);
        assert!(path_present(&scratch.path().join(".git"))?);
        assert_eq!(fs::read(outside.path().join("keep.txt"))?, b"outside\n");
        Ok(())
    }

    #[test]
    fn sync_leaves_scratch_git_status_empty() -> TestResult {
        let root = Dir::new("sync-status-root")?;
        let scratch = Dir::new("sync-status-scratch")?;
        write(root.path(), ".gitignore", "*.log\n")?;
        write(root.path(), "a.txt", "a\n")?;
        write(root.path(), "forced.log", "tracked though ignored\n")?;
        write(scratch.path(), MARKER, "marker\n")?;
        let files = strings(&[".gitignore", "a.txt", "forced.log"]);

        x(sync_scratch(root.path(), scratch.path(), &files))?;
        assert_eq!(x(changes(scratch.path()))?, Vec::new());

        // A second sync after a change in the source commits again.
        write(root.path(), "a.txt", "a2\n")?;
        x(sync_scratch(root.path(), scratch.path(), &files))?;
        assert_eq!(x(changes(scratch.path()))?, Vec::new());

        // The ignored-but-listed file is tracked, so a generator's edit shows.
        write(scratch.path(), "forced.log", "edited\n")?;
        assert_eq!(
            x(changes(scratch.path()))?,
            vec![change("forced.log", ChangeKind::Modified)]
        );
        Ok(())
    }

    #[test]
    fn scratch_inside_or_around_the_workspace_is_refused() -> TestResult {
        let base = Dir::new("scratch-placement")?;
        let root = base.path().join("ws");
        fs::create_dir(&root)?;

        for refused in [
            root.join("sub/scratch"),
            root.clone(),
            base.path().to_path_buf(),
        ] {
            match prepare_scratch(&root, &refused) {
                Ok(path) => return Err(format!("scratch {} was accepted", path.display()).into()),
                Err(err) => assert!(
                    matches!(err, XtaskError::Usage(_)),
                    "{}: {err}",
                    refused.display()
                ),
            }
        }
        assert!(!path_present(&root.join("sub"))?);

        let accepted = x(prepare_scratch(&root, &base.path().join("other")))?;
        assert!(path_present(&accepted.join(MARKER))?);
        Ok(())
    }

    #[test]
    fn non_empty_scratch_without_marker_is_refused() -> TestResult {
        let base = Dir::new("scratch-marker")?;
        let root = base.path().join("ws");
        fs::create_dir(&root)?;
        let occupied = base.path().join("occupied");
        write(&occupied, "precious.txt", "keep\n")?;

        match prepare_scratch(&root, &occupied) {
            Ok(_) => return Err("non-empty scratch without marker was accepted".into()),
            Err(err) => assert!(matches!(err, XtaskError::Usage(_)), "{err}"),
        }
        assert_eq!(fs::read(occupied.join("precious.txt"))?, b"keep\n");
        assert!(!path_present(&occupied.join(MARKER))?);

        let empty = base.path().join("empty");
        fs::create_dir(&empty)?;
        x(prepare_scratch(&root, &empty))?;
        assert!(path_present(&empty.join(MARKER))?);

        write(&empty, "previous-run.txt", "x\n")?;
        x(prepare_scratch(&root, &empty))?;
        Ok(())
    }

    #[test]
    fn default_scratch_is_stable_and_differs_per_root() -> TestResult {
        let first = default_scratch(Path::new("/work/one"));
        assert_eq!(first, default_scratch(Path::new("/work/one")));
        assert_ne!(first, default_scratch(Path::new("/work/two")));
        assert_eq!(first.parent(), Some(std::env::temp_dir().as_path()));
        let name = first
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or("scratch has no UTF-8 file name")?;
        let suffix = name
            .strip_prefix("chio-regen-signed-")
            .ok_or("scratch name lacks its prefix")?;
        assert_eq!(suffix.len(), 16);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
        Ok(())
    }

    #[test]
    fn tree_digest_changes_with_bytes_mode_and_link_target() -> TestResult {
        let root = Dir::new("digest")?;
        write(root.path(), "a.txt", "a\n")?;
        write(root.path(), "b.txt", "b\n")?;
        std::os::unix::fs::symlink("a.txt", root.path().join("link"))?;
        let files = strings(&["a.txt", "b.txt", "link"]);

        let original = x(tree_digest(root.path(), &files))?;
        assert_eq!(original, x(tree_digest(root.path(), &files))?);

        write(root.path(), "a.txt", "A\n")?;
        let bytes_changed = x(tree_digest(root.path(), &files))?;
        assert_ne!(bytes_changed, original);

        make_executable(&root.path().join("a.txt"))?;
        let mode_changed = x(tree_digest(root.path(), &files))?;
        assert_ne!(mode_changed, bytes_changed);

        fs::remove_file(root.path().join("link"))?;
        std::os::unix::fs::symlink("b.txt", root.path().join("link"))?;
        let link_changed = x(tree_digest(root.path(), &files))?;
        assert_ne!(link_changed, mode_changed);
        Ok(())
    }

    #[test]
    fn changes_reports_added_modified_and_deleted() -> TestResult {
        let root = Dir::new("changes")?;
        write(root.path(), "a.txt", "a\n")?;
        write(root.path(), "b.txt", "b\n")?;
        write(root.path(), "c.txt", "c\n")?;
        git_repo(root.path())?;
        assert_eq!(x(changes(root.path()))?, Vec::new());

        write(root.path(), "a.txt", "a2\n")?;
        fs::remove_file(root.path().join("b.txt"))?;
        write(root.path(), "new/d.txt", "d\n")?;

        assert_eq!(
            x(changes(root.path()))?,
            vec![
                change("a.txt", ChangeKind::Modified),
                change("b.txt", ChangeKind::Deleted),
                change("new/d.txt", ChangeKind::Added),
            ]
        );
        Ok(())
    }

    #[test]
    fn check_mode_ignores_source_bound_directories() -> TestResult {
        let dir = SOURCE_BOUND_FIXTURE_DIRS
            .first()
            .ok_or("no source-bound fixture directory")?;
        let bound = change(&format!("{dir}state.json"), ChangeKind::Modified);
        let other = change("tests/bindings/vectors/x.json", ChangeKind::Modified);

        assert_eq!(drop_source_bound(vec![bound, other.clone()]), vec![other]);
        Ok(())
    }

    #[test]
    fn apply_writes_and_deletes_exactly_the_changes() -> TestResult {
        let root = Dir::new("apply-root")?;
        let scratch = Dir::new("apply-scratch")?;
        write(root.path(), "mod.txt", "old\n")?;
        write(root.path(), "gone/del.txt", "delete me\n")?;
        write(root.path(), "untouched.txt", "root bytes\n")?;
        write(scratch.path(), "mod.txt", "new\n")?;
        make_executable(&scratch.path().join("mod.txt"))?;
        write(scratch.path(), "add/new.txt", "added\n")?;
        write(scratch.path(), "untouched.txt", "scratch bytes\n")?;

        x(apply(
            root.path(),
            scratch.path(),
            &[
                change("add/new.txt", ChangeKind::Added),
                change("gone/del.txt", ChangeKind::Deleted),
                change("mod.txt", ChangeKind::Modified),
            ],
        ))?;

        assert_eq!(fs::read(root.path().join("add/new.txt"))?, b"added\n");
        assert_eq!(fs::read(root.path().join("mod.txt"))?, b"new\n");
        assert!(is_executable(&root.path().join("mod.txt"))?);
        assert!(!path_present(&root.path().join("gone/del.txt"))?);
        assert!(!path_present(&root.path().join("gone"))?);
        assert_eq!(
            fs::read(root.path().join("untouched.txt"))?,
            b"root bytes\n"
        );
        Ok(())
    }

    #[test]
    fn write_refuses_when_the_working_tree_moved() -> TestResult {
        let root = Dir::new("moved-root")?;
        let scratch = Dir::new("moved-scratch")?;
        write(root.path(), "a.txt", "a\n")?;
        write(root.path(), "b.txt", "b\n")?;
        git_repo(root.path())?;
        write(scratch.path(), "a.txt", "regenerated\n")?;
        let before = x(tree_digest(root.path(), &x(source_files(root.path()))?))?;

        write(root.path(), "b.txt", "edited during the run\n")?;
        let changes = [change("a.txt", ChangeKind::Modified)];
        match apply_if_unchanged(root.path(), scratch.path(), &before, &changes) {
            Ok(_) => return Err("write proceeded after the working tree moved".into()),
            Err(err) => {
                assert!(matches!(err, XtaskError::Drift(_)), "{err}");
                assert!(err.to_string().contains("nothing written"), "{err}");
            }
        }
        assert_eq!(fs::read(root.path().join("a.txt"))?, b"a\n");

        // With an unchanged tree the same call writes.
        let before = x(tree_digest(root.path(), &x(source_files(root.path()))?))?;
        assert_eq!(
            x(apply_if_unchanged(
                root.path(),
                scratch.path(),
                &before,
                &changes
            ))?,
            1
        );
        assert_eq!(fs::read(root.path().join("a.txt"))?, b"regenerated\n");
        Ok(())
    }
}
