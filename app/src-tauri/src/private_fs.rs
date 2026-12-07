//! Files only this user may read: the saved connections and the log. On Unix they are created
//! with mode 0600 inside directories with mode 0700; elsewhere the OS defaults apply (per-user
//! profile directories on Windows).

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Create `dir` (and its parents) and make `dir` itself private to this user.
pub fn create_dir(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        builder.mode(0o700);
        builder.create(dir)?;
        // An existing directory keeps its old mode with `create`: tighten it.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    builder.create(dir)
}

/// Open `path` with `options`, creating it private to this user. An existing file is tightened too.
pub fn open(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let file = options.mode(0o600).open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    options.open(path)
}

/// Replace `path` with `bytes`, private to this user: write a temporary file next to it, sync it,
/// then rename it over the old one so a crash never leaves a half-written file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    if let Some(dir) = path.parent() {
        create_dir(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    open(OpenOptions::new().write(true).create(true).truncate(true), &tmp)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

/// A saved list (a JSON array) read back from `path`, keeping every entry that is still usable.
///
/// - A missing file is an empty list.
/// - Entries that do not deserialize, or that `accept` turns down, are written to a timestamped
///   `<file>.corrupt-<unix secs>` next to it (only those entries; the good ones stay in the list)
///   and a warning is logged. A file that is not a JSON array at all is copied there whole.
/// - Any other read error, or a failure to keep the bad entries aside, is an `Err`: the caller must
///   not save over the file then, or what it could not read would be lost.
pub fn read_list<T, U>(path: &Path, what: &str, mut accept: impl FnMut(T) -> Option<U>) -> Result<Vec<U>, String>
where
    T: serde::de::DeserializeOwned,
{
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            tracing::error!(error = %e, path = %path.display(), "cannot read the {what} file; it will not be saved over");
            return Err(e.to_string());
        }
    };
    let mut good_raw = Vec::new();
    let (kept, leftovers): (Vec<U>, Vec<u8>) = match serde_json::from_slice::<Vec<serde_json::Value>>(&bytes) {
        Ok(values) => {
            let mut kept = Vec::with_capacity(values.len());
            let mut bad = Vec::new();
            for value in values {
                match T::deserialize(&value).ok().and_then(&mut accept) {
                    Some(item) => {
                        kept.push(item);
                        good_raw.push(value);
                    }
                    None => bad.push(value),
                }
            }
            let leftovers = if bad.is_empty() {
                Vec::new()
            } else {
                serde_json::to_vec_pretty(&bad).map_err(|e| e.to_string())?
            };
            (kept, leftovers)
        }
        Err(error) => {
            tracing::error!(%error, path = %path.display(), "the {what} file is not a list");
            (Vec::new(), bytes)
        }
    };
    if !leftovers.is_empty() {
        let backup = corrupt_path(path);
        if let Err(error) = write_atomic(&backup, &leftovers) {
            tracing::error!(%error, path = %path.display(), "cannot keep the unreadable {what} aside; the file will not be saved over");
            return Err(format!("some entries are unreadable and could not be kept aside: {error}"));
        }
        tracing::warn!(backup = %backup.display(), kept = kept.len(), "some saved {what} are unreadable; they were kept aside");
        // Leave only the readable entries in the file, so the next start doesn't make another
        // backup of the same entries. The bad ones are safe in the backup by now.
        let rewritten = serde_json::to_vec_pretty(&good_raw).map_err(|e| e.to_string())?;
        if let Err(error) = write_atomic(path, &rewritten) {
            tracing::warn!(%error, path = %path.display(), "cannot rewrite the {what} file without the unreadable entries");
        }
    }
    Ok(kept)
}

/// `<file>.corrupt-<unix secs>` next to `path`, not yet taken.
fn corrupt_path(path: &Path) -> std::path::PathBuf {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let mut candidate = path.with_file_name(format!("{name}.corrupt-{secs}"));
    let mut n = 1;
    while candidate.exists() {
        candidate = path.with_file_name(format!("{name}.corrupt-{secs}-{n}"));
        n += 1;
    }
    candidate
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn files_and_directories_are_private() {
        let root = std::env::temp_dir().join(format!("rc-private-fs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("a").join("b");
        create_dir(&dir).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);

        // A file that already exists with a loose mode is tightened as well.
        let path = dir.join("f");
        std::fs::write(&path, b"x").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        open(OpenOptions::new().append(true), &path).unwrap();
        assert_eq!(mode(&path), 0o600);
        let fresh = dir.join("g");
        open(OpenOptions::new().create(true).write(true), &fresh).unwrap();
        assert_eq!(mode(&fresh), 0o600);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unreadable_entries_are_kept_aside_and_the_rest_loaded() {
        let root = std::env::temp_dir().join(format!("rc-read-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        create_dir(&root).unwrap();
        let path = root.join("list.json");
        let even = |n: u32| n.is_multiple_of(2).then_some(n);

        assert_eq!(read_list::<u32, u32>(&path, "test", even).unwrap(), Vec::<u32>::new(), "missing is empty");

        std::fs::write(&path, br#"[2, "x", 3, 4, {"a":1}]"#).unwrap();
        assert_eq!(read_list::<u32, u32>(&path, "test", even).unwrap(), vec![2, 4]);
        let backups: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("list.json.corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1);
        let kept: serde_json::Value = serde_json::from_slice(&std::fs::read(&backups[0]).unwrap()).unwrap();
        assert_eq!(kept, serde_json::json!(["x", 3, {"a": 1}]), "only the leftovers");
        assert_eq!(std::fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777, 0o600);

        // Not a list at all: copied aside whole, a second backup name.
        std::fs::write(&path, b"{oops").unwrap();
        assert!(read_list::<u32, u32>(&path, "test", even).unwrap().is_empty());
        let count = std::fs::read_dir(&root).unwrap().count();
        assert_eq!(count, 3, "file plus two backups");

        // Unreadable (a directory where the file should be): an error, never an empty list.
        let dir_path = root.join("dir.json");
        std::fs::create_dir(&dir_path).unwrap();
        assert!(read_list::<u32, u32>(&dir_path, "test", even).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
