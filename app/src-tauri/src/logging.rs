//! One log file in the app's log directory. It is what the user sends back when something fails,
//! so it is verbose about protocol steps and never contains credentials or clipboard text.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tracing_subscriber::fmt::MakeWriter;

use crate::private_fs;

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const TAIL_BYTES: u64 = 256 * 1024;

/// The open log file and how much is in it. Past [`MAX_LOG_BYTES`] it is rotated the same way as
/// at startup (moved to `.old`, a fresh file started), so a long or noisy run cannot fill the disk.
struct LogFile {
    path: PathBuf,
    /// `None` after a rotation failed to open a new file: further lines are dropped.
    file: Option<File>,
    written: u64,
}

impl LogFile {
    fn open(path: PathBuf) -> std::io::Result<Self> {
        let file = private_fs::open(OpenOptions::new().create(true).append(true), &path)?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self { path, file: Some(file), written })
    }

    fn rotate(&mut self) {
        self.file = None;
        let _ = std::fs::rename(&self.path, old_path(&self.path));
        self.file = private_fs::open(OpenOptions::new().create(true).append(true), &self.path).ok();
        self.written = 0;
    }

    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written > 0 && self.written.saturating_add(buf.len() as u64) > MAX_LOG_BYTES {
            self.rotate();
        }
        match self.file.as_mut() {
            Some(file) => {
                let n = file.write(buf)?;
                self.written = self.written.saturating_add(n as u64);
                Ok(n)
            }
            None => Ok(buf.len()),
        }
    }
}

fn old_path(path: &Path) -> PathBuf {
    path.with_extension("log.old")
}

#[derive(Clone)]
struct FileWriter(Arc<Mutex<LogFile>>);

impl std::io::Write for FileWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.0.lock() {
            Ok(mut log) => log.write(buf),
            Err(_) => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.0.lock() {
            Ok(mut log) => log.file.as_mut().map_or(Ok(()), std::io::Write::flush),
            Err(_) => Ok(()),
        }
    }
}

impl<'a> MakeWriter<'a> for FileWriter {
    type Writer = FileWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Start logging to `dir/remote-control.log` and return that path. An oversized log from earlier
/// runs is moved to `.old` first, and so is the current one whenever it outgrows the budget.
pub fn init(dir: &Path) -> PathBuf {
    let path = dir.join("remote-control.log");
    let _ = private_fs::create_dir(dir);
    if std::fs::metadata(&path).map(|m| m.len() > MAX_LOG_BYTES).unwrap_or(false) {
        let _ = std::fs::rename(&path, old_path(&path));
    }
    let filter = tracing_subscriber::EnvFilter::try_from_env("RC_LOG").unwrap_or_else(|_| {
        "info,remote_control_lib=debug,rc_rdp=debug,rc_vnc=debug,rc_tunnel=debug,ironrdp_connector=debug".into()
    });
    match LogFile::open(path.clone()) {
        Ok(log) => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(FileWriter(Arc::new(Mutex::new(log))))
                .try_init();
        }
        Err(error) => {
            let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
            tracing::error!(%error, path = %path.display(), "cannot open the log file; logging to stderr");
        }
    }
    path
}

/// The last part of the log file as text.
pub fn tail(path: &Path) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(TAIL_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    let _ = file.read_to_end(&mut bytes);
    let text = String::from_utf8_lossy(&bytes);
    // Drop the partial first line when we started mid-file.
    match (start > 0, text.find('\n')) {
        (true, Some(i)) => text[i + 1..].to_owned(),
        _ => text.into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_rotates_when_it_outgrows_its_budget() {
        let dir = std::env::temp_dir().join(format!("rc-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        private_fs::create_dir(&dir).unwrap();
        let path = dir.join("remote-control.log");
        // Start just under the budget, as if earlier runs had written it.
        std::fs::write(&path, vec![b'a'; (MAX_LOG_BYTES - 10) as usize]).unwrap();
        let mut log = LogFile::open(path.clone()).unwrap();
        assert_eq!(log.write(b"12345\n").unwrap(), 6);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), MAX_LOG_BYTES - 4);
        log.write(b"this line does not fit\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "this line does not fit\n");
        assert_eq!(std::fs::metadata(old_path(&path)).unwrap().len(), MAX_LOG_BYTES - 4);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
