use chrono::{SecondsFormat, Utc};
use serde_json::Value;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

struct FileLog {
    dir: PathBuf,
    enabled: bool,
}

static FILE_LOG: OnceLock<Mutex<FileLog>> = OnceLock::new();

fn file_for_today(dir: &Path) -> PathBuf {
    dir.join(format!("app-{}.log", Utc::now().format("%Y-%m-%d")))
}

fn open_log(dir: &Path) -> io::Result<fs::File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(file_for_today(dir))
}

fn warn_disabled(dir: &Path, reason: &io::Error) {
    println!(
        "[WARN] File logging disabled — cannot write to {}: {reason}. Logging to stdout only. Set LOG_DIR to a writable path to re-enable.",
        dir.display()
    );
}

/// Probes the log directory once. A read-only or root-owned mount must not turn
/// every log line into an error, so file logging is switched off after a single
/// warning and stdout stays the source of truth.
pub fn init(dir: PathBuf) {
    let probe = fs::create_dir_all(&dir).and_then(|_| open_log(&dir).map(|_| ()));
    let enabled = match probe {
        Ok(()) => true,
        Err(e) => {
            warn_disabled(&dir, &e);
            false
        }
    };
    let _ = FILE_LOG.set(Mutex::new(FileLog { dir, enabled }));
}

pub fn log_file() -> Option<PathBuf> {
    let state = FILE_LOG.get()?.lock().ok()?;
    state.enabled.then(|| file_for_today(&state.dir))
}

pub fn log(level: &str, message: &str, data: Option<&Value>) {
    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let entry = match data {
        Some(d) => format!(
            "[{timestamp}] [{level}] {message}\n{}",
            serde_json::to_string_pretty(d).unwrap_or_default()
        ),
        None => format!("[{timestamp}] [{level}] {message}"),
    };

    println!("{entry}");

    let Some(lock) = FILE_LOG.get() else { return };
    let Ok(mut state) = lock.lock() else { return };
    if !state.enabled {
        return;
    }
    let written = open_log(&state.dir).and_then(|mut f| writeln!(f, "{entry}"));
    if let Err(e) = written {
        warn_disabled(&state.dir, &e);
        state.enabled = false;
    }
}
