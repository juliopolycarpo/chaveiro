// SPDX-License-Identifier: GPL-3.0-or-later

//! The audit log on disk: one JSON object per line, appended, rotated by size.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditRecord, AuditSink};
use chaveiro_core::timestamp::rfc3339_utc;

use crate::diagnostics;

/// How much audit history is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditLimits {
    /// The log is rotated before it grows past this size.
    pub max_file_bytes: u64,
    /// How many rotated files are kept beside the current one.
    pub rotated_files: u32,
    /// Rotated files older than this are deleted.
    pub max_age: Duration,
}

impl Default for AuditLimits {
    /// 10 MiB per file, four rotated files, 90 days.
    fn default() -> Self {
        Self {
            max_file_bytes: 10 * 1024 * 1024,
            rotated_files: 4,
            max_age: Duration::from_secs(90 * 24 * 3600),
        }
    }
}

struct OpenLog {
    file: File,
    size: u64,
}

/// Called after each record is written, to say that the log grew.
type AppendListener = Box<dyn Fn() + Send + Sync>;

/// The audit log file.
pub struct AuditLog {
    path: PathBuf,
    limits: AuditLimits,
    open: Mutex<OpenLog>,
    /// Set once, by whoever tells clients that the log grew.
    on_append: OnceLock<AppendListener>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("path", &self.path)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl AuditLog {
    /// Opens the log at `path` for appending, creating it and its directory, readable by
    /// the user only.
    pub fn open(path: &Path, limits: AuditLimits) -> io::Result<Self> {
        if let Some(directory) = path.parent() {
            create_private_directory(directory)?;
        }
        let open = open_for_append(path)?;
        let log = Self {
            path: path.to_owned(),
            limits,
            open: Mutex::new(open),
            on_append: OnceLock::new(),
        };
        log.delete_expired(SystemTime::now());
        Ok(log)
    }

    /// Calls `listener` after every record written from now on, on the thread that wrote
    /// it. It must not block, and it runs with the log unlocked, so it may read the log.
    /// Only the first listener is kept: there is one daemon to tell.
    pub fn on_append(&self, listener: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_append.set(Box::new(listener));
    }

    /// Appends `event`, stamped with `time`.
    pub fn append(&self, event: &AuditEvent, time: SystemTime) -> io::Result<()> {
        let record = AuditRecord { time: rfc3339_utc(time), event: event.clone() };
        let mut line = serde_json::to_vec(&record).map_err(io::Error::other)?;
        line.push(b'\n');
        let length = line.len() as u64;

        {
            let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
            if open.size > 0 && open.size + length > self.limits.max_file_bytes {
                self.rotate(&mut open, time)?;
            }
            // One write per record: with the file in append mode the line lands whole.
            open.file.write_all(&line)?;
            open.size += length;
        }
        // After the lock, so a listener that reads the log back does not wait for itself.
        if let Some(listener) = self.on_append.get() {
            listener();
        }
        Ok(())
    }

    fn rotated_path(&self, index: u32) -> PathBuf {
        let mut name = OsString::from(self.path.as_os_str());
        name.push(format!(".{index}"));
        PathBuf::from(name)
    }

    /// Shifts `audit.jsonl.N` to `N+1`, dropping the oldest, and starts a new file.
    fn rotate(&self, open: &mut OpenLog, now: SystemTime) -> io::Result<()> {
        if self.limits.rotated_files == 0 {
            // Nothing is kept: start over in place. An append-only handle may not
            // truncate on Windows, so the file is emptied through a handle of its own.
            OpenOptions::new().write(true).truncate(true).open(&self.path)?;
            *open = open_for_append(&self.path)?;
            return Ok(());
        }
        let _ = fs::remove_file(self.rotated_path(self.limits.rotated_files));
        for index in (1..self.limits.rotated_files).rev() {
            let _ = fs::rename(self.rotated_path(index), self.rotated_path(index + 1));
        }
        fs::rename(&self.path, self.rotated_path(1))?;
        *open = open_for_append(&self.path)?;
        self.delete_expired(now);
        Ok(())
    }

    /// Deletes rotated files last written longer ago than the limit.
    fn delete_expired(&self, now: SystemTime) {
        for index in 1..=self.limits.rotated_files {
            let path = self.rotated_path(index);
            let expired = fs::metadata(&path).and_then(|metadata| metadata.modified()).is_ok_and(
                |modified| now.duration_since(modified).is_ok_and(|age| age > self.limits.max_age),
            );
            if expired {
                let _ = fs::remove_file(path);
            }
        }
    }

    /// The last `limit` records, oldest first, reading rotated files as needed. Lines
    /// that do not parse are skipped: a log cut short by a crash still reads.
    pub fn recent(&self, limit: usize) -> io::Result<Vec<AuditRecord>> {
        // Keep new records out while reading, so a rotation cannot move a file mid-read.
        let _open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let mut newest_first: Vec<Vec<AuditRecord>> = Vec::new();
        let mut count = 0;
        let files = std::iter::once(self.path.clone())
            .chain((1..=self.limits.rotated_files).map(|index| self.rotated_path(index)));
        for path in files {
            if count >= limit {
                break;
            }
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let records: Vec<AuditRecord> = BufReader::new(file)
                .lines()
                .map_while(Result::ok)
                .filter_map(|line| serde_json::from_str(&line).ok())
                .collect();
            count += records.len();
            newest_first.push(records);
        }
        let mut records: Vec<AuditRecord> = newest_first.into_iter().rev().flatten().collect();
        let excess = records.len().saturating_sub(limit);
        records.drain(..excess);
        Ok(records)
    }
}

/// What to do about a signature refused because no dialog could open, for the daemon's
/// log: on a machine without a graphical session that is every signature with a locked
/// key, and the audit reason alone does not say how to get one through.
fn headless_signature_hint(event: &AuditEvent) -> Option<String> {
    let refused_for_want_of_a_dialog = event.action == AuditAction::Sign
        && event.outcome == AuditOutcome::Refused
        && event.reason.as_deref() == Some("no-prompter");
    let key = event.subject.as_deref()?;
    refused_for_want_of_a_dialog.then(|| {
        format!(
            "signature with key {key:?} refused: no dialog can open. `chaveiro ssh unlock {key}` \
             asks for its passphrase in a terminal, and with gate = \"none\" the key then signs \
             without asking until its retention ends"
        )
    })
}

impl AuditSink for AuditLog {
    fn record(&self, event: AuditEvent) {
        if let Some(hint) = headless_signature_hint(&event) {
            diagnostics::warning(format_args!("{hint}"));
        }
        if let Err(error) = self.append(&event, SystemTime::now()) {
            // The request was already decided; losing its record is reported, not fatal.
            diagnostics::error(format_args!(
                "audit record not written to {}: {error}",
                self.path.display()
            ));
        }
    }
}

fn open_for_append(path: &Path) -> io::Result<OpenLog> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    let size = file.metadata()?.len();
    Ok(OpenLog { file, size })
}

#[cfg(unix)]
fn create_private_directory(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(directory)
}

/// On Windows a directory under the user's profile inherits an access list for that user.
#[cfg(not(unix))]
fn create_private_directory(directory: &Path) -> io::Result<()> {
    fs::create_dir_all(directory)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::UNIX_EPOCH;

    use super::*;

    #[test]
    fn a_signature_refused_for_want_of_a_dialog_says_how_to_unlock_the_key() {
        let refused = |reason: &str| AuditEvent {
            subject: Some("work".to_owned()),
            reason: Some(reason.to_owned()),
            ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Refused)
        };

        let hint = headless_signature_hint(&refused("no-prompter")).unwrap();
        assert!(hint.contains("`chaveiro ssh unlock work`"), "received: {hint}");
        assert!(hint.contains("gate = \"none\""), "received: {hint}");

        for other in [
            refused("origin-not-allowed"),
            AuditEvent { action: AuditAction::Unlock, ..refused("no-prompter") },
            AuditEvent { outcome: AuditOutcome::Denied, ..refused("no-prompter") },
        ] {
            assert_eq!(headless_signature_hint(&other), None, "received for {other:?}");
        }
    }

    struct TemporaryLog {
        directory: PathBuf,
        path: PathBuf,
    }

    impl TemporaryLog {
        fn new(label: &str) -> Self {
            let directory =
                std::env::temp_dir().join(format!("chaveiro-audit-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            Self { path: directory.join("state").join("audit.jsonl"), directory }
        }
    }

    impl Drop for TemporaryLog {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn sign_event(subject: &str) -> AuditEvent {
        AuditEvent {
            subject: Some(subject.to_owned()),
            ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed)
        }
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn subjects(records: &[AuditRecord]) -> Vec<&str> {
        records.iter().map(|record| record.event.subject.as_deref().unwrap()).collect()
    }

    #[test]
    fn records_are_appended_one_json_line_each() {
        let temporary = TemporaryLog::new("append");
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("work"), at(1_796_663_354)).unwrap();
        log.append(&sign_event("home"), at(1_796_663_355)).unwrap();

        let text = fs::read_to_string(&temporary.path).unwrap();
        assert_eq!(
            text,
            "{\"time\":\"2026-12-07T17:09:14.000Z\",\"action\":\"sign\",\"outcome\":\"allowed\",\"subject\":\"work\"}\n\
             {\"time\":\"2026-12-07T17:09:15.000Z\",\"action\":\"sign\",\"outcome\":\"allowed\",\"subject\":\"home\"}\n"
        );
    }

    #[test]
    fn the_listener_hears_each_written_record_with_the_log_unlocked() {
        let temporary = TemporaryLog::new("listener");
        let log = Arc::new(AuditLog::open(&temporary.path, AuditLimits::default()).unwrap());
        let heard = Arc::new(Mutex::new(Vec::<usize>::new()));
        let (reader, record_of) = (Arc::clone(&log), Arc::clone(&heard));
        // The listener reads the log back, as a client woken by the event does: it would
        // wait for itself if the append still held the lock.
        log.on_append(move || {
            record_of.lock().unwrap().push(reader.recent(100).unwrap().len());
        });
        log.append(&sign_event("one"), at(1)).unwrap();
        log.append(&sign_event("two"), at(2)).unwrap();
        assert_eq!(
            *heard.lock().unwrap(),
            [1, 2],
            "(records on disk when the listener ran): expected one more each time"
        );
    }

    #[test]
    fn a_record_that_could_not_be_written_is_not_announced() {
        let temporary = TemporaryLog::new("unwritten");
        let writable = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        drop(writable);
        // The same file opened for reading only: every write to it fails.
        let unwritable = AuditLog {
            path: temporary.path.clone(),
            limits: AuditLimits::default(),
            open: Mutex::new(OpenLog { file: File::open(&temporary.path).unwrap(), size: 0 }),
            on_append: OnceLock::new(),
        };
        let heard = Arc::new(Mutex::new(0_u32));
        let counter = Arc::clone(&heard);
        unwritable.on_append(move || *counter.lock().unwrap() += 1);
        assert!(
            unwritable.append(&sign_event("lost"), at(1)).is_err(),
            "(append to a read-only handle): expected an error"
        );
        assert_eq!(*heard.lock().unwrap(), 0, "(announcements after a failed write): expected 0");
    }

    #[test]
    fn reopening_continues_the_same_file() {
        let temporary = TemporaryLog::new("reopen");
        AuditLog::open(&temporary.path, AuditLimits::default())
            .unwrap()
            .append(&sign_event("one"), at(1))
            .unwrap();
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("two"), at(2)).unwrap();
        assert_eq!(subjects(&log.recent(10).unwrap()), ["one", "two"]);
    }

    #[test]
    fn sink_stamps_records_with_the_current_time() {
        let temporary = TemporaryLog::new("sink");
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.record(sign_event("work"));
        let records = log.recent(1).unwrap();
        assert_eq!(subjects(&records), ["work"]);
        assert!(records[0].time.as_str() > "2026-01-01", "received: {}", records[0].time);
    }

    #[test]
    fn log_rotates_by_size_and_drops_the_oldest_file() {
        let temporary = TemporaryLog::new("rotate");
        // Each record is 90 bytes; two fit in a file.
        let limits =
            AuditLimits { max_file_bytes: 200, rotated_files: 2, ..AuditLimits::default() };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for index in 0..7 {
            log.append(&sign_event(&format!("key-{index}")), at(index)).unwrap();
        }

        // Seven records in pairs: 0-1 dropped, 2-3 in .2, 4-5 in .1, 6 current.
        assert_eq!(
            subjects(&log.recent(100).unwrap()),
            ["key-2", "key-3", "key-4", "key-5", "key-6"]
        );
        assert!(fs::metadata(log.rotated_path(2)).is_ok());
        assert!(fs::metadata(log.rotated_path(3)).is_err());
        assert!(fs::metadata(&temporary.path).unwrap().len() <= 200);
    }

    #[test]
    fn recent_returns_the_newest_records_across_files() {
        let temporary = TemporaryLog::new("recent");
        let limits =
            AuditLimits { max_file_bytes: 200, rotated_files: 4, ..AuditLimits::default() };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for index in 0..7 {
            log.append(&sign_event(&format!("key-{index}")), at(index)).unwrap();
        }
        assert_eq!(subjects(&log.recent(3).unwrap()), ["key-4", "key-5", "key-6"]);
        assert_eq!(subjects(&log.recent(1).unwrap()), ["key-6"]);
        assert!(log.recent(0).unwrap().is_empty());
    }

    #[test]
    fn keeping_no_rotated_files_starts_over_in_place() {
        let temporary = TemporaryLog::new("truncate");
        let limits =
            AuditLimits { max_file_bytes: 200, rotated_files: 0, ..AuditLimits::default() };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for index in 0..3 {
            log.append(&sign_event(&format!("key-{index}")), at(index)).unwrap();
        }
        assert_eq!(subjects(&log.recent(10).unwrap()), ["key-2"]);
    }

    #[test]
    fn rotated_files_past_the_age_limit_are_deleted() {
        let temporary = TemporaryLog::new("age");
        let limits = AuditLimits {
            max_file_bytes: 200,
            rotated_files: 3,
            max_age: Duration::from_secs(3600),
        };
        let log = AuditLog::open(&temporary.path, limits).unwrap();
        for index in 0..3 {
            log.append(&sign_event(&format!("key-{index}")), SystemTime::now()).unwrap();
        }
        assert!(fs::metadata(log.rotated_path(1)).is_ok());

        // Two hours from now the rotated file is too old.
        log.delete_expired(SystemTime::now() + Duration::from_secs(7200));
        assert!(fs::metadata(log.rotated_path(1)).is_err());
        assert_eq!(subjects(&log.recent(10).unwrap()), ["key-2"]);
    }

    #[test]
    fn damaged_lines_are_skipped_when_reading() {
        let temporary = TemporaryLog::new("damaged");
        let log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        log.append(&sign_event("before"), at(1)).unwrap();
        let mut file = OpenOptions::new().append(true).open(&temporary.path).unwrap();
        file.write_all(b"{\"time\":\"cut sho\nnot json\n").unwrap();
        log.append(&sign_event("after"), at(2)).unwrap();
        assert_eq!(subjects(&log.recent(10).unwrap()), ["before", "after"]);
    }

    #[cfg(unix)]
    #[test]
    fn log_and_its_directory_are_private_to_the_user() {
        use std::os::unix::fs::MetadataExt;
        let temporary = TemporaryLog::new("modes");
        let _log = AuditLog::open(&temporary.path, AuditLimits::default()).unwrap();
        assert_eq!(fs::metadata(&temporary.path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(temporary.path.parent().unwrap()).unwrap().mode() & 0o777, 0o700);
    }
}
