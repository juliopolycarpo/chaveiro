// SPDX-License-Identifier: GPL-3.0-or-later

//! The journal of systemd, written to in its native protocol: one datagram to
//! `/run/systemd/journal/socket` per entry, with no library.
//!
//! journald learns the sender's process, user and executable from the kernel, not from the
//! datagram, so a program of the user cannot pass for the agent's process. It can still
//! write entries of its own under the same name; what it cannot do is take one back.

use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{Severity, SystemLog, SystemLogEntry};

/// Where journald listens.
const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

/// How long a write waits for journald to take a datagram before giving up on it.
const WRITE_TIMEOUT: Duration = Duration::from_millis(250);

/// The journal, through its socket.
#[derive(Debug)]
pub(super) struct JournalLog {
    socket: UnixDatagram,
    path: PathBuf,
    identifier: String,
}

impl JournalLog {
    /// The journal at its usual socket, or `None` when this system has no journald.
    pub(super) fn connect(identifier: &str) -> Option<Self> {
        Self::connect_at(Path::new(JOURNAL_SOCKET), identifier)
    }

    /// The journal at `path`, or `None` when nothing is there.
    pub(super) fn connect_at(path: &Path, identifier: &str) -> Option<Self> {
        if !path.exists() {
            return None;
        }
        let socket = UnixDatagram::unbound().ok()?;
        socket.set_write_timeout(Some(WRITE_TIMEOUT)).ok()?;
        Some(Self { socket, path: path.to_owned(), identifier: identifier.to_owned() })
    }
}

impl SystemLog for JournalLog {
    fn write(&self, entry: &SystemLogEntry<'_>) -> io::Result<()> {
        let datagram = encode(&self.identifier, entry)?;
        self.socket.send_to(&datagram, &self.path).map(|_| ())
    }
}

/// What journald calls the severity: the `syslog` priorities, 4 for a warning, 6 for info.
const fn priority(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "6",
        Severity::Warning => "4",
    }
}

/// Whether the journal accepts `name` as a field name.
fn is_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// One field in the native protocol: `NAME=value\n`, or, for a value with a line end in it,
/// `NAME\n`, the length of the value as 64 bits little endian, the value and `\n`.
fn push_field(datagram: &mut Vec<u8>, name: &str, value: &str) {
    datagram.extend_from_slice(name.as_bytes());
    if value.contains('\n') {
        datagram.push(b'\n');
        datagram.extend_from_slice(&(value.len() as u64).to_le_bytes());
    } else {
        datagram.push(b'=');
    }
    datagram.extend_from_slice(value.as_bytes());
    datagram.push(b'\n');
}

/// The datagram for `entry`.
fn encode(identifier: &str, entry: &SystemLogEntry<'_>) -> io::Result<Vec<u8>> {
    let mut datagram = Vec::new();
    push_field(&mut datagram, "SYSLOG_IDENTIFIER", identifier);
    push_field(&mut datagram, "PRIORITY", priority(entry.severity));
    push_field(&mut datagram, "MESSAGE", entry.message);
    for (name, value) in entry.fields {
        if !is_field_name(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "(journal field name): expected 1 to 64 of A-Z, 0-9 and _, not starting \
                     with _ | received: {name:?}"
                ),
            ));
        }
        push_field(&mut datagram, name, value);
    }
    Ok(datagram)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry<'a>(message: &'a str, fields: &'a [(&'a str, &'a str)]) -> SystemLogEntry<'a> {
        SystemLogEntry { severity: Severity::Info, message, fields }
    }

    #[test]
    fn an_entry_is_encoded_as_native_journal_fields() {
        let datagram =
            encode("chaveiro-agent", &entry("sign allowed work", &[("CHAVEIRO_ACTION", "sign")]))
                .unwrap();
        assert_eq!(
            String::from_utf8(datagram).unwrap(),
            "SYSLOG_IDENTIFIER=chaveiro-agent\nPRIORITY=6\nMESSAGE=sign allowed work\nCHAVEIRO_ACTION=sign\n"
        );
    }

    #[test]
    fn a_warning_has_the_syslog_priority_of_a_warning() {
        let warning = SystemLogEntry { severity: Severity::Warning, ..entry("refused", &[]) };
        let datagram = String::from_utf8(encode("id", &warning).unwrap()).unwrap();
        assert!(datagram.contains("\nPRIORITY=4\n"), "received: {datagram:?}");
    }

    #[test]
    fn a_value_with_a_line_end_is_sent_with_its_length() {
        let datagram = encode("id", &entry("a\nb", &[])).unwrap();
        let mut expected = b"SYSLOG_IDENTIFIER=id\nPRIORITY=6\nMESSAGE\n".to_vec();
        expected.extend_from_slice(&3_u64.to_le_bytes());
        expected.extend_from_slice(b"a\nb\n");
        assert_eq!(datagram, expected);
    }

    #[test]
    fn a_field_name_the_journal_would_drop_is_refused_by_name() {
        for name in ["", "lower", "_UNDERSCORE_FIRST", "HAS SPACE", "HAS=EQUALS", &"A".repeat(65)] {
            let error = encode("id", &entry("m", &[(name, "v")])).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "(name {name:?})");
            assert!(
                error.to_string().contains(&format!("received: {name:?}")),
                "(error for {name:?}): expected it to name the field | received: {error}"
            );
        }
    }

    #[test]
    fn nothing_is_connected_where_there_is_no_journal() {
        let missing =
            std::env::temp_dir().join(format!("chaveiro-no-journal-{}", std::process::id()));
        assert!(JournalLog::connect_at(&missing, "id").is_none());
    }

    /// A datagram socket standing in for journald: it is not the journal, and receives what
    /// the journal would.
    struct StandInJournal {
        directory: PathBuf,
        socket: UnixDatagram,
    }

    impl StandInJournal {
        fn bind(label: &str) -> Self {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-journal-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).unwrap();
            let socket = UnixDatagram::bind(directory.join("socket")).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            Self { directory, socket }
        }

        fn path(&self) -> PathBuf {
            self.directory.join("socket")
        }
    }

    impl Drop for StandInJournal {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn a_written_entry_arrives_as_one_datagram() {
        let journal = StandInJournal::bind("write");
        let log = JournalLog::connect_at(&journal.path(), "chaveiro-test").unwrap();
        log.write(&entry("sign allowed work", &[("CHAVEIRO_ENTRY_HASH", "ab12")])).unwrap();

        let mut received = [0_u8; 4096];
        let length = journal.socket.recv(&mut received).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&received[..length]),
            "SYSLOG_IDENTIFIER=chaveiro-test\nPRIORITY=6\nMESSAGE=sign allowed work\nCHAVEIRO_ENTRY_HASH=ab12\n"
        );
    }
}
