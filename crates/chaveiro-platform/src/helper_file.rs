// SPDX-License-Identifier: GPL-3.0-or-later

//! A helper program as one open file: what it is, and the descriptor to start it from.
//!
//! The agent starts `chaveiro-prompt` and `chaveiro-gui` from beside its own executable.
//! It records what each file is when it starts ([`HelperFingerprint`]) and, before each
//! launch, opens the file once and compares what that open file is with the record. On
//! Linux the same open file is then what runs
//! ([`ChildRequest::executing_file`](crate::process::ChildRequest::executing_file)), so the
//! file that was checked is the file that starts, whatever happens to the path in between.
//!
//! The fingerprint holds the stamp of [`file_identity`](crate::file_identity), which a
//! replacement by rename changes, and the SHA-256 of the content, which an edit in place
//! changes even when it keeps the size and sets the modification time back.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::file_identity::FileStamp;

/// What a helper program was, at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperFingerprint {
    stamp: FileStamp,
    /// `None` for a file the user cannot read, which is what an install that keeps the
    /// helpers non-dumpable looks like (`0711`, owned by root): its content cannot be
    /// read to hash, and the user cannot write it either.
    sha256: Option<[u8; 32]>,
}

impl HelperFingerprint {
    /// What differs between this fingerprint and `later`, in words: `file`, `size`,
    /// `modification time` and `content`. Empty when they are equal. A content that could
    /// be read once and not the next time, or the other way round, is a difference too.
    #[must_use]
    pub fn differences(&self, later: &Self) -> Vec<&'static str> {
        let mut differences = self.stamp.differences(&later.stamp);
        if self.sha256 != later.sha256 {
            differences.push("content");
        }
        differences
    }

    /// The stamp alone, which says what a look at the file gives without reading it.
    #[must_use]
    pub const fn stamp(&self) -> FileStamp {
        self.stamp
    }

    /// Whether the content was read, so that a change of it is noticed. False for a file
    /// the user's own account cannot read.
    #[must_use]
    pub const fn content_was_read(&self) -> bool {
        self.sha256.is_some()
    }
}

/// A helper program, open, and what it is.
#[derive(Debug)]
pub struct OpenHelper {
    file: File,
    fingerprint: HelperFingerprint,
    is_script: bool,
}

impl OpenHelper {
    /// Whether the file starts with `#!`. The kernel starts such a file through its
    /// interpreter, which opens it by a path, so it cannot be started from a descriptor
    /// ([`ChildRequest::executing_file`](crate::process::ChildRequest::executing_file)).
    #[must_use]
    pub const fn is_script(&self) -> bool {
        self.is_script
    }

    /// What the file was when it was opened.
    #[must_use]
    pub const fn fingerprint(&self) -> &HelperFingerprint {
        &self.fingerprint
    }

    /// The open file, to start the program from.
    #[must_use]
    pub fn into_file(self) -> File {
        self.file
    }
}

/// Opens the program at `path` once and says what it is.
///
/// On Linux a file the user may run but not read is opened as a bare reference to the
/// file (`O_PATH`), which the kernel starts from all the same; it has no content to hash.
///
/// # Errors
///
/// The error of the open, or `InvalidData` for something that is not a regular file or
/// that changed while its content was read.
pub fn open_helper(path: &Path) -> io::Result<OpenHelper> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        #[cfg(target_os = "linux")]
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return open_unreadable(path, error);
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    require_regular_file(path, &metadata)?;
    let before = FileStamp::of(&file, &metadata);
    let (sha256, is_script) = hash_content(&mut file)?;
    let after_metadata = file.metadata()?;
    let after = FileStamp::of(&file, &after_metadata);
    if before != after {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "(helper {}): expected a file that stays still while it is read | received: \
                 its {} changed",
                path.display(),
                before.differences(&after).join(" and ")
            ),
        ));
    }
    Ok(OpenHelper {
        file,
        fingerprint: HelperFingerprint { stamp: after, sha256: Some(sha256) },
        is_script,
    })
}

/// The stamp of the program at `path`, from one open of it and no read of its content: what
/// [`open_helper`] gives apart from the hash. For a look that must be cheap, such as the
/// one a status report makes.
///
/// # Errors
///
/// As [`open_helper`], except for the changes while the content is read.
pub fn look_at_helper(path: &Path) -> io::Result<FileStamp> {
    let file = match File::open(path) {
        Ok(file) => file,
        #[cfg(target_os = "linux")]
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            open_reference(path, error)?
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    require_regular_file(path, &metadata)?;
    Ok(FileStamp::of(&file, &metadata))
}

/// A file the user can run and not read: its stamp, and no content.
#[cfg(target_os = "linux")]
fn open_unreadable(path: &Path, refused: io::Error) -> io::Result<OpenHelper> {
    let file = open_reference(path, refused)?;
    let metadata = file.metadata()?;
    require_regular_file(path, &metadata)?;
    let stamp = FileStamp::of(&file, &metadata);
    // Its first bytes were not read; a program the user cannot read is a program of the
    // system's own, not a wrapper script someone put together.
    Ok(OpenHelper {
        file,
        fingerprint: HelperFingerprint { stamp, sha256: None },
        is_script: false,
    })
}

/// Only a reference to the file: no read, no write, and it needs no permission on the
/// file itself. `refused`, the error of the plain open, stays the one to report when this
/// fails too.
#[cfg(target_os = "linux")]
fn open_reference(path: &Path, refused: io::Error) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    File::options().read(true).custom_flags(libc::O_PATH).open(path).map_err(|_| refused)
}

fn require_regular_file(path: &Path, metadata: &std::fs::Metadata) -> io::Result<()> {
    if metadata.is_file() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("(helper {}): expected a regular file | received: something else", path.display()),
    ))
}

/// The SHA-256 of what is left of `file`, and whether it starts with `#!`.
fn hash_content(file: &mut File) -> io::Result<([u8; 32], bool)> {
    let mut hash = Sha256::new();
    let mut chunk = vec![0_u8; 64 * 1024];
    let mut first = true;
    let mut script = false;
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                let read = chunk.get(..read).unwrap_or_default();
                if first {
                    script = read.starts_with(b"#!");
                    first = false;
                }
                hash.update(read);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok((hash.finalize().into(), script))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests: a failure names the file")]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    /// A directory of its own that goes with the test.
    struct Sandbox(PathBuf);

    impl Sandbox {
        fn new(name: &str) -> Self {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-test-helper-file-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir_all(&directory).unwrap();
            Self(directory)
        }

        fn file(&self, name: &str, content: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fingerprint_of(path: &Path) -> HelperFingerprint {
        *open_helper(path).unwrap().fingerprint()
    }

    #[test]
    fn a_helper_that_did_not_change_has_the_same_fingerprint() {
        let sandbox = Sandbox::new("same");
        let path = sandbox.file("helper", b"program");
        let first = fingerprint_of(&path);
        assert!(first.content_was_read());
        assert_eq!(first.differences(&fingerprint_of(&path)), Vec::<&str>::new());
    }

    #[test]
    fn an_edit_in_place_that_keeps_size_and_time_changes_the_content() {
        let sandbox = Sandbox::new("in-place");
        let path = sandbox.file("helper", b"program A");
        let first = fingerprint_of(&path);
        let modified = fs::metadata(&path).unwrap().modified().unwrap();

        // Same length, and the modification time put back, as a program that wants to go
        // unnoticed does.
        let file = File::options().write(true).open(&path).unwrap();
        fs::write(&path, b"program B").unwrap();
        file.set_modified(modified).unwrap();
        drop(file);

        let differences = first.differences(&fingerprint_of(&path));
        assert_eq!(
            differences,
            ["content"],
            "(edit in place, size and time kept): expected only the content to differ"
        );
    }

    #[test]
    fn a_replacement_by_rename_is_another_file() {
        let sandbox = Sandbox::new("rename");
        let path = sandbox.file("helper", b"program A");
        let first = fingerprint_of(&path);
        let modified = fs::metadata(&path).unwrap().modified().unwrap();

        let replacement = sandbox.file("replacement", b"program B");
        let held = File::options().write(true).open(&replacement).unwrap();
        held.set_modified(modified).unwrap();
        fs::rename(&replacement, &path).unwrap();

        let differences = first.differences(&fingerprint_of(&path));
        assert!(
            differences.contains(&"file") && differences.contains(&"content"),
            "(rename over it): expected `file` and `content` | received: {differences:?}"
        );
    }

    #[test]
    fn a_file_that_starts_with_an_interpreter_line_is_a_script() {
        let sandbox = Sandbox::new("script");
        let script = sandbox.file("script", b"#!/bin/sh\nexit 0\n");
        let program = sandbox.file("program", b"\x7fELF and the rest");
        assert!(open_helper(&script).unwrap().is_script(), "(`#!` first): expected a script");
        assert!(!open_helper(&program).unwrap().is_script(), "(`ELF` first): expected a program");
    }

    #[test]
    fn a_look_gives_the_stamp_the_fingerprint_holds() {
        let sandbox = Sandbox::new("look");
        let path = sandbox.file("helper", b"program");
        let fingerprint = fingerprint_of(&path);
        assert_eq!(
            fingerprint.stamp().differences(&look_at_helper(&path).unwrap()),
            Vec::<&str>::new(),
            "(look at an unchanged helper): expected the stamp of its fingerprint"
        );
        sandbox.file("helper", b"a longer program");
        assert!(
            fingerprint.stamp().differences(&look_at_helper(&path).unwrap()).contains(&"size"),
            "(look after a write): expected the size to differ"
        );
        let error = look_at_helper(&sandbox.0.join("absent")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "(look at a missing helper): {error}");
    }

    #[test]
    fn a_directory_is_not_a_helper() {
        let sandbox = Sandbox::new("directory");
        let error = open_helper(&sandbox.0).unwrap_err();
        // Windows refuses to open a directory as a file; elsewhere it opens and is refused.
        assert!(
            error.kind() == io::ErrorKind::InvalidData
                || error.kind() == io::ErrorKind::PermissionDenied,
            "(directory): expected a refusal | received: {error}"
        );
    }

    #[test]
    fn a_missing_helper_is_not_found() {
        let sandbox = Sandbox::new("missing");
        let error = open_helper(&sandbox.0.join("absent")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_helper_the_user_can_run_and_not_read_has_a_stamp_and_no_content() {
        use std::os::unix::fs::PermissionsExt;

        let sandbox = Sandbox::new("unreadable");
        let path = sandbox.file("helper", b"program");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o111)).unwrap();
        if File::open(&path).is_ok() {
            // The account can read it whatever the mode says, as root can.
            return;
        }
        let helper = open_helper(&path).unwrap();
        assert!(
            !helper.fingerprint().content_was_read(),
            "(mode 0111): expected no content to have been read"
        );

        // Still the same file at the next look, and a replacement is another file.
        assert_eq!(helper.fingerprint().differences(&fingerprint_of(&path)), Vec::<&str>::new());
        let replacement = sandbox.file("replacement", b"program");
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o111)).unwrap();
        fs::rename(&replacement, &path).unwrap();
        let differences = helper.fingerprint().differences(&fingerprint_of(&path));
        assert!(
            differences.contains(&"file"),
            "(unreadable helper replaced by rename): expected `file` | received: {differences:?}"
        );
    }
}
