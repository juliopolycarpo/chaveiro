// SPDX-License-Identifier: GPL-3.0-or-later

//! Replacing a file whole, so that a failure at any step leaves the old file as it was.
//!
//! The new contents go to a temporary file next to the target, with the target's
//! permissions, and are flushed to disk. The caller may then look at the temporary file
//! (open it again, check that the target did not change meanwhile) and refuse; only after
//! that is it renamed over the target. A crash or a refusal leaves the old file or the new
//! one, never a truncated mix, and no temporary file stays behind. On Windows the new
//! contents take over the old file's access list, so a list set on the file itself outlives
//! the replacement.
//!
//! Every step goes through [`ReplaceSteps`], so a test can fail one of them by name.

#[cfg(windows)]
mod windows;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
pub(crate) use windows::rename_into_place;

/// The operations a replacement is made of, which tests swap for ones that fail.
pub trait ReplaceSteps {
    /// Creates `path`, which must not exist, with `permissions` (private to the user when
    /// `None`), writes `contents` and flushes them to disk.
    ///
    /// # Errors
    ///
    /// What the system says; the caller removes the file.
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        permissions: Option<fs::Permissions>,
    ) -> io::Result<()>;

    /// Puts `from` in place of `to`, keeping the identity of the file at `to` where the
    /// system has one to keep.
    ///
    /// # Errors
    ///
    /// What the system says; both files are as they were.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;

    /// Makes a rename inside `directory` durable.
    ///
    /// # Errors
    ///
    /// What the system says; the rename has happened all the same.
    fn sync_directory(&self, directory: &Path) -> io::Result<()>;
}

/// The real file system.
#[derive(Debug, Clone, Copy)]
pub struct SystemSteps {
    /// Puts the temporary file in place; the configuration's tests swap in a failing one.
    rename: fn(&Path, &Path) -> io::Result<()>,
}

impl SystemSteps {
    /// The real operations.
    #[must_use]
    pub const fn new() -> Self {
        Self { rename: rename_into_place }
    }

    /// The real operations, but for the rename.
    #[must_use]
    pub(crate) const fn with_rename(rename: fn(&Path, &Path) -> io::Result<()>) -> Self {
        Self { rename }
    }
}

impl Default for SystemSteps {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplaceSteps for SystemSteps {
    fn write_new(
        &self,
        path: &Path,
        contents: &[u8],
        permissions: Option<fs::Permissions>,
    ) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(path)?;
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        file.write_all(contents)?;
        file.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        (self.rename)(from, to)
    }

    fn sync_directory(&self, directory: &Path) -> io::Result<()> {
        // Windows has no directory handle to flush.
        if cfg!(unix) { File::open(directory)?.sync_all() } else { Ok(()) }
    }
}

#[cfg(not(windows))]
pub(crate) fn rename_into_place(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

/// The file `path` stands for: itself, or the file a link there points to, so that a
/// database kept in a synchronised folder through a link is replaced where it lives and the
/// link stays. `None` when nothing is there.
///
/// # Errors
///
/// The path cannot be examined, or is a link that does not resolve.
pub fn resolve_link(path: &Path) -> io::Result<Option<PathBuf>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_symlink() => fs::canonicalize(path).map(Some),
        Ok(_) => Ok(Some(path.to_path_buf())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Replaces the file at `target` with `contents`, or creates it.
///
/// `before_rename` runs once the temporary file is complete and on disk, and decides
/// whether it goes ahead: it gets the temporary file's path, and an error it returns
/// aborts the replacement. It is where the caller opens the new file again to check it, and
/// looks at the target once more to see that nobody else replaced it meanwhile.
///
/// # Errors
///
/// A step failed or `before_rename` refused. The message names the step and the file. The
/// old file is left as it was, and no temporary file stays behind.
pub fn replace_file(
    target: &Path,
    contents: &[u8],
    steps: &dyn ReplaceSteps,
    before_rename: &mut dyn FnMut(&Path) -> io::Result<()>,
) -> io::Result<()> {
    static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);
    let directory = target.parent().filter(|parent| !parent.as_os_str().is_empty());
    let name = target
        .file_name()
        .map_or_else(|| "file".to_owned(), |name| name.to_string_lossy().into_owned());
    // A leading dot hides it; pid and counter keep concurrent writers apart.
    let temporary = target.with_file_name(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let permissions = match fs::metadata(target) {
        Ok(metadata) => Some(metadata.permissions()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(step_error("read the permissions", target, &error)),
    };
    let written = steps
        .write_new(&temporary, contents, permissions)
        .map_err(|error| step_error("write the new file", &temporary, &error))
        .and_then(|()| before_rename(&temporary))
        .and_then(|()| {
            steps
                .rename(&temporary, target)
                .map_err(|error| step_error("put the new file in place", target, &error))
        });
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    // The rename is visible to every reader already; the flush only makes it durable, so
    // its failure is not the replacement's.
    if let Some(directory) = directory {
        let _ = steps.sync_directory(directory);
    }
    Ok(())
}

/// `error` with the step and the file it concerned, of the same kind.
fn step_error(step: &str, path: &Path, error: &io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("(failed to {step}, {}): expected success | received: {error}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::credentials::file::tests::ScratchDirectory;

    fn names_in(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Which step a [`FailingSteps`] makes fail.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum FailAt {
        Write,
        PartialWrite,
        Rename,
    }

    /// The real file system with one step failing, as a full disk, a disk that dies midway
    /// or a file another program holds open would.
    struct FailingSteps {
        fail_at: FailAt,
        real: SystemSteps,
        renames: Cell<usize>,
        synced: RefCell<Vec<PathBuf>>,
    }

    impl FailingSteps {
        fn at(fail_at: FailAt) -> Self {
            Self {
                fail_at,
                real: SystemSteps::new(),
                renames: Cell::new(0),
                synced: RefCell::default(),
            }
        }
    }

    impl ReplaceSteps for FailingSteps {
        fn write_new(
            &self,
            path: &Path,
            contents: &[u8],
            permissions: Option<fs::Permissions>,
        ) -> io::Result<()> {
            match self.fail_at {
                FailAt::Write => Err(io::Error::other("injected: no space left on device")),
                FailAt::PartialWrite => {
                    // Half the contents reach the disk, then the disk fails.
                    fs::write(path, &contents[..contents.len() / 2])?;
                    Err(io::Error::other("injected: the disk failed midway"))
                }
                FailAt::Rename => self.real.write_new(path, contents, permissions),
            }
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.renames.set(self.renames.get() + 1);
            if self.fail_at == FailAt::Rename {
                return Err(io::Error::other("injected: the file is locked by another program"));
            }
            self.real.rename(from, to)
        }

        fn sync_directory(&self, directory: &Path) -> io::Result<()> {
            self.synced.borrow_mut().push(directory.to_path_buf());
            Ok(())
        }
    }

    fn never_refuses(_: &Path) -> io::Result<()> {
        Ok(())
    }

    #[test]
    fn a_replacement_takes_the_place_of_the_old_file_and_leaves_nothing_else() {
        let scratch = ScratchDirectory::new("replace-ok");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("vault.kdbx");
        fs::write(&target, b"old").unwrap();

        replace_file(&target, b"new contents", &SystemSteps::new(), &mut never_refuses).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new contents");
        assert_eq!(names_in(scratch.path()), ["vault.kdbx"]);
    }

    #[test]
    fn every_failing_step_leaves_the_old_file_whole_and_no_temporary_file() {
        for fail_at in [FailAt::Write, FailAt::PartialWrite, FailAt::Rename] {
            let scratch = ScratchDirectory::new("replace-fail");
            fs::create_dir_all(scratch.path()).unwrap();
            let target = scratch.path().join("vault.kdbx");
            fs::write(&target, b"old, whole").unwrap();
            let steps = FailingSteps::at(fail_at);

            let error =
                replace_file(&target, b"new contents", &steps, &mut never_refuses).unwrap_err();

            assert!(error.to_string().contains("injected"), "({fail_at:?}) received: {error}");
            assert!(
                error.to_string().contains("expected success | received:"),
                "({fail_at:?}) expected the house error shape | received: {error}"
            );
            assert_eq!(
                fs::read(&target).unwrap(),
                b"old, whole",
                "(file after a failure at {fail_at:?}): expected the old contents"
            );
            assert_eq!(names_in(scratch.path()), ["vault.kdbx"], "({fail_at:?})");
            assert!(
                steps.synced.borrow().is_empty(),
                "({fail_at:?}): no durability step after a failure"
            );
        }
    }

    #[test]
    fn a_refusal_before_the_rename_leaves_the_old_file_and_no_rename_is_tried() {
        let scratch = ScratchDirectory::new("replace-refused");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("vault.kdbx");
        fs::write(&target, b"old").unwrap();
        let steps = FailingSteps::at(FailAt::Rename);
        let seen = RefCell::new(Vec::new());

        let error = replace_file(&target, b"new contents", &steps, &mut |temporary| {
            // The temporary file is complete when the caller looks at it.
            seen.borrow_mut().push(fs::read(temporary).unwrap());
            Err(io::Error::other("(verify): expected the new file to open | received: refused"))
        })
        .unwrap_err();

        assert!(error.to_string().contains("refused"), "received: {error}");
        assert_eq!(seen.into_inner(), [b"new contents".to_vec()]);
        assert_eq!(steps.renames.get(), 0, "(renames): expected none after a refusal");
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(names_in(scratch.path()), ["vault.kdbx"]);
    }

    #[test]
    fn a_file_that_is_not_there_yet_is_created_and_the_directory_is_flushed() {
        let scratch = ScratchDirectory::new("replace-create");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("fresh.kdbx");
        let recording = RecordingSteps::default();

        replace_file(&target, b"created", &recording, &mut never_refuses).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"created");
        assert_eq!(*recording.synced.borrow(), [scratch.path().to_path_buf()]);
    }

    /// The real file system, remembering which directories were flushed.
    #[derive(Default)]
    struct RecordingSteps {
        synced: RefCell<Vec<PathBuf>>,
    }

    impl ReplaceSteps for RecordingSteps {
        fn write_new(
            &self,
            path: &Path,
            contents: &[u8],
            permissions: Option<fs::Permissions>,
        ) -> io::Result<()> {
            SystemSteps::new().write_new(path, contents, permissions)
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            SystemSteps::new().rename(from, to)
        }

        fn sync_directory(&self, directory: &Path) -> io::Result<()> {
            self.synced.borrow_mut().push(directory.to_path_buf());
            Ok(())
        }
    }

    #[test]
    fn a_failed_directory_flush_does_not_fail_a_replacement_that_happened() {
        struct FailingFlush;
        impl ReplaceSteps for FailingFlush {
            fn write_new(
                &self,
                path: &Path,
                contents: &[u8],
                permissions: Option<fs::Permissions>,
            ) -> io::Result<()> {
                SystemSteps::new().write_new(path, contents, permissions)
            }
            fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
                SystemSteps::new().rename(from, to)
            }
            fn sync_directory(&self, _: &Path) -> io::Result<()> {
                Err(io::Error::other("injected: flush failed"))
            }
        }
        let scratch = ScratchDirectory::new("replace-flush");
        fs::create_dir_all(scratch.path()).unwrap();
        let target = scratch.path().join("vault.kdbx");
        fs::write(&target, b"old").unwrap();

        replace_file(&target, b"new", &FailingFlush, &mut never_refuses).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new");
    }

    #[test]
    fn a_link_resolves_to_the_file_it_points_at_and_a_missing_path_to_none() {
        let scratch = ScratchDirectory::new("replace-resolve");
        fs::create_dir_all(scratch.path()).unwrap();
        let file = scratch.path().join("real.kdbx");
        fs::write(&file, b"x").unwrap();
        assert_eq!(resolve_link(&file).unwrap(), Some(file.clone()));
        assert_eq!(resolve_link(&scratch.path().join("absent")).unwrap(), None);
        #[cfg(unix)]
        {
            let link = scratch.path().join("link.kdbx");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert_eq!(resolve_link(&link).unwrap(), Some(fs::canonicalize(&file).unwrap()));
        }
    }

    #[cfg(unix)]
    mod unix {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        use super::*;

        #[test]
        fn a_replacement_keeps_the_permissions_of_the_old_file() {
            let scratch = ScratchDirectory::new("replace-mode");
            fs::create_dir_all(scratch.path()).unwrap();
            let target = scratch.path().join("vault.kdbx");
            fs::write(&target, b"old").unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();

            replace_file(&target, b"new", &SystemSteps::new(), &mut never_refuses).unwrap();

            let mode = fs::metadata(&target).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o640, "(mode after replace): expected 640 | received: {mode:o}");
        }

        #[test]
        fn a_new_file_is_private_to_the_user() {
            let scratch = ScratchDirectory::new("replace-new-mode");
            let target = scratch.path().join("vault.kdbx");
            fs::create_dir_all(scratch.path()).unwrap();
            replace_file(&target, b"new", &SystemSteps::new(), &mut never_refuses).unwrap();
            let mode = fs::metadata(&target).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600, "(mode of a new file): expected 600 | received: {mode:o}");
        }

        #[test]
        fn a_replacement_through_a_link_leaves_the_link() {
            let scratch = ScratchDirectory::new("replace-link");
            let synced = scratch.path().join("synced");
            fs::create_dir_all(&synced).unwrap();
            fs::write(synced.join("vault.kdbx"), b"old").unwrap();
            let link = scratch.path().join("vault.kdbx");
            std::os::unix::fs::symlink(synced.join("vault.kdbx"), &link).unwrap();

            let target = resolve_link(&link).unwrap().unwrap();
            replace_file(&target, b"new", &SystemSteps::new(), &mut never_refuses).unwrap();

            assert!(
                fs::symlink_metadata(&link).unwrap().is_symlink(),
                "(path): expected a link still"
            );
            assert_eq!(fs::read(synced.join("vault.kdbx")).unwrap(), b"new");
        }
    }
}
