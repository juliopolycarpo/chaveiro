// SPDX-License-Identifier: GPL-3.0-or-later

//! The programs the agent starts: `chaveiro-prompt`, the dialog, and `chaveiro-gui`, the
//! window, from beside its own executable, or the prompter the configuration names.
//!
//! The agent trusts what these programs tell it: the dialog's answer approves a signature
//! and the window reads vault fields without a dialog. A program of the user's that can
//! write the file can be what the agent starts. So the agent records what each program is
//! when it starts ([`HelperGuard::record`]) and, before each launch, opens the file once
//! and compares it with the record ([`HelperGuard::open_for_launch`]). A program that
//! changed is not started, the refusal is written to the audit log, and
//! [`HelperGuard::problem`] reports it to `chaveiro status`. A swap then takes effect at
//! the next start of the agent, which is the point where what the user installed is read
//! again.
//!
//! On Linux the file that was compared is the file that runs: the open file is handed to
//! the kernel to start by its descriptor, and a swap of the path in between does nothing.
//! Elsewhere the program is started by its path after the check, and the two steps can be
//! told apart by a program quick enough.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_platform::file_identity::FileStamp;
use chaveiro_platform::helper_file::{self, HelperFingerprint};
use chaveiro_proto::{Problem, ProblemKind};

use crate::diagnostics;

/// What to do about a refusal, which every message of one ends with.
const RESTART_HINT: &str = "restart chaveiro-agent to use the file that is there now";

/// A program, opened, and what it is.
pub struct OpenedHelper {
    /// What the file is.
    pub fingerprint: HelperFingerprint,
    /// The open file, to start the program from. `None` where there is none to give.
    pub file: Option<File>,
    /// Whether the file starts with `#!`: the kernel cannot start it from a descriptor.
    pub is_script: bool,
}

/// How the agent looks at a program's file. The system reads the real file; a test gives
/// the answers it needs.
pub trait HelperFiles: Send + Sync {
    /// Opens the program at `path` once and says what it is.
    ///
    /// # Errors
    ///
    /// Why the file cannot be opened, or is not a program.
    fn open(&self, path: &Path) -> io::Result<OpenedHelper>;

    /// The stamp of the program at `path`, from a look that reads none of its content.
    ///
    /// # Errors
    ///
    /// Why the file cannot be opened.
    fn look(&self, path: &Path) -> io::Result<FileStamp>;
}

/// Reads the files of the system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemHelperFiles;

impl HelperFiles for SystemHelperFiles {
    fn open(&self, path: &Path) -> io::Result<OpenedHelper> {
        let helper = helper_file::open_helper(path)?;
        let fingerprint = *helper.fingerprint();
        let is_script = helper.is_script();
        Ok(OpenedHelper { fingerprint, file: Some(helper.into_file()), is_script })
    }

    fn look(&self, path: &Path) -> io::Result<FileStamp> {
        helper_file::look_at_helper(path)
    }
}

/// What the agent recorded about one program when it started, and the check that goes
/// with it.
pub struct HelperGuard {
    program: PathBuf,
    /// The program's file name, which the audit log and `chaveiro status` call it by.
    name: String,
    /// `None` when the program could not be read at the start: whatever is there later is
    /// not what the agent started with.
    baseline: Option<HelperFingerprint>,
    files: Arc<dyn HelperFiles>,
    audit: Arc<dyn AuditSink>,
    /// Why the last launch was refused, until a launch passes again.
    refused: Mutex<Option<String>>,
}

impl HelperGuard {
    /// Records what the program at `program` is now.
    #[must_use]
    pub fn record(
        program: PathBuf,
        files: Arc<dyn HelperFiles>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        let name = file_name_of(&program);
        let baseline = match files.open(&program) {
            Ok(opened) => Some(opened.fingerprint),
            Err(error) => {
                // A program that is not there is reported where it is started and in
                // `chaveiro status`; this says that nothing was recorded.
                diagnostics::warning(format_args!(
                    "(helper {}): expected a program to record at start | received: {error}",
                    program.display()
                ));
                None
            }
        };
        Self { program, name, baseline, files, audit, refused: Mutex::new(None) }
    }

    /// The file name of the program.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The program's path.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Opens the program for a launch, and checks it against the record.
    ///
    /// Returns the open file to start the program from, when it can be started that way:
    /// a script cannot.
    ///
    /// # Errors
    ///
    /// A program that changed, was not there at the start or is gone is refused with the
    /// reason, after an entry in the audit log. A file that cannot be opened for another
    /// reason gives that error, which is not a change and is not audited.
    pub fn open_for_launch(&self) -> io::Result<Option<File>> {
        let opened = match self.files.open(&self.program) {
            Ok(opened) => opened,
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.baseline.is_some() => {
                return Err(self.refuse("it is gone", "gone since the agent started"));
            }
            Err(error) => return Err(error),
        };
        let changed = match &self.baseline {
            None => Some("not there when the agent started".to_owned()),
            Some(baseline) => {
                let differences = baseline.differences(&opened.fingerprint);
                (!differences.is_empty()).then(|| differences.join(", "))
            }
        };
        if let Some(what) = changed {
            let words = if self.baseline.is_some() {
                format!("it changed since the agent started ({what})")
            } else {
                format!("it was {what}")
            };
            return Err(self.refuse(&words, &what));
        }
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = None;
        Ok(opened.file.filter(|_| !opened.is_script))
    }

    /// Refuses the launch: writes the audit record and the log line, remembers the reason
    /// for [`HelperGuard::problem`], and returns the error to give back.
    fn refuse(&self, words: &str, purpose: &str) -> io::Error {
        let message = format!("{words}; {RESTART_HINT}");
        diagnostics::error(format_args!(
            "helper {}: not started: {message}",
            self.program.display()
        ));
        self.audit.record(AuditEvent {
            reason: Some("helper-changed".to_owned()),
            subject: Some(self.name.clone()),
            purpose: Some(purpose.to_owned()),
            ..AuditEvent::new(AuditAction::Helper, AuditOutcome::Refused)
        });
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(message.clone());
        io::Error::new(io::ErrorKind::PermissionDenied, message)
    }

    /// What `chaveiro status` says about the program, when it is not what the agent
    /// started with: a launch that was refused, or a look at the file now that finds it
    /// changed. The look reads no content, so a change that kept the stamp shows only
    /// once a launch finds it.
    #[must_use]
    pub fn problem(&self) -> Option<Problem> {
        let message = self
            .refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .or_else(|| self.changed_by_look())?;
        Some(Problem { kind: Some(ProblemKind::Helper), subject: self.name.clone(), message })
    }

    fn changed_by_look(&self) -> Option<String> {
        let words = match (&self.baseline, self.files.look(&self.program)) {
            (Some(baseline), Ok(stamp)) => {
                let differences = baseline.stamp().differences(&stamp);
                if differences.is_empty() {
                    return None;
                }
                format!("it changed since the agent started ({})", differences.join(", "))
            }
            (Some(_), Err(error)) if error.kind() == io::ErrorKind::NotFound => {
                "it is gone".to_owned()
            }
            (Some(_), Err(error)) => format!("it cannot be opened ({error})"),
            (None, Ok(_)) => "it was not there when the agent started".to_owned(),
            (None, Err(_)) => return None,
        };
        Some(format!("{words}; {RESTART_HINT}"))
    }
}

/// What the user's own programs can do to a file or a directory. The system asks its
/// access check; a test gives the answers it needs.
pub trait InstallAccess: Send + Sync {
    /// Whether the user's programs can write `path`: change a file, or add and remove the
    /// entries of a directory.
    ///
    /// # Errors
    ///
    /// Why the check could not be made, such as `NotFound` for a path that is not there.
    fn can_write(&self, path: &Path) -> io::Result<bool>;
}

/// Asks the system's own access check.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemInstallAccess;

impl InstallAccess for SystemInstallAccess {
    fn can_write(&self, path: &Path) -> io::Result<bool> {
        chaveiro_platform::install_access::user_can_write(path)
    }
}

/// A reason to doubt the install: what is writable by the user's own programs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallWarning {
    /// What is writable: `install directory`, or the file name of a program.
    pub subject: String,
    /// Why it matters.
    pub message: String,
}

impl From<InstallWarning> for Problem {
    fn from(warning: InstallWarning) -> Self {
        Self { kind: Some(ProblemKind::Helper), subject: warning.subject, message: warning.message }
    }
}

/// The directories of `programs` and the programs themselves that the user's own programs
/// can write. A program in a writable directory can be replaced whatever its own mode is,
/// and a writable program can be rewritten in a directory that is not. A path that is not
/// there, or that cannot be checked, is left out: a missing program is reported where it
/// is started.
#[must_use]
pub fn install_warnings(access: &dyn InstallAccess, programs: &[PathBuf]) -> Vec<InstallWarning> {
    let mut warnings = Vec::new();
    let mut directories: Vec<&Path> = Vec::new();
    for program in programs {
        if let Some(directory) = program.parent()
            && !directories.contains(&directory)
        {
            directories.push(directory);
        }
    }
    for directory in directories {
        if !access.can_write(directory).unwrap_or(false) {
            continue;
        }
        let names: Vec<String> = programs
            .iter()
            .filter(|program| program.parent() == Some(directory))
            .map(|program| file_name_of(program))
            .collect();
        warnings.push(InstallWarning {
            subject: "install directory".to_owned(),
            message: format!(
                "{} can be written by your programs, so one of them can replace {}; install \
                 to a directory only an administrator can write",
                directory.display(),
                names.join(" and ")
            ),
        });
    }
    for program in programs {
        if access.can_write(program).unwrap_or(false) {
            warnings.push(InstallWarning {
                subject: file_name_of(program),
                message: format!(
                    "{} can be written by your programs, so one of them can change what it does",
                    program.display()
                ),
            });
        }
    }
    warnings
}

/// The file name of `path`, or all of it when it has none.
fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::fs;

    use super::*;
    use crate::test_support::TestDirectory;

    /// What a fake path holds: its fingerprint, the stamp a look sees, and whether it is a
    /// script; or the error that opening it gives.
    type FakeProgram = Result<(HelperFingerprint, FileStamp, bool), io::ErrorKind>;

    /// A file system of named programs: each path has the fingerprint a test gave it, or
    /// the error a test chose. Nothing is read from disk.
    #[derive(Default)]
    pub(crate) struct FakeHelperFiles {
        programs: Mutex<HashMap<PathBuf, FakeProgram>>,
    }

    impl FakeHelperFiles {
        /// The program at `path` is now what `fingerprint` says.
        pub(crate) fn has(&self, path: &Path, fingerprint: HelperFingerprint, is_script: bool) {
            self.programs
                .lock()
                .unwrap()
                .insert(path.to_owned(), Ok((fingerprint, fingerprint.stamp(), is_script)));
        }

        /// The program at `path` is now a file that cannot be opened for `kind`.
        pub(crate) fn fails(&self, path: &Path, kind: io::ErrorKind) {
            self.programs.lock().unwrap().insert(path.to_owned(), Err(kind));
        }

        /// The program at `path` has this stamp to a look, whatever its fingerprint says.
        pub(crate) fn looks_like(&self, path: &Path, stamp: FileStamp) {
            if let Some(Ok(entry)) = self.programs.lock().unwrap().get_mut(path) {
                entry.1 = stamp;
            }
        }
    }

    impl HelperFiles for FakeHelperFiles {
        fn open(&self, path: &Path) -> io::Result<OpenedHelper> {
            match self.programs.lock().unwrap().get(path) {
                Some(Ok((fingerprint, _, is_script))) => Ok(OpenedHelper {
                    fingerprint: *fingerprint,
                    file: None,
                    is_script: *is_script,
                }),
                Some(Err(kind)) => Err(io::Error::new(*kind, "(fake): chosen by the test")),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "(fake): no such program")),
            }
        }

        fn look(&self, path: &Path) -> io::Result<FileStamp> {
            match self.programs.lock().unwrap().get(path) {
                Some(Ok((_, stamp, _))) => Ok(*stamp),
                Some(Err(kind)) => Err(io::Error::new(*kind, "(fake): chosen by the test")),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "(fake): no such program")),
            }
        }
    }

    /// An audit sink that keeps what it is given.
    #[derive(Default)]
    pub(crate) struct CollectedAudit(Mutex<Vec<AuditEvent>>);

    impl CollectedAudit {
        pub(crate) fn events(&self) -> Vec<AuditEvent> {
            self.0.lock().unwrap().clone()
        }
    }

    impl AuditSink for CollectedAudit {
        fn record(&self, event: AuditEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    /// The fingerprint and the stamp of a real file with `content`, made in `directory`.
    /// `FileStamp` has no other constructor, and what a stamp holds is the system's own
    /// reading of a file.
    pub(crate) fn fingerprint_of_a_file(
        directory: &TestDirectory,
        name: &str,
        content: &[u8],
    ) -> HelperFingerprint {
        let path = directory.path().join(name);
        fs::write(&path, content).unwrap();
        *helper_file::open_helper(&path).unwrap().fingerprint()
    }

    fn guard_over(
        files: &Arc<FakeHelperFiles>,
        audit: &Arc<CollectedAudit>,
        program: &Path,
    ) -> HelperGuard {
        HelperGuard::record(
            program.to_owned(),
            Arc::clone(files) as Arc<dyn HelperFiles>,
            Arc::clone(audit) as Arc<dyn AuditSink>,
        )
    }

    #[test]
    fn a_program_that_is_as_recorded_is_started_and_nothing_is_audited() {
        let directory = TestDirectory::new("guard-same");
        let program = PathBuf::from("/install/chaveiro-prompt");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        files.has(&program, fingerprint_of_a_file(&directory, "a", b"program"), false);
        let guard = guard_over(&files, &audit, &program);

        assert!(guard.open_for_launch().unwrap().is_none(), "(fake gives no file)");
        assert_eq!(guard.name(), "chaveiro-prompt");
        assert!(guard.problem().is_none(), "(unchanged): expected no problem");
        assert!(audit.events().is_empty(), "(unchanged): expected no audit entry");
    }

    #[test]
    fn a_program_whose_content_changed_is_refused_audited_and_reported() {
        let directory = TestDirectory::new("guard-content");
        let program = PathBuf::from("/install/chaveiro-gui");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        files.has(&program, fingerprint_of_a_file(&directory, "a", b"program A"), false);
        let guard = guard_over(&files, &audit, &program);

        // Another program of the same size, as an edit in place that kept the stamp.
        files.has(&program, fingerprint_of_a_file(&directory, "b", b"program B"), false);
        let refused = guard.open_for_launch().unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            refused.to_string().starts_with("it changed since the agent started ("),
            "(refusal): expected what changed | received: {refused}"
        );
        assert!(
            refused.to_string().ends_with(RESTART_HINT),
            "(refusal): expected what to do | received: {refused}"
        );

        let events = audit.events();
        assert_eq!(events.len(), 1, "(audit): expected one entry | received: {events:?}");
        assert_eq!(events[0].action, AuditAction::Helper);
        assert_eq!(events[0].outcome, AuditOutcome::Refused);
        assert_eq!(events[0].reason.as_deref(), Some("helper-changed"));
        assert_eq!(events[0].subject.as_deref(), Some("chaveiro-gui"));

        let problem = guard.problem().expect("(refused launch): expected a problem");
        assert_eq!(problem.kind, Some(ProblemKind::Helper));
        assert_eq!(problem.subject, "chaveiro-gui");
        assert_eq!(problem.message, refused.to_string());
    }

    #[test]
    fn a_program_put_back_is_started_again_and_the_problem_goes() {
        let directory = TestDirectory::new("guard-restored");
        let program = PathBuf::from("/install/chaveiro-prompt");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        let original = fingerprint_of_a_file(&directory, "a", b"program A");
        files.has(&program, original, false);
        let guard = guard_over(&files, &audit, &program);

        files.has(&program, fingerprint_of_a_file(&directory, "b", b"program B"), false);
        assert!(guard.open_for_launch().is_err());
        files.has(&program, original, false);
        assert!(guard.open_for_launch().is_ok(), "(original back): expected the launch to pass");
        assert!(guard.problem().is_none(), "(original back): expected no problem");
    }

    #[test]
    fn a_program_that_was_not_there_at_the_start_is_not_started_when_it_appears() {
        let directory = TestDirectory::new("guard-late");
        let program = PathBuf::from("/install/chaveiro-prompt");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        let guard = guard_over(&files, &audit, &program);

        // Still missing: the plain error, no entry, no problem. Where it is started the
        // missing file is already reported.
        let missing = guard.open_for_launch().unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        assert!(audit.events().is_empty(), "(still missing): expected no audit entry");
        assert!(guard.problem().is_none(), "(still missing): expected no problem");

        files.has(&program, fingerprint_of_a_file(&directory, "a", b"program"), false);
        let refused = guard.open_for_launch().unwrap_err();
        assert!(
            refused.to_string().starts_with("it was not there when the agent started"),
            "(appeared later): expected the refusal to say so | received: {refused}"
        );
        assert_eq!(audit.events().len(), 1);
    }

    #[test]
    fn a_program_that_is_gone_is_refused_and_one_that_cannot_be_opened_is_not_a_change() {
        let directory = TestDirectory::new("guard-gone");
        let program = PathBuf::from("/install/chaveiro-prompt");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        files.has(&program, fingerprint_of_a_file(&directory, "a", b"program"), false);
        let guard = guard_over(&files, &audit, &program);

        files.fails(&program, io::ErrorKind::PermissionDenied);
        let unreadable = guard.open_for_launch().unwrap_err();
        assert_eq!(unreadable.kind(), io::ErrorKind::PermissionDenied);
        assert!(audit.events().is_empty(), "(cannot be opened): expected no audit entry");

        files.fails(&program, io::ErrorKind::NotFound);
        let gone = guard.open_for_launch().unwrap_err();
        assert!(gone.to_string().starts_with("it is gone"), "(removed): {gone}");
        assert_eq!(audit.events().len(), 1, "(removed): expected one audit entry");
    }

    #[test]
    fn a_script_is_checked_but_not_handed_over_to_start_from() {
        let directory = TestDirectory::new("guard-script");
        let program = PathBuf::from("/install/prompter-wrapper");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        files.has(&program, fingerprint_of_a_file(&directory, "a", b"#!/bin/sh\n"), true);
        let guard = guard_over(&files, &audit, &program);
        assert!(guard.open_for_launch().unwrap().is_none());
    }

    #[test]
    fn a_look_reports_a_change_before_any_launch() {
        let directory = TestDirectory::new("guard-look");
        let program = PathBuf::from("/install/chaveiro-prompt");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        let original = fingerprint_of_a_file(&directory, "a", b"program A");
        files.has(&program, original, false);
        let guard = guard_over(&files, &audit, &program);
        assert!(guard.problem().is_none(), "(unchanged look): expected no problem");

        let longer = fingerprint_of_a_file(&directory, "b", b"a longer program");
        files.looks_like(&program, longer.stamp());
        files.has(&program, original, false);
        files.looks_like(&program, longer.stamp());
        let problem = guard.problem().expect("(changed stamp): expected a problem");
        assert!(
            problem.message.starts_with("it changed since the agent started ("),
            "(changed stamp): expected what changed | received: {}",
            problem.message
        );
        assert!(audit.events().is_empty(), "(a look): expected no audit entry");

        files.fails(&program, io::ErrorKind::NotFound);
        let gone = guard.problem().expect("(removed): expected a problem");
        assert!(gone.message.starts_with("it is gone"), "(removed): {}", gone.message);
    }

    /// What the user's programs can write, by path. A path not listed is not there.
    #[derive(Default)]
    pub(crate) struct FakeInstallAccess(Mutex<HashMap<PathBuf, io::Result<bool>>>);

    impl FakeInstallAccess {
        pub(crate) fn writable(&self, path: &str, writable: bool) {
            self.0.lock().unwrap().insert(PathBuf::from(path), Ok(writable));
        }

        pub(crate) fn unreadable_answer(&self, path: &str) {
            self.0.lock().unwrap().insert(
                PathBuf::from(path),
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "(fake): chosen by the test")),
            );
        }
    }

    impl InstallAccess for FakeInstallAccess {
        fn can_write(&self, path: &Path) -> io::Result<bool> {
            match self.0.lock().unwrap().get(path) {
                Some(Ok(writable)) => Ok(*writable),
                Some(Err(error)) => Err(io::Error::new(error.kind(), error.to_string())),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "(fake): no such path")),
            }
        }
    }

    fn two_programs() -> Vec<PathBuf> {
        vec![
            PathBuf::from("/opt/chaveiro/chaveiro-prompt"),
            PathBuf::from("/opt/chaveiro/chaveiro-gui"),
        ]
    }

    #[test]
    fn an_install_only_an_administrator_can_write_has_no_warning() {
        let access = FakeInstallAccess::default();
        access.writable("/opt/chaveiro", false);
        access.writable("/opt/chaveiro/chaveiro-prompt", false);
        access.writable("/opt/chaveiro/chaveiro-gui", false);
        assert_eq!(install_warnings(&access, &two_programs()), []);
    }

    #[test]
    fn a_writable_directory_is_one_warning_that_names_the_programs_in_it() {
        let access = FakeInstallAccess::default();
        access.writable("/opt/chaveiro", true);
        access.writable("/opt/chaveiro/chaveiro-prompt", false);
        access.writable("/opt/chaveiro/chaveiro-gui", false);
        let warnings = install_warnings(&access, &two_programs());
        assert_eq!(warnings.len(), 1, "(writable directory): expected one warning: {warnings:?}");
        assert_eq!(warnings[0].subject, "install directory");
        assert!(
            warnings[0].message.starts_with("/opt/chaveiro can be written by your programs")
                && warnings[0].message.contains("replace chaveiro-prompt and chaveiro-gui"),
            "(writable directory): expected the path and the programs | received: {}",
            warnings[0].message
        );
    }

    #[test]
    fn a_writable_program_in_a_directory_that_is_not_is_its_own_warning() {
        let access = FakeInstallAccess::default();
        access.writable("/opt/chaveiro", false);
        access.writable("/opt/chaveiro/chaveiro-prompt", false);
        access.writable("/opt/chaveiro/chaveiro-gui", true);
        let warnings = install_warnings(&access, &two_programs());
        assert_eq!(
            warnings.iter().map(|warning| warning.subject.as_str()).collect::<Vec<_>>(),
            ["chaveiro-gui"],
            "(writable program): expected one warning, about the program"
        );
    }

    #[test]
    fn a_path_that_is_missing_or_cannot_be_checked_is_not_a_warning() {
        let access = FakeInstallAccess::default();
        access.unreadable_answer("/opt/chaveiro");
        assert_eq!(install_warnings(&access, &two_programs()), []);
    }

    #[test]
    fn programs_in_two_directories_warn_once_per_writable_directory() {
        let access = FakeInstallAccess::default();
        access.writable("/opt/chaveiro", false);
        access.writable("/home/ana/bin", true);
        let programs = vec![
            PathBuf::from("/opt/chaveiro/chaveiro-gui"),
            PathBuf::from("/home/ana/bin/my-prompter"),
        ];
        let warnings = install_warnings(&access, &programs);
        assert_eq!(warnings.len(), 1, "(one writable directory of two): {warnings:?}");
        assert!(
            warnings[0].message.contains("/home/ana/bin")
                && warnings[0].message.contains("my-prompter"),
            "(writable directory of the custom prompter): {}",
            warnings[0].message
        );
    }

    #[test]
    fn the_system_finds_a_program_in_the_users_own_temporary_directory_writable() {
        let directory = TestDirectory::new("install-real");
        let program = directory.path().join("chaveiro-prompt");
        fs::write(&program, b"program").unwrap();
        let warnings = install_warnings(&SystemInstallAccess, std::slice::from_ref(&program));
        let subjects: Vec<&str> = warnings.iter().map(|warning| warning.subject.as_str()).collect();
        assert_eq!(
            subjects,
            ["install directory", "chaveiro-prompt"],
            "(a directory and a file this process made): expected both to be writable"
        );
    }

    #[test]
    fn the_real_files_are_read_and_a_replacement_is_refused() {
        let directory = TestDirectory::new("guard-real");
        let program = directory.path().join("chaveiro-prompt");
        fs::write(&program, b"program A").unwrap();
        let audit = Arc::new(CollectedAudit::default());
        let guard = HelperGuard::record(
            program.clone(),
            Arc::new(SystemHelperFiles),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        );
        assert!(guard.open_for_launch().unwrap().is_some(), "(real file): expected its handle");

        fs::write(&program, b"program B").unwrap();
        let refused = guard.open_for_launch().unwrap_err();
        assert!(refused.to_string().contains("content"), "(rewritten): {refused}");
        let problem = guard.problem().expect("(rewritten): expected a problem");
        assert_eq!(problem.subject, "chaveiro-prompt");
        assert_eq!(audit.events().len(), 1);
    }
}
