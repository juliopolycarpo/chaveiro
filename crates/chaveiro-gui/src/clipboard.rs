// SPDX-License-Identifier: GPL-3.0-or-later

//! Copying values, and taking secrets back off the clipboard.
//!
//! Slint offers no clipboard to an application: only its text fields copy and paste, with
//! no way to mark a value as sensitive. [`SystemClipboard`] uses `arboard`, which Slint's
//! winit backend already links:
//!
//! - **Windows**: a secret carries the formats that keep it out of clipboard monitors,
//!   clipboard history (Win+V) and the cloud clipboard
//!   (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`,
//!   `CanUploadToCloudClipboard`). Whether the clipboard still holds it is told by the
//!   clipboard's sequence number, so the secret is never read back.
//! - **Linux**: X11, which Wayland desktops also serve through XWayland. A secret carries
//!   `x-kde-passwordManagerHint`, which KDE's Klipper and other history managers honour.
//!   Whether the clipboard still holds it is told by comparing a keyed hash of the text.
//!   The clipboard on X11 lives in the process that copied: it is gone when the window's
//!   process ends, unless a clipboard manager takes it over first. Clearing writes an empty
//!   text instead of giving the selection up: under WSLg, Weston takes a selection nobody
//!   owns and offers the Windows clipboard's copy of the secret again, so giving it up
//!   clears nothing, on either side.
//!
//! [`ClipboardWatch`] keeps the bookkeeping: what was copied, when it has to go, and whether
//! it is still there to be taken away. Time is passed in, so tests run on a made-up clock.
//! After clearing it checks that the secret is gone, so the window never reports a clear
//! that did not happen.

use std::hash::{BuildHasher, RandomState};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

#[cfg(windows)]
mod windows;

/// How long a copied secret stays on the clipboard when the daemon does not report the
/// configuration's `clipboard_clear`: the default of that setting.
pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// What identifies one copy on the clipboard, without the copied text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardMark {
    /// The clipboard's sequence number after the copy, where the system keeps one.
    pub sequence: Option<u32>,
    /// A keyed hash of the copied text.
    pub digest: u64,
}

/// A clipboard the window can copy to.
pub trait SecretClipboard {
    /// Puts `text` on the clipboard. `sensitive` asks the system to keep it out of
    /// clipboard history and synchronisation.
    ///
    /// # Errors
    ///
    /// The clipboard could not be opened or written; the message says why.
    fn put(&mut self, text: &str, sensitive: bool) -> Result<ClipboardMark, String>;

    /// Whether the clipboard still holds the copy `mark` was given for.
    fn still_holds(&mut self, mark: &ClipboardMark) -> bool;

    /// Empties the clipboard, or puts an empty text on it where that is what reaches every
    /// copy of it.
    ///
    /// # Errors
    ///
    /// The clipboard could not be opened or emptied.
    fn clear(&mut self) -> Result<(), String>;
}

/// The system clipboard. It is opened on the first copy: a window that copies nothing
/// never connects to it.
pub struct SystemClipboard {
    clipboard: Option<arboard::Clipboard>,
    /// The key of the hashes in [`ClipboardMark`], new for each process.
    keys: RandomState,
}

impl Default for SystemClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClipboard {
    /// A clipboard not opened yet.
    #[must_use]
    pub fn new() -> Self {
        Self { clipboard: None, keys: RandomState::new() }
    }

    fn open(&mut self) -> Result<&mut arboard::Clipboard, String> {
        if self.clipboard.is_none() {
            let clipboard = arboard::Clipboard::new()
                .map_err(|error| format!("(clipboard): expected it to open | received: {error}"))?;
            self.clipboard = Some(clipboard);
        }
        self.clipboard.as_mut().ok_or_else(|| "(clipboard): expected it open".to_owned())
    }

    fn digest(&self, text: &str) -> u64 {
        self.keys.hash_one(text)
    }
}

/// The clipboard's sequence number, where the system keeps one.
fn sequence_number() -> Option<u32> {
    #[cfg(windows)]
    {
        windows::sequence_number()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
fn put_sensitive(clipboard: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtWindows;
    clipboard.set().exclude_from_monitoring().exclude_from_history().exclude_from_cloud().text(text)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn put_sensitive(clipboard: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtLinux;
    clipboard.set().exclude_from_history().text(text)
}

#[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
fn put_sensitive(clipboard: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    clipboard.set_text(text)
}

impl SecretClipboard for SystemClipboard {
    fn put(&mut self, text: &str, sensitive: bool) -> Result<ClipboardMark, String> {
        let digest = self.digest(text);
        let clipboard = self.open()?;
        let written =
            if sensitive { put_sensitive(clipboard, text) } else { clipboard.set_text(text) };
        written.map_err(|error| format!("(clipboard): expected to copy | received: {error}"))?;
        Ok(ClipboardMark { sequence: sequence_number(), digest })
    }

    fn still_holds(&mut self, mark: &ClipboardMark) -> bool {
        if let (Some(copied), Some(now)) = (mark.sequence, sequence_number()) {
            return copied == now;
        }
        let Ok(clipboard) = self.open() else { return false };
        match clipboard.get_text() {
            Ok(mut text) => {
                let holds = self.digest(&text) == mark.digest;
                text.zeroize();
                holds
            }
            Err(_) => false,
        }
    }

    fn clear(&mut self) -> Result<(), String> {
        let clipboard = self.open()?;
        // On X11 `arboard::Clipboard::clear` gives the selection up. Under WSLg, Weston then
        // takes it and offers the text it mirrored to Windows: the secret stays on both
        // sides. Owning the selection with an empty text reaches Windows at once, and is as
        // good as empty everywhere else. The selection is kept, not given up after the
        // write: Weston may not have read the empty text yet and would keep the secret.
        #[cfg(all(unix, not(target_os = "macos")))]
        let emptied = clipboard.set_text("");
        #[cfg(not(all(unix, not(target_os = "macos"))))]
        let emptied = clipboard.clear();
        emptied.map_err(|error| format!("(clipboard): expected to empty it | received: {error}"))
    }
}

/// A secret on the clipboard that has to be taken off it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingClear {
    mark: ClipboardMark,
    /// What was copied, in words: "password", "card number".
    label: String,
    deadline: Instant,
}

/// What a clipboard check did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClearOutcome {
    /// The time has not come.
    NotYet,
    /// The secret was still there and is gone now.
    Cleared,
    /// Something else had been copied since: the clipboard was left alone.
    Replaced,
    /// The clipboard could not be emptied, or still held the secret afterwards.
    Failed(String),
}

/// The secret copied last, until it is off the clipboard.
#[derive(Debug, Default)]
pub struct ClipboardWatch {
    pending: Option<PendingClear>,
}

impl ClipboardWatch {
    /// A watch with nothing to clear.
    #[must_use]
    pub const fn new() -> Self {
        Self { pending: None }
    }

    /// Remembers that a secret was copied at `now` and has to go `keep_for` later. It
    /// replaces any earlier one: the clipboard holds one value.
    pub fn copied(&mut self, mark: ClipboardMark, label: &str, now: Instant, keep_for: Duration) {
        self.pending =
            Some(PendingClear { mark, label: label.to_owned(), deadline: now + keep_for });
    }

    /// Forgets the secret without touching the clipboard: something that is not a secret
    /// was copied over it.
    pub fn forget(&mut self) {
        self.pending = None;
    }

    /// What is on the clipboard and how many whole seconds it has left, rounded up.
    #[must_use]
    pub fn countdown(&self, now: Instant) -> Option<(&str, u64)> {
        self.pending.as_ref().map(|pending| {
            let left = pending.deadline.saturating_duration_since(now);
            (pending.label.as_str(), left.as_millis().div_ceil(1000).try_into().unwrap_or(u64::MAX))
        })
    }

    /// When the secret has to go.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.pending.as_ref().map(|pending| pending.deadline)
    }

    /// Clears the clipboard if the time has come and it still holds the secret.
    pub fn tick(&mut self, clipboard: &mut dyn SecretClipboard, now: Instant) -> ClearOutcome {
        match &self.pending {
            Some(pending) if pending.deadline <= now => self.clear_now(clipboard),
            _ => ClearOutcome::NotYet,
        }
    }

    /// Clears the clipboard now if it still holds the secret, whatever the time: the
    /// window is going away. [`ClearOutcome::NotYet`] when there is nothing to clear.
    pub fn clear_now(&mut self, clipboard: &mut dyn SecretClipboard) -> ClearOutcome {
        let Some(pending) = self.pending.take() else { return ClearOutcome::NotYet };
        if !clipboard.still_holds(&pending.mark) {
            return ClearOutcome::Replaced;
        }
        if let Err(message) = clipboard.clear() {
            return ClearOutcome::Failed(message);
        }
        // A clear the system accepted is not always a clear that happened: a bridge to
        // another clipboard can put the secret straight back.
        if clipboard.still_holds(&pending.mark) {
            return ClearOutcome::Failed(format!(
                "(clipboard): expected the {} gone after clearing | received: still there",
                pending.label
            ));
        }
        ClearOutcome::Cleared
    }
}

/// A clipboard in memory, for tests: it keeps its text and counts changes the way the
/// Windows clipboard does.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct FakeClipboard {
    /// What it holds.
    pub(crate) text: Option<String>,
    /// Whether the last copy asked to be kept out of history.
    pub(crate) sensitive: bool,
    /// Bumped by every change.
    pub(crate) sequence: u32,
    /// The error the next copy fails with.
    pub(crate) fail_next: Option<String>,
}

#[cfg(test)]
impl FakeClipboard {
    /// Another program copies `text`.
    pub(crate) fn copied_elsewhere(&mut self, text: &str) {
        self.text = Some(text.to_owned());
        self.sensitive = false;
        self.sequence += 1;
    }
}

#[cfg(test)]
impl SecretClipboard for FakeClipboard {
    fn put(&mut self, text: &str, sensitive: bool) -> Result<ClipboardMark, String> {
        if let Some(message) = self.fail_next.take() {
            return Err(message);
        }
        self.text = Some(text.to_owned());
        self.sensitive = sensitive;
        self.sequence += 1;
        Ok(ClipboardMark { sequence: Some(self.sequence), digest: 0 })
    }

    fn still_holds(&mut self, mark: &ClipboardMark) -> bool {
        mark.sequence == Some(self.sequence)
    }

    fn clear(&mut self) -> Result<(), String> {
        self.text = None;
        self.sequence += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn copied_secret(clipboard: &mut FakeClipboard, watch: &mut ClipboardWatch, start: Instant) {
        let mark = clipboard.put("hunter2", true).unwrap();
        watch.copied(mark, "password", start, CLEAR_AFTER);
    }

    #[test]
    fn a_secret_is_cleared_when_its_time_is_up_and_not_before() {
        let (mut clipboard, mut watch, start) =
            (FakeClipboard::default(), ClipboardWatch::new(), Instant::now());
        copied_secret(&mut clipboard, &mut watch, start);
        assert!(clipboard.sensitive);
        assert_eq!(watch.countdown(start), Some(("password", 30)));
        assert_eq!(watch.countdown(start + Duration::from_millis(2_500)), Some(("password", 28)));
        assert_eq!(watch.deadline(), Some(start + CLEAR_AFTER));

        assert_eq!(
            watch.tick(&mut clipboard, start + Duration::from_secs(29)),
            ClearOutcome::NotYet
        );
        assert_eq!(clipboard.text.as_deref(), Some("hunter2"));
        assert_eq!(watch.tick(&mut clipboard, start + CLEAR_AFTER), ClearOutcome::Cleared);
        assert_eq!(clipboard.text, None);
        assert_eq!(
            watch.countdown(start + CLEAR_AFTER),
            None,
            "(watch): expected it empty after a clear"
        );
    }

    #[test]
    fn something_copied_since_is_left_alone() {
        let (mut clipboard, mut watch, start) =
            (FakeClipboard::default(), ClipboardWatch::new(), Instant::now());
        copied_secret(&mut clipboard, &mut watch, start);
        clipboard.copied_elsewhere("a link");
        assert_eq!(watch.tick(&mut clipboard, start + CLEAR_AFTER), ClearOutcome::Replaced);
        assert_eq!(clipboard.text.as_deref(), Some("a link"));
    }

    #[test]
    fn clearing_at_exit_does_not_wait_for_the_deadline() {
        let (mut clipboard, mut watch, start) =
            (FakeClipboard::default(), ClipboardWatch::new(), Instant::now());
        assert_eq!(watch.clear_now(&mut clipboard), ClearOutcome::NotYet);
        copied_secret(&mut clipboard, &mut watch, start);
        assert_eq!(watch.clear_now(&mut clipboard), ClearOutcome::Cleared);
        assert_eq!(clipboard.text, None);
    }

    #[test]
    fn a_later_copy_replaces_the_earlier_deadline_and_forget_drops_it() {
        let (mut clipboard, mut watch, start) =
            (FakeClipboard::default(), ClipboardWatch::new(), Instant::now());
        copied_secret(&mut clipboard, &mut watch, start);
        let later = start + Duration::from_secs(10);
        let mark = clipboard.put("123456", true).unwrap();
        watch.copied(mark, "one-time code", later, CLEAR_AFTER);
        assert_eq!(watch.countdown(later), Some(("one-time code", 30)));
        watch.forget();
        assert_eq!(watch.deadline(), None);
        assert_eq!(watch.tick(&mut clipboard, later + CLEAR_AFTER), ClearOutcome::NotYet);
        assert_eq!(clipboard.text.as_deref(), Some("123456"));
    }

    /// A clipboard that cannot be emptied.
    struct StuckClipboard;

    impl SecretClipboard for StuckClipboard {
        fn put(&mut self, _: &str, _: bool) -> Result<ClipboardMark, String> {
            Ok(ClipboardMark { sequence: Some(1), digest: 0 })
        }
        fn still_holds(&mut self, _: &ClipboardMark) -> bool {
            true
        }
        fn clear(&mut self) -> Result<(), String> {
            Err("(clipboard): expected to empty it | received: busy".to_owned())
        }
    }

    #[test]
    fn a_clipboard_that_cannot_be_emptied_says_so() {
        let mut watch = ClipboardWatch::new();
        let start = Instant::now();
        let mark = StuckClipboard.put("x", true).unwrap();
        watch.copied(mark, "password", start, CLEAR_AFTER);
        assert_eq!(
            watch.tick(&mut StuckClipboard, start + CLEAR_AFTER),
            ClearOutcome::Failed("(clipboard): expected to empty it | received: busy".to_owned())
        );
    }

    /// A clipboard that accepts a clear and keeps its text, the way WSLg put a secret back
    /// on X11 when the selection was given up.
    struct ClipboardThatPutsTheSecretBack {
        inner: FakeClipboard,
    }

    impl SecretClipboard for ClipboardThatPutsTheSecretBack {
        fn put(&mut self, text: &str, sensitive: bool) -> Result<ClipboardMark, String> {
            self.inner.put(text, sensitive)
        }
        fn still_holds(&mut self, mark: &ClipboardMark) -> bool {
            self.inner.still_holds(mark)
        }
        fn clear(&mut self) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn a_clear_that_leaves_the_secret_is_reported_as_failed() {
        let mut clipboard = ClipboardThatPutsTheSecretBack { inner: FakeClipboard::default() };
        let mut watch = ClipboardWatch::new();
        let start = Instant::now();
        let mark = clipboard.put("hunter2", true).unwrap();
        watch.copied(mark, "password", start, CLEAR_AFTER);
        assert_eq!(
            watch.tick(&mut clipboard, start + CLEAR_AFTER),
            ClearOutcome::Failed(
                "(clipboard): expected the password gone after clearing | received: still there"
                    .to_owned()
            )
        );
        assert_eq!(watch.deadline(), None, "(watch): expected it to stop retrying");
    }

    #[test]
    fn a_fake_clipboard_fails_once_when_told_to() {
        let mut clipboard =
            FakeClipboard { fail_next: Some("no display".into()), ..FakeClipboard::default() };
        assert_eq!(clipboard.put("x", false), Err("no display".to_owned()));
        assert!(clipboard.put("x", false).is_ok());
    }

    #[test]
    fn system_clipboard_hashes_with_a_key_of_its_own() {
        let one = SystemClipboard::new();
        assert_eq!(one.digest("hunter2"), one.digest("hunter2"));
        assert_ne!(one.digest("hunter2"), one.digest("hunter3"));
    }
}
