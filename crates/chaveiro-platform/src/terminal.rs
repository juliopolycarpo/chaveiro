// SPDX-License-Identifier: GPL-3.0-or-later

//! Reading a secret the user types into the terminal a program runs in.
//!
//! The terminal is opened by itself (`/dev/tty`, or `CONIN$` and `CONOUT$` on Windows),
//! never through standard input and output: those may be pipes, and a command whose
//! output goes to a pipe can still ask on the terminal. Echo is off while a secret is
//! typed and is put back on every path out: the end of the line, a failed read, and a
//! termination request, through [`restore_after_termination`]. The line is kept in a
//! buffer that is wiped, and never grows, so no copy of it is left behind by a
//! reallocation.

use std::io;
use std::sync::Arc;

use zeroize::Zeroizing;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::ControllingTerminal;
#[cfg(windows)]
pub use windows::ControllingTerminal;

/// The longest line [`read_line`] takes, in bytes of UTF-8. Passphrases and master
/// passwords are far shorter.
pub const MAX_LINE_LENGTH: usize = 1024;

/// A terminal to ask on. [`ControllingTerminal`] is the real one.
pub trait TerminalDevice {
    /// Shows `text` to the user.
    ///
    /// # Errors
    ///
    /// The terminal could not be written.
    fn write_text(&mut self, text: &str) -> io::Result<()>;

    /// Stops echoing what the user types, keeping the mode it found to put back.
    ///
    /// # Errors
    ///
    /// The terminal's mode could not be read or changed.
    fn hide_input(&mut self) -> io::Result<()>;

    /// Puts back the mode [`TerminalDevice::hide_input`] found. Does nothing when input
    /// is not hidden.
    ///
    /// # Errors
    ///
    /// The terminal's mode could not be changed.
    fn restore_input(&mut self) -> io::Result<()>;

    /// Reads what the user typed into `buffer`, as UTF-8, waiting until there is
    /// something. Returns how many bytes it wrote; 0 is the end of input.
    ///
    /// # Errors
    ///
    /// The terminal could not be read.
    fn read_input(&mut self, buffer: &mut [u8]) -> io::Result<usize>;

    /// A handle that ends, from another thread, the next or current
    /// [`TerminalDevice::read_input`] of this device: the read fails with an error that
    /// [`is_read_cancelled`] recognizes. Each call arms a fresh handle.
    ///
    /// # Errors
    ///
    /// The device cannot be woken from another thread; [`io::ErrorKind::Unsupported`]
    /// unless the device says otherwise.
    fn read_canceller(&mut self) -> io::Result<ReadCanceller> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "(terminal): expected a device whose read can be cancelled | received: one without",
        ))
    }
}

/// Ends a terminal read from another thread. See [`TerminalDevice::read_canceller`].
#[derive(Clone)]
pub struct ReadCanceller {
    cancel: Arc<dyn Fn() + Send + Sync>,
}

impl ReadCanceller {
    /// A canceller that runs `cancel` to end the read.
    pub fn new(cancel: impl Fn() + Send + Sync + 'static) -> Self {
        Self { cancel: Arc::new(cancel) }
    }

    /// Ends the read. Calling it again does nothing more.
    pub fn cancel(&self) {
        (self.cancel)();
    }
}

impl std::fmt::Debug for ReadCanceller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReadCanceller")
    }
}

/// The error inside the one a cancelled read fails with.
#[derive(Debug)]
struct ReadCancelled;

impl std::fmt::Display for ReadCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("(terminal read): expected a line | received: the read was cancelled")
    }
}

impl std::error::Error for ReadCancelled {}

/// The error a read ended by a [`ReadCanceller`] fails with.
#[must_use]
pub fn read_cancelled() -> io::Error {
    io::Error::other(ReadCancelled)
}

/// Whether `error` is that of a read ended by a [`ReadCanceller`].
#[must_use]
pub fn is_read_cancelled(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<ReadCancelled>())
}

/// Whether the user sees what they type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    /// Nothing is shown: a passphrase or a password.
    Hidden,
    /// The text is shown as typed: a one-time code.
    Shown,
}

/// Shows `prompt` and reads one line from `device`, without its line ending. `Ok(None)`
/// when the input ended before anything was typed.
///
/// # Errors
///
/// The device failed, the line is longer than [`MAX_LINE_LENGTH`], or it is not UTF-8.
/// Echo is back as it was in every case.
pub fn read_line(
    device: &mut impl TerminalDevice,
    prompt: &str,
    echo: Echo,
) -> io::Result<Option<Zeroizing<String>>> {
    device.write_text(prompt)?;
    if echo == Echo::Shown {
        return read_until_line_end(device);
    }
    device.hide_input()?;
    let line = read_until_line_end(device);
    let restored = device.restore_input();
    // The Enter that ended the line was not echoed either.
    let newline = device.write_text("\n");
    let line = line?;
    restored?;
    newline?;
    Ok(line)
}

fn read_until_line_end(device: &mut impl TerminalDevice) -> io::Result<Option<Zeroizing<String>>> {
    // Room for the longest line and its ending, reserved once: the buffer never moves.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE_LENGTH + 2));
    let mut chunk = Zeroizing::new([0_u8; 256]);
    loop {
        let read = match device.read_input(chunk.as_mut_slice()) {
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if read == 0 {
            // The input ended. What was typed before it still counts as the line.
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let typed = chunk.get(..read).unwrap_or_default();
        let end = typed.iter().position(|byte| *byte == b'\n');
        let taken = typed.get(..end.unwrap_or(read)).unwrap_or_default();
        if line.len() + taken.len() > MAX_LINE_LENGTH + 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "(terminal line): expected at most {MAX_LINE_LENGTH} bytes | received: more"
                ),
            ));
        }
        line.extend_from_slice(taken);
        if end.is_some() {
            break;
        }
    }
    // A Windows console ends a line with a carriage return before the newline.
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.len() > MAX_LINE_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("(terminal line): expected at most {MAX_LINE_LENGTH} bytes | received: more"),
        ));
    }
    // Moves the bytes into the string without copying them.
    match String::from_utf8(std::mem::take(&mut *line)) {
        Ok(text) => Ok(Some(Zeroizing::new(text))),
        Err(error) => {
            drop(Zeroizing::new(error.into_bytes()));
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "(terminal line): expected UTF-8 text | received: other bytes",
            ))
        }
    }
}

/// Puts back the terminal mode a read in progress changed. A program that ends on a
/// termination request calls this first, from any thread, so the terminal it leaves
/// behind echoes again. Without a read in progress it does nothing.
pub fn restore_after_termination() {
    #[cfg(unix)]
    unix::restore_saved_mode();
    #[cfg(windows)]
    windows::restore_saved_mode();
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// A terminal that hands out prepared input in prepared pieces and records what was
    /// shown and when input was hidden and restored.
    #[derive(Debug, Default)]
    struct ScriptedTerminal {
        input: VecDeque<io::Result<Vec<u8>>>,
        shown: String,
        hidden: bool,
        mode_changes: Vec<&'static str>,
        refuse_to_hide: bool,
    }

    impl ScriptedTerminal {
        fn typing(pieces: &[&[u8]]) -> Self {
            Self {
                input: pieces.iter().map(|piece| Ok(piece.to_vec())).collect(),
                ..Self::default()
            }
        }
    }

    impl TerminalDevice for ScriptedTerminal {
        fn write_text(&mut self, text: &str) -> io::Result<()> {
            self.shown.push_str(text);
            Ok(())
        }

        fn hide_input(&mut self) -> io::Result<()> {
            if self.refuse_to_hide {
                return Err(io::Error::other("(echo): expected a terminal | received: a pipe"));
            }
            self.hidden = true;
            self.mode_changes.push("hide");
            Ok(())
        }

        fn restore_input(&mut self) -> io::Result<()> {
            if self.hidden {
                self.hidden = false;
                self.mode_changes.push("restore");
            }
            Ok(())
        }

        fn read_input(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match self.input.pop_front() {
                None => Ok(0),
                Some(Err(error)) => Err(error),
                Some(Ok(piece)) => {
                    let length = piece.len().min(buffer.len());
                    buffer[..length].copy_from_slice(&piece[..length]);
                    if length < piece.len() {
                        self.input.push_front(Ok(piece[length..].to_vec()));
                    }
                    Ok(length)
                }
            }
        }
    }

    fn read(terminal: &mut ScriptedTerminal, echo: Echo) -> io::Result<Option<String>> {
        read_line(terminal, "Passphrase: ", echo).map(|line| line.map(|line| line.to_string()))
    }

    #[test]
    fn a_hidden_line_is_read_with_echo_off_and_echo_comes_back() {
        let mut terminal = ScriptedTerminal::typing(&[b"correct ", b"horse\n"]);

        assert_eq!(read(&mut terminal, Echo::Hidden).unwrap().as_deref(), Some("correct horse"));
        assert_eq!(terminal.mode_changes, ["hide", "restore"]);
        assert!(!terminal.hidden, "(input): expected echoed after the read | received: hidden");
        // The prompt, then the newline the hidden Enter did not print.
        assert_eq!(terminal.shown, "Passphrase: \n");
    }

    #[test]
    fn a_shown_line_leaves_echo_alone() {
        let mut terminal = ScriptedTerminal::typing(&[b"246 813\r\n"]);
        assert_eq!(read(&mut terminal, Echo::Shown).unwrap().as_deref(), Some("246 813"));
        assert!(terminal.mode_changes.is_empty(), "received: {:?}", terminal.mode_changes);
        assert_eq!(terminal.shown, "Passphrase: ");
    }

    #[test]
    fn echo_is_restored_when_the_read_fails() {
        let mut terminal = ScriptedTerminal::typing(&[b"half"]);
        terminal.input.push_back(Err(io::Error::other("(read): expected input | received: EIO")));

        let error = read(&mut terminal, Echo::Hidden).unwrap_err();

        assert!(error.to_string().contains("EIO"), "received: {error}");
        assert_eq!(terminal.mode_changes, ["hide", "restore"]);
    }

    #[test]
    fn a_device_that_cannot_hide_input_is_not_read() {
        let mut terminal = ScriptedTerminal::typing(&[b"secret\n"]);
        terminal.refuse_to_hide = true;
        let error = read(&mut terminal, Echo::Hidden).unwrap_err();
        assert!(error.to_string().contains("expected a terminal"), "received: {error}");
        assert_eq!(terminal.input.len(), 1, "(input): expected nothing read");
    }

    #[test]
    fn the_end_of_input_is_no_line_or_the_line_so_far() {
        assert_eq!(read(&mut ScriptedTerminal::typing(&[]), Echo::Hidden).unwrap(), None);
        let mut cut = ScriptedTerminal::typing(&[b"no newline"]);
        assert_eq!(read(&mut cut, Echo::Hidden).unwrap().as_deref(), Some("no newline"));
        let mut empty = ScriptedTerminal::typing(&[b"\n"]);
        assert_eq!(read(&mut empty, Echo::Hidden).unwrap().as_deref(), Some(""));
    }

    #[test]
    fn an_interrupted_read_is_retried() {
        let mut terminal = ScriptedTerminal::typing(&[]);
        terminal.input.push_back(Err(io::Error::from(io::ErrorKind::Interrupted)));
        terminal.input.push_back(Ok(b"again\n".to_vec()));
        assert_eq!(read(&mut terminal, Echo::Hidden).unwrap().as_deref(), Some("again"));
    }

    #[test]
    fn a_line_too_long_or_not_utf8_is_refused() {
        let long = vec![b'a'; MAX_LINE_LENGTH + 1];
        let mut terminal = ScriptedTerminal::typing(&[&long, b"\n"]);
        let error = read(&mut terminal, Echo::Hidden).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("(terminal line): expected at most {MAX_LINE_LENGTH} bytes | received: more")
        );
        assert_eq!(terminal.mode_changes, ["hide", "restore"]);

        let exact = vec![b'a'; MAX_LINE_LENGTH];
        let mut terminal = ScriptedTerminal::typing(&[&exact, b"\r\n"]);
        assert_eq!(read(&mut terminal, Echo::Hidden).unwrap().map(|line| line.len()), Some(1024));

        let mut terminal = ScriptedTerminal::typing(&[b"\xff\xfe\n"]);
        let error = read(&mut terminal, Echo::Hidden).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_cancelled_read_ends_the_line_with_echo_restored() {
        let mut terminal = ScriptedTerminal::typing(&[b"half typ"]);
        terminal.input.push_back(Err(read_cancelled()));
        let error = read(&mut terminal, Echo::Hidden).unwrap_err();
        assert!(
            is_read_cancelled(&error),
            "(error): expected a cancelled read | received: {error}"
        );
        assert_eq!(terminal.mode_changes, ["hide", "restore"]);
        assert!(
            !is_read_cancelled(&io::Error::other("(read): EIO")),
            "plain error taken as cancel"
        );
    }

    #[test]
    fn the_default_read_canceller_is_unsupported() {
        let error = ScriptedTerminal::default().read_canceller().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "received: {error}");
    }

    #[test]
    fn a_read_canceller_runs_its_action_each_time() {
        let count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = Arc::clone(&count);
        let canceller = ReadCanceller::new(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        canceller.clone().cancel();
        canceller.cancel();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn text_after_the_newline_in_the_same_piece_is_not_part_of_the_line() {
        let mut terminal = ScriptedTerminal::typing(&[b"first\nsecond\n"]);
        assert_eq!(read(&mut terminal, Echo::Hidden).unwrap().as_deref(), Some("first"));
    }
}
