// SPDX-License-Identifier: GPL-3.0-or-later

//! The one Windows call the clipboard needs that `arboard` does not offer: the sequence
//! number that tells whether anything was copied since.

#![allow(unsafe_code)]

use windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber;

/// The clipboard's sequence number, which the system bumps on every change. `None` when the
/// process has no access to the window station's clipboard, which the call reports as 0.
pub(super) fn sequence_number() -> Option<u32> {
    // SAFETY: the function takes no arguments and reads a counter of the window station;
    // it touches no memory of this process.
    let sequence = unsafe { GetClipboardSequenceNumber() };
    (sequence != 0).then_some(sequence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sequence_number_is_stable_while_nothing_is_copied() {
        // An interactive session always has one; a service without a window station has
        // none. Either way two reads in a row agree unless another program copied between
        // them, which a test run does not do.
        let first = sequence_number();
        let second = sequence_number();
        assert!(
            second >= first,
            "(sequence): expected it never to go back | received: {first:?} then {second:?}"
        );
    }
}
