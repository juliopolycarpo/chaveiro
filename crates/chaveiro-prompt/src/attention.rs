// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether the dialog may take the keyboard.
//!
//! A dialog that grabs the keyboard catches whatever the user was typing somewhere else,
//! and one that never does makes them reach for the mouse after every `git push`. The
//! dialog takes the keyboard only for a request the user is waiting for: one made by the
//! program in front of them, or by something that program started. A request out of the
//! background still opens on top, and waits there to be clicked.

/// How far up the chain of parents the requester is followed. A terminal or an editor is a
/// handful of steps above the `ssh` it started; the limit only bounds a malformed chain.
pub const LINEAGE_LIMIT: usize = 32;

/// True when the process in front is the requester or one of the processes that started
/// it, so the user is looking at the program this request comes from.
///
/// `front` is the process that owns the window with the keyboard, `requester` the process
/// that asked and `ancestors` its parent, grandparent and so on.
#[must_use]
pub fn user_is_waiting(
    front: Option<u32>,
    requester: u32,
    ancestors: impl IntoIterator<Item = u32>,
) -> bool {
    front.is_some_and(|front| {
        front == requester || ancestors.into_iter().any(|ancestor| ancestor == front)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSH: u32 = 500;
    /// git, the shell and the terminal that started `ssh`, nearest first.
    const LINEAGE: [u32; 3] = [400, 300, 200];

    #[test]
    fn terminal_in_front_that_started_the_requester_means_the_user_is_waiting() {
        assert!(user_is_waiting(Some(200), SSH, LINEAGE));
        assert!(user_is_waiting(Some(400), SSH, LINEAGE));
    }

    #[test]
    fn requester_in_front_itself_means_the_user_is_waiting() {
        assert!(user_is_waiting(Some(SSH), SSH, []));
    }

    #[test]
    fn unrelated_program_in_front_means_the_request_comes_from_the_background() {
        assert!(!user_is_waiting(Some(999), SSH, LINEAGE));
    }

    #[test]
    fn nothing_in_front_is_not_waiting() {
        assert!(!user_is_waiting(None, SSH, LINEAGE));
    }
}
