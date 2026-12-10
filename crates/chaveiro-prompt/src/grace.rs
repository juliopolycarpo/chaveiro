// SPDX-License-Identifier: GPL-3.0-or-later

//! The moment after the dialog appears, or is raised, in which it does not approve.
//!
//! The dialog opens over whatever the user was doing. A key already on its way down, an
//! Enter typed into the terminal a moment before, or a click aimed at the window underneath
//! lands on whatever the dialog has focused, and that is the approving button. So for a
//! short time after the window appears, anything that would approve is dropped: the buttons
//! that allow, and Enter in the password field. Refusing works at once, and so does typing.
//!
//! Browsers do the same for their permission and download prompts: Chromium's
//! `InputEventActivationProtector` ignores input for 500 ms after a dialog is shown, and
//! Firefox keeps the accept button of a security dialog disabled for
//! `security.dialog_enable_delay` (1000 ms by default) after it gets focus.
//!
//! Nothing here knows about the toolkit or reads the clock: every method takes the moment it
//! is asked about, so the rules are tested without waiting.

use std::time::{Duration, Instant};

/// How long the dialog ignores approving input after it appears or is raised.
///
/// Long enough to cover a keystroke already in flight and a double click that opened the
/// dialog, which land within a couple of hundred milliseconds; short enough that a user who
/// has read the question and reaches for Enter never meets it. Browsers use 500 ms for
/// dialogs and a full second for the most sensitive ones: those are seen a few times a week,
/// this one many times a day.
pub const HOLD: Duration = Duration::from_millis(400);

/// The keys that answer through the focused button, as the toolkit reports them.
const ANSWER_ENTER: &str = "\n";
const ANSWER_SPACE: &str = " ";

/// True when `key`, the text the toolkit reports for a key press, is something typed: a
/// letter, a digit, punctuation, a space. Keys without text of their own are reported as
/// control characters (Tab, Enter, Escape, Backspace, the modifiers) or as private-use code
/// points (arrows, Page Up, the function keys), and are not.
#[must_use]
pub fn is_typed_text(key: &str) -> bool {
    !key.is_empty()
        && key.chars().all(|character| {
            !character.is_control() && !('\u{e000}'..='\u{f8ff}').contains(&character)
        })
}

/// What the user did, as far as the hold is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// A click on a button that answers yes: the approving button or the burst allowance.
    ApproveByClick,
    /// A key that answers yes: Enter on one of those buttons, or Enter in the password field.
    ApproveByKey,
    /// Anything that answers no: the deny button, Escape, closing the window.
    Refuse,
    /// A character typed into the password field, or any other key that is not an answer.
    Typing,
}

/// When the dialog starts answering yes.
///
/// There are two moments. Clicks are held only while the window appears: a click aimed at
/// the window below can land on it then. Keys are held again each time the window becomes
/// the active one, because the focus moved under whatever the user was typing. A click is not
/// held on a window that is merely raised: the user can see it and the pointer is theirs, and
/// holding it would make a dialog opened in the background need two clicks.
#[derive(Debug, Clone)]
pub struct Grace {
    /// The first moment at which a click that approves counts.
    clicks_from: Instant,
    /// The first moment at which a key that approves counts; never before `clicks_from`.
    keys_from: Instant,
}

impl Grace {
    /// Starts the hold at `now`, as the window is put on screen.
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self { clicks_from: now + HOLD, keys_from: now + HOLD }
    }

    /// Starts the whole hold again at `now`.
    pub fn restart(&mut self, now: Instant) {
        self.clicks_from = now + HOLD;
        self.keys_from = now + HOLD;
    }

    /// Whether a click that approves counts at `now`.
    #[must_use]
    pub fn clicks_are_armed(&self, now: Instant) -> bool {
        now >= self.clicks_from
    }

    /// Whether a key that approves counts at `now`.
    #[must_use]
    pub fn keys_are_armed(&self, now: Instant) -> bool {
        now >= self.keys_from
    }

    /// Whether `input` counts at `now`: only approving is ever held back.
    #[must_use]
    pub fn admits(&self, input: Input, now: Instant) -> bool {
        match input {
            Input::ApproveByClick => self.clicks_are_armed(now),
            Input::ApproveByKey => self.keys_are_armed(now),
            Input::Refuse | Input::Typing => true,
        }
    }

    /// A key reached a dialog that asks for no secret, at `now`. Returns whether the hold on
    /// keys moved, so the caller knows to show it.
    ///
    /// The fixed hold covers a key already on its way. It does not cover someone who is in
    /// the middle of a sentence when the dialog takes the keyboard: their next space, half a
    /// second later, would land on the approving button. So text keeps the keys held, and an
    /// Enter or Space the hold dropped holds them again: the dialog answers to the keyboard
    /// only once it has been quiet for [`HOLD`]. Keys that move the focus or scroll, and
    /// modifiers, change nothing.
    pub fn key_seen(&mut self, key: &str, now: Instant) -> bool {
        let answers = key == ANSWER_ENTER || key == ANSWER_SPACE;
        let holds = if answers { !self.keys_are_armed(now) } else { is_typed_text(key) };
        if holds {
            self.keys_from = now + HOLD;
        }
        holds
    }

    /// The window became the active one at `now`, whether it was raised, reached with Alt+Tab
    /// or clicked.
    ///
    /// The first activation comes as the window is shown, still inside the hold: it moves
    /// the whole hold to the moment the window can be seen. Any later one holds keys only.
    pub fn window_activated(&mut self, now: Instant) {
        if self.clicks_are_armed(now) {
            self.keys_from = now + HOLD;
        } else {
            self.restart(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::ListReading;

    const SOON: Duration = Duration::from_millis(50);

    fn later(start: Instant, by: Duration) -> Instant {
        start + by
    }

    #[test]
    fn approving_within_the_hold_is_ignored() {
        let shown = Instant::now();
        let grace = Grace::new(shown);
        for input in [Input::ApproveByClick, Input::ApproveByKey] {
            assert!(
                !grace.admits(input, later(shown, SOON)),
                "({input:?} {SOON:?} after the window appeared): expected it to be dropped | received: admitted"
            );
            assert!(!grace.admits(input, later(shown, HOLD - Duration::from_millis(1))));
        }
    }

    #[test]
    fn approving_after_the_hold_counts() {
        let shown = Instant::now();
        let grace = Grace::new(shown);
        for input in [Input::ApproveByClick, Input::ApproveByKey] {
            assert!(
                grace.admits(input, later(shown, HOLD)),
                "({input:?} exactly {HOLD:?} after the window appeared): expected it to count | received: dropped"
            );
            assert!(grace.admits(input, later(shown, HOLD * 10)));
        }
    }

    #[test]
    fn refusing_works_at_once() {
        let shown = Instant::now();
        let grace = Grace::new(shown);
        assert!(
            grace.admits(Input::Refuse, shown),
            "(deny at the first instant): expected it to count | received: dropped"
        );
    }

    #[test]
    fn typing_is_not_lost_during_the_hold() {
        let shown = Instant::now();
        let mut grace = Grace::new(shown);
        assert!(
            grace.admits(Input::Typing, later(shown, SOON)),
            "(typing {SOON:?} after the window appeared): expected it to reach the field | received: dropped"
        );
        grace.window_activated(later(shown, HOLD * 3));
        assert!(
            grace.admits(Input::Typing, later(shown, HOLD * 3 + SOON)),
            "(typing after a raise)"
        );
    }

    #[test]
    fn a_dropped_enter_is_not_applied_when_the_hold_ends() {
        // Nothing is queued: the grace holds a deadline, not a pending answer. An Enter that
        // arrived inside the hold was dropped by the caller, and the user presses it again.
        let shown = Instant::now();
        let grace = Grace::new(shown);
        assert!(!grace.admits(Input::ApproveByKey, later(shown, SOON)));
        assert!(grace.admits(Input::ApproveByKey, later(shown, HOLD)), "a fresh Enter counts");
    }

    #[test]
    fn being_raised_holds_keys_again_but_not_clicks() {
        let shown = Instant::now();
        let mut grace = Grace::new(shown);
        let raised = later(shown, HOLD * 3);
        assert!(grace.keys_are_armed(raised), "setup: the first hold had ended");
        grace.window_activated(raised);
        let soon = later(raised, SOON);
        assert!(
            !grace.admits(Input::ApproveByKey, soon),
            "(Enter {SOON:?} after being raised): expected it to be dropped | received: admitted"
        );
        assert!(
            grace.admits(Input::ApproveByClick, soon),
            "(click {SOON:?} after being raised): expected it to count | received: dropped"
        );
        assert!(grace.admits(Input::Refuse, raised), "refusing is never held");
        assert!(grace.admits(Input::ApproveByKey, later(raised, HOLD)));
    }

    #[test]
    fn typed_text_is_told_from_keys_that_type_nothing() {
        for typed in ["a", "Z", "7", "é", " ", ";", "日"] {
            assert!(is_typed_text(typed), "({typed:?}): expected typed text | received: not");
        }
        // Tab, Enter, Escape, Backspace, Shift, the up arrow and Page Down as Slint names them.
        for other in ["", "\t", "\n", "\u{1b}", "\u{8}", "\u{10}", "\u{f700}", "\u{f72d}"] {
            assert!(!is_typed_text(other), "({other:?}): expected no typed text | received: text");
        }
    }

    #[test]
    fn someone_typing_never_answers_until_the_keyboard_has_been_quiet() {
        // "ok go" typed at 150 ms a key into a dialog that took the keyboard long ago: the
        // space in it, and an Enter right after, land on the approving button.
        let shown = Instant::now();
        let mut grace = Grace::new(shown);
        let mut now = later(shown, HOLD * 5);
        assert!(grace.keys_are_armed(now), "setup: the first hold had ended");
        for key in ["o", "k", " ", "g", "o", "\n"] {
            let moved = grace.key_seen(key, now);
            let answers = key == " " || key == "\n";
            assert!(
                !answers || !grace.keys_are_armed(now),
                "({key:?} in the middle of typing): expected it to be dropped | received: an answer"
            );
            assert!(moved, "({key:?}): expected the hold on keys to move");
            now = later(now, Duration::from_millis(150));
        }
        // Clicks were never part of it, and a pause arms the keys again.
        assert!(grace.clicks_are_armed(now));
        let quiet = later(now, HOLD);
        assert!(!grace.key_seen("\n", quiet), "(Enter after a pause): expected the hold unmoved");
        assert!(grace.keys_are_armed(quiet), "(Enter after a pause): expected it to answer");
    }

    #[test]
    fn keys_that_type_nothing_leave_an_armed_dialog_armed() {
        let shown = Instant::now();
        let mut grace = Grace::new(shown);
        let armed = later(shown, HOLD);
        for key in ["\t", "\u{10}", "\u{f701}", " ", "\n"] {
            assert!(!grace.key_seen(key, armed), "({key:?}): expected the hold unmoved");
            assert!(grace.keys_are_armed(armed), "({key:?}): expected the keys still armed");
        }
    }

    #[test]
    fn the_activation_that_comes_with_showing_extends_the_whole_hold() {
        let shown = Instant::now();
        let mut grace = Grace::new(shown);
        let activated = later(shown, SOON);
        grace.window_activated(activated);
        for input in [Input::ApproveByClick, Input::ApproveByKey] {
            assert!(
                !grace.admits(input, later(shown, HOLD)),
                "({input:?} at the end of the first hold, after a later activation): expected it to be dropped"
            );
            assert!(grace.admits(input, later(activated, HOLD)));
        }
    }

    #[test]
    fn the_hold_composes_with_reading_a_long_list_to_the_end() {
        // The window lets approval through only when both gates are open, whichever opens
        // last, and the hold starting again does not make the list unread.
        let shown = Instant::now();
        let mut grace = Grace::new(shown);
        let mut reading = ListReading::default();
        let approvable = |grace: &Grace, read: bool, now| {
            grace.admits(Input::ApproveByClick, now)
                && grace.admits(Input::ApproveByKey, now)
                && read
        };

        let early = later(shown, SOON);
        let read = reading.observe(0.0, 100.0, 400.0);
        assert!(!approvable(&grace, read, early), "(held, list unread): expected approval closed");

        let after_hold = later(shown, HOLD);
        assert!(
            !approvable(&grace, read, after_hold),
            "(armed, list unread): expected approval closed"
        );

        let read = reading.observe(300.0, 100.0, 400.0);
        assert!(approvable(&grace, read, after_hold), "(armed, list read): expected approval open");

        grace.restart(after_hold);
        let read = reading.observe(0.0, 100.0, 400.0);
        assert!(read, "the list stays read once its end was shown");
        assert!(
            !approvable(&grace, read, later(after_hold, SOON)),
            "(restarted hold, list read): expected approval closed"
        );
        assert!(approvable(&grace, read, later(after_hold, HOLD)));
    }
}
