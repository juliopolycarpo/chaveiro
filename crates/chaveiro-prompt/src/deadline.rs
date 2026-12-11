// SPDX-License-Identifier: GPL-3.0-or-later

//! When the dialog gives up on the user, and how Windows Hello holds that moment.
//!
//! The dialog ends with no answer once the request's time is up. While a Windows Hello
//! prompt is up it does not: cancelling Windows Hello from here does not always take its
//! prompt off the screen (issue 92), and a prompt left behind by a dialog that is gone
//! approves nothing, which teaches the user to approve Windows Hello prompts no dialog
//! asked for. Windows Hello has timeouts of its own, so the dialog waits for it, and once
//! it returns the user gets at least [`AFTER_HELLO`] to type the password.
//!
//! The daemon waits [`PromptRequest::quick_unlock_extra_ms`] longer than the request's time
//! for a dialog with a check (less for an SSH login, which `sshd` does not wait for that
//! long), and stops it after that, so the hold never goes past it.
//!
//! Nothing here reads the clock: every method takes the moment it is asked about, as in
//! [`crate::grace`].
//!
//! [`PromptRequest::quick_unlock_extra_ms`]: chaveiro_prompt_proto::PromptRequest::quick_unlock_extra_ms

use std::time::{Duration, Instant};

/// The least time left once Windows Hello returns: enough to read why it did not unlock,
/// and to type the password.
pub const AFTER_HELLO: Duration = Duration::from_secs(30);

/// When the dialog ends unanswered.
#[derive(Debug, Clone)]
pub struct Deadline {
    /// When it ends while nothing holds it.
    ends_at: Instant,
    /// When it ends however long it is held: the daemon stops waiting just after.
    latest: Instant,
    /// True while Windows Hello is up.
    held: bool,
}

impl Deadline {
    /// The deadline of a request with `timeout`, received at `received`, which Windows
    /// Hello may hold up to `extra` longer: the request's
    /// [`quick_unlock_extra_ms`](chaveiro_prompt_proto::PromptRequest::quick_unlock_extra_ms).
    #[must_use]
    pub fn new(received: Instant, timeout: Duration, extra: Duration) -> Self {
        let ends_at = received + timeout;
        Self { ends_at, latest: ends_at + extra, held: false }
    }

    /// Windows Hello is up: the time stops running out.
    pub fn hold(&mut self) {
        self.held = true;
    }

    /// Windows Hello returned at `now`: the time runs again, with at least [`AFTER_HELLO`]
    /// left, but never past the latest moment the daemon waits for.
    pub fn release(&mut self, now: Instant) {
        self.held = false;
        self.ends_at = self.ends_at.max(now + AFTER_HELLO).min(self.latest);
    }

    /// True while Windows Hello is up and holds the time.
    #[must_use]
    pub const fn is_held(&self) -> bool {
        self.held
    }

    /// The time left at `now`: to the timeout, or while Windows Hello holds it, to the
    /// latest moment the daemon waits for.
    #[must_use]
    pub fn left(&self, now: Instant) -> Duration {
        self.end().saturating_duration_since(now)
    }

    /// True once the dialog is to end at `now`: its time is up and nothing holds it, or
    /// even a hold has reached the latest moment.
    #[must_use]
    pub fn is_over(&self, now: Instant) -> bool {
        now >= self.end()
    }

    /// When the dialog ends as things stand.
    fn end(&self) -> Instant {
        if self.held { self.latest } else { self.ends_at }
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_prompt_proto::QUICK_UNLOCK_EXTRA_MS;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(90);
    const EXTRA: Duration = Duration::from_millis(QUICK_UNLOCK_EXTRA_MS);

    #[test]
    fn a_deadline_nothing_holds_ends_at_the_timeout() {
        let received = Instant::now();
        let deadline = Deadline::new(received, TIMEOUT, EXTRA);
        let just_before = received + TIMEOUT - Duration::from_millis(1);
        assert_eq!(deadline.left(received), TIMEOUT, "(as received): expected the whole timeout");
        assert!(!deadline.is_over(just_before), "(1 ms before the timeout): expected time left");
        assert!(deadline.is_over(received + TIMEOUT), "(at the timeout): expected it over");
        assert_eq!(
            deadline.left(received + TIMEOUT + TIMEOUT),
            Duration::ZERO,
            "(long past the timeout): expected nothing left, not an underflow"
        );
    }

    #[test]
    fn a_deadline_is_held_from_hold_to_release() {
        let received = Instant::now();
        let mut deadline = Deadline::new(received, TIMEOUT, EXTRA);
        assert!(!deadline.is_held(), "(new): expected the deadline not held");
        deadline.hold();
        assert!(deadline.is_held(), "(after hold): expected the deadline held");
        deadline.release(received + Duration::from_secs(5));
        assert!(!deadline.is_held(), "(after release): expected the deadline not held");
    }

    #[test]
    fn windows_hello_holds_the_timeout_until_the_latest_moment() {
        let received = Instant::now();
        let mut deadline = Deadline::new(received, TIMEOUT, EXTRA);
        deadline.hold();
        assert_eq!(
            deadline.left(received),
            TIMEOUT + EXTRA,
            "(held): expected the time to the latest moment the daemon waits for"
        );
        assert!(
            !deadline.is_over(received + TIMEOUT + Duration::from_secs(60)),
            "(held past the timeout): expected the dialog still waiting"
        );
        assert!(
            deadline.is_over(received + TIMEOUT + EXTRA),
            "(held to the latest moment): expected it over, as the daemon stops waiting"
        );
        let without_check =
            Deadline { held: true, ..Deadline::new(received, TIMEOUT, Duration::ZERO) };
        assert!(
            without_check.is_over(received + TIMEOUT),
            "(held, request without a check): expected no time beyond the timeout"
        );
    }

    #[test]
    fn windows_hello_returning_leaves_at_least_the_time_to_type_the_password() {
        let received = Instant::now();

        // Early: the time that was left stays.
        let mut early = Deadline::new(received, TIMEOUT, EXTRA);
        early.hold();
        early.release(received + Duration::from_secs(5));
        assert_eq!(
            early.left(received + Duration::from_secs(5)),
            TIMEOUT - Duration::from_secs(5),
            "(released 5 s in): expected the time that was left"
        );

        // After the timeout: a fresh grace.
        let mut late = Deadline::new(received, TIMEOUT, EXTRA);
        late.hold();
        let returned = received + TIMEOUT + Duration::from_secs(20);
        late.release(returned);
        assert_eq!(late.left(returned), AFTER_HELLO, "(released after the timeout)");
        assert!(
            !late.is_over(returned + AFTER_HELLO - Duration::from_millis(1)),
            "(1 ms before the grace ends): expected time left"
        );
        assert!(late.is_over(returned + AFTER_HELLO), "(at the end of the grace): expected over");

        // Near the latest moment: only what the daemon still waits for.
        let mut last = Deadline::new(received, TIMEOUT, EXTRA);
        last.hold();
        let returned = received + TIMEOUT + EXTRA - Duration::from_secs(10);
        last.release(returned);
        assert_eq!(
            last.left(returned),
            Duration::from_secs(10),
            "(released 10 s before the latest moment): expected only those 10 s"
        );
    }
}
