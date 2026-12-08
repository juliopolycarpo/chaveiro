// SPDX-License-Identifier: GPL-3.0-or-later

//! The short pause after the user refuses a dialog.
//!
//! Every dialog holds the user's attention, and the signatures behind it wait, until it is
//! answered or times out. A client that sends the same request again after each refusal
//! would keep the user facing dialogs. After a refusal, the process that asked is refused
//! the same kind of request without a dialog for [`REFUSAL_PAUSE`].
//!
//! The pause is per process, not per connection: a loop reconnects as easily as it
//! retries. A process is matched with [`ProcessIdentity::is_same_process`], which needs
//! the start time on both sides, so a process whose start time cannot be read is never
//! paused. Running the command again starts a new process, which is asked as usual: a
//! user who clicked Deny by mistake loses nothing but the click.

use std::time::{Duration, Instant};

use crate::burst::ProcessIdentity;

/// How long a refusal holds. Long enough to break a loop that retries at once, short
/// enough that a long-lived process (an editor's git integration) asks again soon.
pub const REFUSAL_PAUSE: Duration = Duration::from_secs(5);

/// A request that came during a pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PausedRetry {
    /// The first one since the refusal. It is worth a record in the audit log.
    First,
    /// Any after the first. A loop sends many; the first record already tells the story.
    Later,
}

#[derive(Debug)]
struct Pause<K> {
    request: K,
    process: ProcessIdentity,
    until: Instant,
    retried: bool,
}

/// The pauses in force, keyed by a caller-chosen kind of request.
#[derive(Debug)]
pub struct RefusalPauses<K> {
    pauses: Vec<Pause<K>>,
}

impl<K> Default for RefusalPauses<K> {
    fn default() -> Self {
        Self { pauses: Vec::new() }
    }
}

impl<K: PartialEq> RefusalPauses<K> {
    /// Pauses `request` from `process` for [`REFUSAL_PAUSE`] from `now`, after the user
    /// refused it. A process whose start time is unknown is not paused: nothing could
    /// tell it from the next process to get its id.
    pub fn pause(&mut self, request: K, process: ProcessIdentity, now: Instant) {
        self.prune(now);
        if process.start_time.is_none() {
            return;
        }
        self.pauses
            .retain(|pause| !(pause.request == request && pause.process.is_same_process(&process)));
        // A clock too close to its end to add five seconds to pauses nothing.
        if let Some(until) = now.checked_add(REFUSAL_PAUSE) {
            self.pauses.push(Pause { request, process, until, retried: false });
        }
    }

    /// Whether `request` from `process` falls in a pause, and which retry it is.
    pub fn check(
        &mut self,
        request: &K,
        process: &ProcessIdentity,
        now: Instant,
    ) -> Option<PausedRetry> {
        self.prune(now);
        let pause = self
            .pauses
            .iter_mut()
            .find(|pause| pause.request == *request && pause.process.is_same_process(process))?;
        let retry = if pause.retried { PausedRetry::Later } else { PausedRetry::First };
        pause.retried = true;
        Some(retry)
    }

    fn prune(&mut self, now: Instant) {
        self.pauses.retain(|pause| pause.until > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn process(pid: u32) -> ProcessIdentity {
        ProcessIdentity { pid, start_time: Some(pid as u64 * 10) }
    }

    #[test]
    fn a_refused_request_is_paused_for_the_same_process_until_the_pause_ends() {
        let now = Instant::now();
        let mut pauses = RefusalPauses::default();
        pauses.pause("unlock", process(10), now);

        let almost = now + REFUSAL_PAUSE - Duration::from_millis(1);
        assert_eq!(pauses.check(&"unlock", &process(10), now), Some(PausedRetry::First));
        assert_eq!(pauses.check(&"unlock", &process(10), almost), Some(PausedRetry::Later));
        assert_eq!(
            pauses.check(&"unlock", &process(10), now + REFUSAL_PAUSE),
            None,
            "(pause): expected over at {REFUSAL_PAUSE:?} | received: still paused"
        );
    }

    #[test]
    fn a_pause_holds_only_the_same_request_from_the_same_process() {
        let now = Instant::now();
        let mut pauses = RefusalPauses::default();
        pauses.pause("unlock", process(10), now);

        assert_eq!(pauses.check(&"sign", &process(10), now), None, "(other request)");
        assert_eq!(pauses.check(&"unlock", &process(11), now), None, "(other process)");
        let recycled = ProcessIdentity { pid: 10, start_time: Some(999) };
        assert_eq!(pauses.check(&"unlock", &recycled, now), None, "(recycled pid)");
    }

    #[test]
    fn a_process_whose_start_time_is_unknown_is_never_paused() {
        let now = Instant::now();
        let mut pauses = RefusalPauses::default();
        let unread = ProcessIdentity { pid: 10, start_time: None };
        pauses.pause("unlock", unread, now);
        assert_eq!(pauses.check(&"unlock", &unread, now), None);
    }

    #[test]
    fn a_second_refusal_starts_the_pause_again_and_reports_its_first_retry() {
        let now = Instant::now();
        let mut pauses = RefusalPauses::default();
        pauses.pause("unlock", process(10), now);
        assert_eq!(pauses.check(&"unlock", &process(10), now), Some(PausedRetry::First));

        let later = now + Duration::from_secs(4);
        pauses.pause("unlock", process(10), later);
        assert_eq!(pauses.check(&"unlock", &process(10), later), Some(PausedRetry::First));
        assert_eq!(
            pauses.check(&"unlock", &process(10), now + REFUSAL_PAUSE),
            Some(PausedRetry::Later),
            "(pause): expected counted from the second refusal | received: over"
        );
    }
}
