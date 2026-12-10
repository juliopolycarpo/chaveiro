// SPDX-License-Identifier: GPL-3.0-or-later

//! Opt-in timing of the dialog's startup, to see where the time before the window goes.
//!
//! Set [`ENV_VAR`] to `1` and the dialog writes one line to standard error once its first
//! frame is due: each phase and the milliseconds since the previous one. Any other value,
//! or none, records nothing. Standard error carries no answer, so the daemon's exchange
//! with the dialog is the same either way.

use std::io::Write;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The variable that turns the timings on.
pub const ENV_VAR: &str = "CHAVEIRO_PROMPT_TIMINGS";

/// Startup phases, in the order they were marked.
#[derive(Debug, Clone)]
pub struct Timings {
    /// When the process started, as far as the system says, before `main` ran.
    process_start: Option<Instant>,
    /// When `main` started.
    started: Instant,
    phases: Vec<(&'static str, Instant)>,
}

impl Timings {
    /// Timings that record, when `value` (the variable's value) is exactly `1`. `started`
    /// is the moment `main` began.
    #[must_use]
    pub fn from_env_value(value: Option<&str>, started: Instant) -> Option<Self> {
        (value == Some("1")).then(|| Self { process_start: None, started, phases: Vec::new() })
    }

    /// Sets how long the process had existed when `main` began, when the system says.
    pub fn set_process_age(&mut self, age: Option<Duration>) {
        self.process_start = age.and_then(|age| self.started.checked_sub(age));
    }

    /// Records that `phase` ended at `now`.
    pub fn mark(&mut self, phase: &'static str, now: Instant) {
        self.phases.push((phase, now));
    }

    /// One line: the time from the process start to `main` when known, then each phase with
    /// the time since the one before, then the total since the process started (or since
    /// `main`).
    #[must_use]
    pub fn report(&self) -> String {
        let span = |name: &str, from: Instant, to: Instant| {
            format!("{name} {:.1} ms", to.saturating_duration_since(from).as_secs_f64() * 1000.0)
        };
        let mut parts = Vec::new();
        if let Some(process_start) = self.process_start {
            parts.push(span("main", process_start, self.started));
        }
        let mut previous = self.started;
        for &(phase, at) in &self.phases {
            parts.push(span(phase, previous, at));
            previous = at;
        }
        parts.push(span("total", self.process_start.unwrap_or(self.started), previous));
        format!("chaveiro-prompt timings: {}", parts.join(", "))
    }

    /// Writes [`Timings::report`] as one line to `out`. A failed write is ignored: the
    /// dialog shares the agent's standard error, which may be closed, and timings must
    /// never end a dialog.
    pub fn write_report(&self, out: &mut impl Write) {
        let _ = writeln!(out, "{}", self.report());
    }
}

/// How long ago a process created at `created`, a Windows `FILETIME` (100 ns units since
/// 1601), started, as of `now`. `None` when `created` lies after `now`.
#[must_use]
pub fn age_of_filetime(created: u64, now: SystemTime) -> Option<Duration> {
    /// Seconds from 1601-01-01 to 1970-01-01.
    const EPOCH_GAP_SECONDS: u64 = 11_644_473_600;
    let since_unix = now.duration_since(UNIX_EPOCH).ok()?;
    let now_ticks = (since_unix.as_secs() + EPOCH_GAP_SECONDS)
        .checked_mul(10_000_000)?
        .checked_add(u64::from(since_unix.subsec_nanos() / 100))?;
    let ticks = now_ticks.checked_sub(created)?;
    Some(Duration::from_nanos(ticks.checked_mul(100)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_age_counts_from_1601() {
        let now = UNIX_EPOCH + Duration::from_millis(1500);
        // The Unix epoch as a FILETIME.
        let unix_epoch = 116_444_736_000_000_000;
        assert_eq!(
            age_of_filetime(unix_epoch, now),
            Some(Duration::from_millis(1500)),
            "(created at the Unix epoch, now 1.5 s later): expected an age of 1.5 s"
        );
        assert_eq!(
            age_of_filetime(unix_epoch + 20_000_000, now),
            None,
            "(created 2 s after now): expected no age"
        );
    }

    /// A standard error that is closed: every write fails.
    struct ClosedStderr;

    impl Write for ClosedStderr {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }

    #[test]
    fn report_is_written_as_one_line_and_a_closed_stream_is_ignored() {
        let start = Instant::now();
        let mut timings = Timings::from_env_value(Some("1"), start).unwrap();
        timings.mark("show", start + Duration::from_millis(3));

        let mut written = Vec::new();
        timings.write_report(&mut written);
        assert_eq!(
            String::from_utf8(written).unwrap(),
            format!("{}\n", timings.report()),
            "(written report): expected the report and one newline"
        );
        // Must return, not panic.
        timings.write_report(&mut ClosedStderr);
    }

    #[test]
    fn only_the_value_one_turns_the_timings_on() {
        let now = Instant::now();
        for value in [None, Some(""), Some("0"), Some("true"), Some("yes")] {
            assert!(
                Timings::from_env_value(value, now).is_none(),
                "({ENV_VAR}={value:?}): expected timings off | received: on"
            );
        }
        assert!(
            Timings::from_env_value(Some("1"), now).is_some(),
            "({ENV_VAR}=1): expected timings on | received: off"
        );
    }

    #[test]
    fn report_names_each_phase_with_the_time_since_the_one_before() {
        let start = Instant::now() + Duration::from_secs(1);
        let mut timings = Timings::from_env_value(Some("1"), start).unwrap();
        timings.set_process_age(Some(Duration::from_millis(20)));
        timings.mark("backend", start + Duration::from_millis(5));
        timings.mark("window", start + Duration::from_millis(35));

        let report = timings.report();
        assert_eq!(
            report,
            "chaveiro-prompt timings: main 20.0 ms, backend 5.0 ms, window 30.0 ms, total 55.0 ms",
            "(report): expected main, then each phase's own time, then the total | received: {report}"
        );
    }

    #[test]
    fn report_without_a_process_start_counts_from_main() {
        let start = Instant::now();
        let mut timings = Timings::from_env_value(Some("1"), start).unwrap();
        timings.mark("show", start + Duration::from_millis(12));

        let report = timings.report();
        assert_eq!(
            report, "chaveiro-prompt timings: show 12.0 ms, total 12.0 ms",
            "(report): expected no main entry and a total from main | received: {report}"
        );
    }
}
