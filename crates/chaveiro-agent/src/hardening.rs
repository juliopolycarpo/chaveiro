// SPDX-License-Identifier: GPL-3.0-or-later

//! Start-up hardening of the daemon: its memory out of dumps and swap, and out of the reach
//! of the user's other programs.

use std::sync::OnceLock;

use chaveiro_platform::memory::{
    HardeningScope, LockedMemory, MeasureOutcome, harden_process as harden_this_process,
};

use crate::diagnostics;

/// Pins the pages under every secret buffer for the life of the process.
static LOCKED_MEMORY: LockedMemory = LockedMemory::new();

/// How the hardening went, kept for `chaveiro status`.
static REPORT: OnceLock<HardeningReport> = OnceLock::new();

/// Hardens this process and logs how each measure went.
///
/// Call it once, first thing, before any key is loaded: the measures cannot be undone and
/// only protect what is created after them. A measure that fails is logged and the daemon
/// goes on; running with most of the protection beats not running.
pub fn harden_process() {
    let hardening = harden_this_process(HardeningScope::Daemon);
    chaveiro_core::secret::set_memory_guard(&LOCKED_MEMORY);
    let report = REPORT.get_or_init(|| HardeningReport::of(&hardening.measures()));
    diagnostics::info(format_args!("hardening: {}", report.summary()));
    for failure in &report.failures {
        diagnostics::warning(format_args!("hardening: {failure}"));
    }
}

/// Names of the measures in effect. Empty when the process was not hardened.
#[must_use]
pub fn measures_in_effect() -> Vec<String> {
    REPORT
        .get()
        .map(|report| report.applied.iter().map(ToString::to_string).collect())
        .unwrap_or_default()
}

/// What is wrong with the protection right now, one line each: the measures that did not
/// apply, and secrets that could not be pinned.
#[must_use]
pub fn problems() -> Vec<String> {
    let mut problems = REPORT.get().map(|report| report.failures.clone()).unwrap_or_default();
    problems.extend(unpinned_secrets_problem(failed_memory_pins()));
    problems
}

/// How many pins of secret memory have failed since the daemon started.
#[must_use]
pub fn failed_memory_pins() -> u64 {
    LOCKED_MEMORY.failures()
}

fn unpinned_secrets_problem(failed_pins: u64) -> Option<String> {
    (failed_pins > 0).then(|| {
        format!(
            "(secret memory): expected every secret pinned in RAM | received: {failed_pins} that may reach swap"
        )
    })
}

/// The outcome of the hardening measures.
#[derive(Debug, PartialEq, Eq)]
struct HardeningReport {
    /// The measures in effect.
    applied: Vec<&'static str>,
    /// One line per measure that failed.
    failures: Vec<String>,
}

impl HardeningReport {
    fn of(measures: &[(&'static str, &MeasureOutcome)]) -> Self {
        let mut applied = Vec::new();
        let mut failures = Vec::new();
        for (name, outcome) in measures {
            match outcome {
                MeasureOutcome::Applied => applied.push(*name),
                // Measures of another system, or of another scope, are not news.
                MeasureOutcome::Unsupported | MeasureOutcome::NotRequested => {}
                MeasureOutcome::Failed(error) => {
                    failures.push(format!("({name}): expected it to apply | received: {error}"))
                }
            }
        }
        Self { applied, failures }
    }

    /// One line naming the measures in effect.
    fn summary(&self) -> String {
        if self.applied.is_empty() {
            "no measure is in effect".to_owned()
        } else {
            format!("{} in effect", self.applied.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn report_names_what_is_in_effect_and_each_failure() {
        let failed = MeasureOutcome::Failed(io::Error::from(io::ErrorKind::PermissionDenied));
        let measures = [
            ("not_dumpable", &MeasureOutcome::Applied),
            ("core_size_zeroed", &MeasureOutcome::Applied),
            ("working_set_raised", &MeasureOutcome::Unsupported),
            ("default_access_restricted", &MeasureOutcome::NotRequested),
            ("thread_access_restricted", &failed),
        ];

        let report = HardeningReport::of(&measures);

        assert_eq!(report.applied, ["not_dumpable", "core_size_zeroed"]);
        assert_eq!(report.summary(), "not_dumpable, core_size_zeroed in effect");
        assert_eq!(
            report.failures,
            ["(thread_access_restricted): expected it to apply | received: permission denied"]
        );
    }

    #[test]
    fn report_says_so_when_nothing_is_in_effect() {
        let report = HardeningReport::of(&[("not_dumpable", &MeasureOutcome::Unsupported)]);

        assert_eq!(report.summary(), "no measure is in effect");
        assert_eq!(report.failures, [] as [String; 0]);
    }

    #[test]
    fn an_unhardened_process_reports_no_measure_and_no_problem() {
        // `harden_process` is not called in tests: its measures cannot be undone and would
        // outlive the test. So nothing is registered and no pin has been tried.
        assert_eq!(failed_memory_pins(), 0);
        assert_eq!(measures_in_effect(), [] as [String; 0]);
        assert_eq!(problems(), [] as [String; 0]);
    }

    #[test]
    fn secrets_that_were_not_pinned_are_a_problem() {
        assert_eq!(unpinned_secrets_problem(0), None);
        assert_eq!(
            unpinned_secrets_problem(3).as_deref(),
            Some(
                "(secret memory): expected every secret pinned in RAM | received: 3 that may reach swap"
            )
        );
    }
}
