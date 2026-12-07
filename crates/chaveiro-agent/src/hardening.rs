// SPDX-License-Identifier: GPL-3.0-or-later

//! Start-up hardening of the daemon: its memory out of dumps and swap, and out of the reach
//! of the user's other programs.

use chaveiro_platform::memory::{
    HardeningScope, LockedMemory, MeasureOutcome, harden_process as harden_this_process,
};

use crate::diagnostics;

/// Pins the pages under every secret buffer for the life of the process.
static LOCKED_MEMORY: LockedMemory = LockedMemory::new();

/// Hardens this process and logs how each measure went.
///
/// Call it once, first thing, before any key is loaded: the measures cannot be undone and
/// only protect what is created after them. A measure that fails is logged and the daemon
/// goes on; running with most of the protection beats not running.
pub fn harden_process() {
    let hardening = harden_this_process(HardeningScope::Daemon);
    chaveiro_core::secret::set_memory_guard(&LOCKED_MEMORY);
    let report = HardeningReport::of(&hardening.measures());
    diagnostics::info(format_args!("hardening: {}", report.summary));
    for failure in &report.failures {
        diagnostics::warning(format_args!("hardening: {failure}"));
    }
}

/// How many pins of secret memory have failed since the daemon started.
#[must_use]
pub fn failed_memory_pins() -> u64 {
    LOCKED_MEMORY.failures()
}

/// What to log about the outcome of the hardening measures.
#[derive(Debug, PartialEq, Eq)]
struct HardeningReport {
    /// One line naming the measures in effect.
    summary: String,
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
        let summary = if applied.is_empty() {
            "no measure is in effect".to_owned()
        } else {
            format!("{} in effect", applied.join(", "))
        };
        Self { summary, failures }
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

        assert_eq!(report.summary, "not_dumpable, core_size_zeroed in effect");
        assert_eq!(
            report.failures,
            ["(thread_access_restricted): expected it to apply | received: permission denied"]
        );
    }

    #[test]
    fn report_says_so_when_nothing_is_in_effect() {
        let report = HardeningReport::of(&[("not_dumpable", &MeasureOutcome::Unsupported)]);

        assert_eq!(report.summary, "no measure is in effect");
        assert_eq!(report.failures, [] as [String; 0]);
    }

    #[test]
    fn no_pin_has_failed_before_any_secret_exists() {
        // The guard is registered only by `harden_process`, which tests do not call: its
        // measures cannot be undone and would outlive the test.
        assert_eq!(failed_memory_pins(), 0);
    }
}
