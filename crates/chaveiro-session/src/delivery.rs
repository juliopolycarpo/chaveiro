// SPDX-License-Identifier: MIT OR Apache-2.0

//! The callback, shared by every source of events, behind a filter that drops repeats.

// Without a backend nothing delivers; the code still has to compile there.
#![cfg_attr(not(any(target_os = "linux", target_os = "macos", windows)), allow(dead_code))]

use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Mutex, PoisonError};

use crate::SessionEvent;

type Callback = Box<dyn Fn(SessionEvent) + Send>;

/// Hands events to the user's callback one at a time, in arrival order, without repeats.
pub(crate) struct Delivery {
    state: Mutex<DeliveryState>,
}

struct DeliveryState {
    filter: TransitionFilter,
    on_event: Callback,
}

impl Delivery {
    pub(crate) fn new(on_event: impl Fn(SessionEvent) + Send + 'static) -> Arc<Delivery> {
        Arc::new(Delivery {
            state: Mutex::new(DeliveryState {
                filter: TransitionFilter::default(),
                on_event: Box::new(on_event),
            }),
        })
    }

    /// Lets every [`SessionEvent::Suspending`] through, repeats included. macOS may send
    /// `kIOMessageSystemWillSleep` twice without a wake in between (an aborted sleep, a
    /// dark wake), and each one must relock; an extra relock costs nothing.
    #[cfg(any(test, target_os = "macos"))]
    pub(crate) fn admit_repeated_suspending(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.filter.repeat_suspending = true;
    }

    /// Runs the callback for `event` unless it repeats the current state. Returns once the
    /// callback has returned, which the Windows `WM_ENDSESSION` handler relies on.
    pub(crate) fn deliver(&self, event: SessionEvent) {
        // The lock is only poisoned by a panic outside the callback, which cannot leave the
        // filter half-updated, so carrying on is sound.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.filter.admit(event) {
            return;
        }
        // A panic must neither unwind into a window procedure nor end a reader thread, which
        // would silently stop the events. The panic hook has already reported it.
        let _ = panic::catch_unwind(AssertUnwindSafe(|| (state.on_event)(event)));
    }

    /// Runs the callback for `event` even when it repeats the current state, and records
    /// the state as [`Delivery::deliver`] would. For a source that reports each transition
    /// once and whose opposite transition may never be seen.
    #[cfg(any(test, target_os = "macos"))]
    pub(crate) fn deliver_admitting_repeat(&self, event: SessionEvent) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.filter.admit(event);
        state.filter.last_admitted = Some(event);
        let _ = panic::catch_unwind(AssertUnwindSafe(|| (state.on_event)(event)));
    }
}

/// Tracks the lock and power state reported so far, to drop a second report of the same
/// transition from another source.
#[derive(Debug, Default)]
struct TransitionFilter {
    locked: Option<bool>,
    suspended: Option<bool>,
    last_admitted: Option<SessionEvent>,
    /// Admit a `Suspending` that repeats the current state too.
    repeat_suspending: bool,
}

impl TransitionFilter {
    fn admit(&mut self, event: SessionEvent) -> bool {
        let admitted = match event {
            SessionEvent::Locked => self.locked.replace(true) != Some(true),
            SessionEvent::Unlocked => self.locked.replace(false) != Some(false),
            SessionEvent::Suspending => {
                self.suspended.replace(true) != Some(true) || self.repeat_suspending
            }
            SessionEvent::Resumed => self.suspended.replace(false) != Some(false),
            // A cancelled shutdown can be followed by a real one, so only back-to-back
            // reports collapse.
            SessionEvent::Ending => self.last_admitted != Some(SessionEvent::Ending),
        };
        if admitted {
            self.last_admitted = Some(event);
        }
        admitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SessionEvent::{Ending, Locked, Resumed, Suspending, Unlocked};
    use std::sync::mpsc;

    fn admitted(events: &[SessionEvent]) -> Vec<SessionEvent> {
        let mut filter = TransitionFilter::default();
        events.iter().copied().filter(|&event| filter.admit(event)).collect()
    }

    #[test]
    fn repeated_lock_state_is_dropped() {
        assert_eq!(
            admitted(&[Locked, Locked, Unlocked, Unlocked, Locked]),
            [Locked, Unlocked, Locked]
        );
    }

    #[test]
    fn lock_state_survives_power_events_in_between() {
        // logind's LockedHint can arrive after the resume that followed the Lock signal.
        assert_eq!(admitted(&[Locked, Suspending, Resumed, Locked]), [Locked, Suspending, Resumed]);
    }

    #[test]
    fn repeated_power_state_is_dropped() {
        // Windows sends PBT_APMRESUMEAUTOMATIC and then PBT_APMRESUMESUSPEND for one resume.
        assert_eq!(
            admitted(&[Suspending, Suspending, Resumed, Resumed, Suspending]),
            [Suspending, Resumed, Suspending]
        );
    }

    #[test]
    fn repeated_suspending_is_admitted_when_asked_and_the_rest_still_filters() {
        let (sender, receiver) = mpsc::channel();
        let delivery = Delivery::new(move |event| sender.send(event).unwrap());
        delivery.admit_repeated_suspending();
        for event in [Suspending, Suspending, Resumed, Resumed, Locked, Locked] {
            delivery.deliver(event);
        }
        assert_eq!(
            receiver.try_iter().collect::<Vec<_>>(),
            [Suspending, Suspending, Resumed, Locked],
            "(admit_repeated_suspending): expected both Suspending, other repeats dropped"
        );
    }

    #[test]
    fn an_admitted_repeat_is_delivered_and_still_moves_the_filter() {
        let (sender, receiver) = mpsc::channel();
        let delivery = Delivery::new(move |event| sender.send(event).unwrap());
        delivery.deliver(Locked);
        delivery.deliver_admitting_repeat(Locked);
        // The forced lock left the state locked, so a normal repeat is still dropped,
        // and the unlock after it goes through.
        delivery.deliver(Locked);
        delivery.deliver(Unlocked);
        assert_eq!(
            receiver.try_iter().collect::<Vec<_>>(),
            [Locked, Locked, Unlocked],
            "(deliver_admitting_repeat): expected the forced Locked, the plain repeat dropped"
        );
    }

    #[test]
    fn first_report_of_either_state_is_admitted() {
        assert_eq!(admitted(&[Unlocked]), [Unlocked]);
        assert_eq!(admitted(&[Resumed]), [Resumed]);
    }

    #[test]
    fn only_back_to_back_endings_collapse() {
        assert_eq!(admitted(&[Ending, Ending, Locked, Ending]), [Ending, Locked, Ending]);
    }

    #[test]
    fn delivery_filters_and_survives_a_panicking_callback() {
        let (sender, receiver) = mpsc::channel();
        let delivery = Delivery::new(move |event| {
            sender.send(event).unwrap();
            if event == Suspending {
                panic!("callback panics on purpose");
            }
        });
        for event in [Locked, Locked, Suspending, Resumed] {
            delivery.deliver(event);
        }
        assert_eq!(receiver.try_iter().collect::<Vec<_>>(), [Locked, Suspending, Resumed]);
    }
}
