// SPDX-License-Identifier: MIT OR Apache-2.0

//! Helpers shared by the backend tests: a recording callback and timed waits.

use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use crate::SessionEvent;
use crate::delivery::Delivery;

/// How long a test waits for an event or a join before it fails.
pub(crate) const PATIENCE: Duration = Duration::from_secs(5);

/// A delivery whose callback forwards every event to the returned receiver.
pub(crate) fn record_events() -> (Arc<Delivery>, mpsc::Receiver<SessionEvent>) {
    let (sender, events) = mpsc::channel();
    let delivery = Delivery::new(move |event| {
        let _ = sender.send(event);
    });
    (delivery, events)
}

/// Waits for exactly these events, in this order.
pub(crate) fn expect_events(events: &mpsc::Receiver<SessionEvent>, expected: &[SessionEvent]) {
    let received: Vec<SessionEvent> =
        expected.iter().map_while(|_| events.recv_timeout(PATIENCE).ok()).collect();
    assert_eq!(received, expected, "(callback): expected these events in order");
}

/// Asserts that nothing else has been delivered.
pub(crate) fn expect_no_more_events(events: &mpsc::Receiver<SessionEvent>) {
    let extra: Vec<SessionEvent> = events.try_iter().collect();
    assert_eq!(extra, [], "(callback): expected no further events");
}

/// Drops `monitor` on another thread and fails if that takes longer than [`PATIENCE`].
pub(crate) fn drop_promptly(monitor: impl Send + 'static) {
    let (done, finished) = mpsc::channel();
    thread::spawn(move || {
        drop(monitor);
        let _ = done.send(());
    });
    assert!(
        finished.recv_timeout(PATIENCE).is_ok(),
        "(Drop): expected the monitor threads to join within {PATIENCE:?} | received: timeout"
    );
}
