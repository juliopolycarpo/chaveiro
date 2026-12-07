// SPDX-License-Identifier: GPL-3.0-or-later

//! The accept loop both listeners share: one thread per connection, blocking I/O.
//!
//! The daemon serves a handful of connections at a time, most of them a single request
//! long, so threads cost less here than an event loop would in code and dependencies.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use chaveiro_platform::ipc::{Listener, Stream};

use crate::diagnostics;

/// Counts a connection for as long as it lives.
struct ConnectionSlot(Arc<AtomicUsize>);

impl ConnectionSlot {
    /// Takes a slot unless `limit` are taken.
    fn take(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let taken = active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < limit).then_some(count + 1)
            })
            .is_ok();
        taken.then(|| Self(Arc::clone(active)))
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Accepts connections on `listener` until it fails for good, running `serve_connection`
/// for each on a thread named `thread_name`, at most `limit` at a time. A connection over
/// the limit is closed at once, so a runaway client cannot exhaust threads.
pub(crate) fn accept_each(
    listener: &Listener,
    thread_name: &'static str,
    limit: usize,
    serve_connection: impl Fn(Stream) + Send + Sync + 'static,
) -> io::Error {
    let active = Arc::new(AtomicUsize::new(0));
    let serve_connection = Arc::new(serve_connection);
    loop {
        let stream = match listener.accept() {
            Ok(stream) => stream,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            // The listener is gone; nothing more will arrive.
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return error,
            Err(error) => {
                diagnostics::warning(format_args!(
                    "({thread_name}): a connection was not accepted: {error}"
                ));
                continue;
            }
        };
        let Some(slot) = ConnectionSlot::take(&active, limit) else {
            // Dropping the stream closes it; the client sees a failure and moves on.
            diagnostics::warning(format_args!(
                "({thread_name}): connection refused: {limit} are already open"
            ));
            continue;
        };
        let serve_connection = Arc::clone(&serve_connection);
        let spawned = thread::Builder::new().name(thread_name.to_owned()).spawn(move || {
            let _slot = slot;
            serve_connection(stream);
        });
        if let Err(error) = spawned {
            diagnostics::warning(format_args!(
                "({thread_name}): no thread for a connection: {error}"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_slots_are_limited_and_returned() {
        let active = Arc::new(AtomicUsize::new(0));
        let slots: Vec<ConnectionSlot> =
            (0..3).map(|_| ConnectionSlot::take(&active, 3).unwrap()).collect();
        assert!(ConnectionSlot::take(&active, 3).is_none());
        drop(slots);
        assert_eq!(active.load(Ordering::Acquire), 0);
        assert!(ConnectionSlot::take(&active, 3).is_some());
    }
}
