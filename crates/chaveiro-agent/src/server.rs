// SPDX-License-Identifier: GPL-3.0-or-later

//! The ssh-agent listener: one thread per connection, blocking I/O.
//!
//! An agent serves a handful of connections at a time, most of them a single request
//! long, so threads cost less here than an event loop would in code and dependencies.

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use chaveiro_platform::ipc::{Listener, Stream};
use chaveiro_ssh::agent::{Agent, Requester};
use chaveiro_ssh::origin::Transport;
use chaveiro_ssh_parse::read_frame;

use crate::diagnostics;
use crate::requester::requester_of;

/// Connections served at once. `ssh -A` holds one per forwarded session, so the limit is
/// generous; it exists so a runaway client cannot exhaust threads.
const MAX_CONNECTIONS: usize = 128;

/// Counts a connection for as long as it lives.
struct ConnectionSlot(Arc<AtomicUsize>);

impl ConnectionSlot {
    fn take(active: &Arc<AtomicUsize>) -> Option<Self> {
        let taken = active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_CONNECTIONS).then_some(count + 1)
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

/// Accepts connections on `listener` until it fails for good, serving each on its own
/// thread. `transport` is how every connection of this listener is classified.
pub fn serve(listener: &Listener, transport: Transport, agent: &Arc<Agent>) -> io::Error {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let stream = match listener.accept() {
            Ok(stream) => stream,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            // The listener is gone; nothing more will arrive.
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return error,
            Err(error) => {
                diagnostics::warning(format_args!("a connection was not accepted: {error}"));
                continue;
            }
        };
        let Some(slot) = ConnectionSlot::take(&active) else {
            // Dropping the stream closes it; the client sees its agent fail and moves on.
            diagnostics::warning(format_args!(
                "connection refused: {MAX_CONNECTIONS} are already open"
            ));
            continue;
        };
        let agent = Arc::clone(agent);
        let spawned = thread::Builder::new().name("agent-connection".to_owned()).spawn(move || {
            let _slot = slot;
            serve_connection(stream, transport, &agent);
        });
        if let Err(error) = spawned {
            diagnostics::warning(format_args!("no thread for a connection: {error}"));
        }
    }
}

/// Serves one client until it disconnects or sends something that is not a frame.
fn serve_connection(mut stream: Stream, transport: Transport, agent: &Agent) {
    // Identify the peer before anything else: the record is taken at connect time.
    let requester = stream.peer().map_or_else(|_| Requester::default(), |peer| requester_of(&peer));
    let mut connection = agent.connect(transport, requester);
    let mut body = Vec::new();
    let mut reply = Vec::new();
    while matches!(read_frame(&mut stream, &mut body), Ok(true)) {
        reply.clear();
        connection.handle(&mut body, &mut reply, &|| stream.peer_has_hung_up());
        if stream.write_all(&reply).is_err() {
            break;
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
            (0..MAX_CONNECTIONS).map(|_| ConnectionSlot::take(&active).unwrap()).collect();
        assert!(ConnectionSlot::take(&active).is_none());
        drop(slots);
        assert_eq!(active.load(Ordering::Acquire), 0);
        assert!(ConnectionSlot::take(&active).is_some());
    }
}
