// SPDX-License-Identifier: GPL-3.0-or-later

//! The ssh-agent listener.

use std::io::{self, Write};
use std::sync::Arc;

use chaveiro_platform::ipc::{Listener, Stream};
use chaveiro_ssh::agent::{Agent, Requester};
use chaveiro_ssh::origin::Transport;
use chaveiro_ssh_parse::read_frame;

use crate::acceptor::accept_each;
use crate::requester::requester_of;

/// Connections served at once. `ssh -A` holds one per forwarded session, so the limit is
/// generous.
const MAX_CONNECTIONS: usize = 128;

/// Accepts connections on `listener` until it fails for good, serving each on its own
/// thread. `transport` is how every connection of this listener is classified.
pub fn serve(listener: &Listener, transport: Transport, agent: &Arc<Agent>) -> io::Error {
    let agent = Arc::clone(agent);
    accept_each(listener, "agent-connection", MAX_CONNECTIONS, move |stream| {
        serve_connection(stream, transport, &agent);
    })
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
