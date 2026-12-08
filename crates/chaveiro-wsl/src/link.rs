// SPDX-License-Identifier: GPL-3.0-or-later

//! The link between the listener and the relay: many client connections over one pair of
//! pipes, the relay's standard input and output.
//!
//! Each message is a connection id (`u32`), a kind (`u8`) and a length-prefixed payload,
//! integers big-endian:
//!
//! | Kind | Direction | Payload |
//! | --- | --- | --- |
//! | open | listener to relay | the hello for the agent, or nothing |
//! | data | both | one ssh-agent frame body: a request, or its reply |
//! | close | both | nothing from the listener; a reason from the relay, for the log |
//!
//! Every length is bounded by the ssh-agent frame limit. A message that breaks these rules
//! is an error that ends the link; nothing here panics on what the other side sends.

use std::fmt;
use std::io::{self, Read, Write};

use chaveiro_ssh_parse::MAX_FRAME_LENGTH;

/// Bytes before the payload: id, kind, length.
const HEADER_LENGTH: usize = 9;

/// What a message does to its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A client connected; the relay opens a connection to the agent.
    Open,
    /// One ssh-agent frame body.
    Data,
    /// The connection is over.
    Close,
}

impl Kind {
    const fn code(self) -> u8 {
        match self {
            Self::Open => 1,
            Self::Data => 2,
            Self::Close => 3,
        }
    }

    fn from_code(code: u8) -> io::Result<Self> {
        match code {
            1 => Ok(Self::Open),
            2 => Ok(Self::Data),
            3 => Ok(Self::Close),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "(relay link): expected a message kind of open | data | close | received: {code}"
                ),
            )),
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open => "open",
            Self::Data => "data",
            Self::Close => "close",
        })
    }
}

/// One message of the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The client connection it belongs to.
    pub connection: u32,
    /// What it does.
    pub kind: Kind,
    /// Its payload.
    pub payload: Vec<u8>,
}

/// Writes one message and flushes it, so the other side never waits on a buffer.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a payload the other side would refuse, and any error
/// of `output`.
pub fn write_message(
    output: &mut impl Write,
    connection: u32,
    kind: Kind,
    payload: &[u8],
) -> io::Result<()> {
    let length = checked_length(kind, payload.len())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let mut message = Vec::with_capacity(HEADER_LENGTH + payload.len());
    message.extend_from_slice(&connection.to_be_bytes());
    message.push(kind.code());
    message.extend_from_slice(&length.to_be_bytes());
    message.extend_from_slice(payload);
    output.write_all(&message)?;
    output.flush()
}

/// Reads one message. `None` when the link ends cleanly, between two messages.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidData`] for an unknown kind or a length out of bounds,
/// [`io::ErrorKind::UnexpectedEof`] for a link cut inside a message, and any error of
/// `input`.
pub fn read_message(input: &mut impl Read) -> io::Result<Option<Message>> {
    let mut header = [0_u8; HEADER_LENGTH];
    let mut filled = 0;
    while filled < HEADER_LENGTH {
        let read = input.read(header.get_mut(filled..).unwrap_or_default())?;
        if read == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "(relay link): expected a {HEADER_LENGTH}-byte message header | received: {filled} bytes then end of stream"
                ),
            ));
        }
        filled += read;
    }
    let [i0, i1, i2, i3, code, l0, l1, l2, l3] = header;
    let connection = u32::from_be_bytes([i0, i1, i2, i3]);
    let kind = Kind::from_code(code)?;
    let length = checked_length(kind, u32::from_be_bytes([l0, l1, l2, l3]) as usize)?;
    let mut payload = vec![0_u8; length as usize];
    input.read_exact(&mut payload)?;
    Ok(Some(Message { connection, kind, payload }))
}

/// The length of a payload of `kind`, if the link allows it.
fn checked_length(kind: Kind, length: usize) -> io::Result<u32> {
    let shortest = if kind == Kind::Data { 1 } else { 0 };
    u32::try_from(length).ok().filter(|_| (shortest..=MAX_FRAME_LENGTH).contains(&length)).ok_or_else(
        || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "(relay link {kind} payload): expected a length in {shortest}..={MAX_FRAME_LENGTH} | received: {length}"
                ),
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records what was written and how often it was flushed.
    #[derive(Default)]
    struct FlushCountingWriter {
        written: Vec<u8>,
        flushes: usize,
    }

    impl Write for FlushCountingWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    fn encoded(connection: u32, kind: Kind, payload: &[u8]) -> Vec<u8> {
        let mut output = FlushCountingWriter::default();
        write_message(&mut output, connection, kind, payload).unwrap();
        output.written
    }

    #[test]
    fn every_kind_survives_the_round_trip_and_each_message_is_flushed() {
        let mut output = FlushCountingWriter::default();
        let messages = [
            Message { connection: 1, kind: Kind::Open, payload: br#"{"version":1}"#.to_vec() },
            Message { connection: 1, kind: Kind::Data, payload: vec![11] },
            Message { connection: u32::MAX, kind: Kind::Close, payload: Vec::new() },
        ];
        for message in &messages {
            write_message(&mut output, message.connection, message.kind, &message.payload).unwrap();
        }
        assert_eq!(output.flushes, 3);

        let mut input = output.written.as_slice();
        for message in messages {
            assert_eq!(read_message(&mut input).unwrap(), Some(message));
        }
        assert_eq!(read_message(&mut input).unwrap(), None, "(link): expected a clean end");
    }

    #[test]
    fn the_header_is_id_kind_and_length_big_endian() {
        assert_eq!(encoded(0x0102_0304, Kind::Data, &[11]), [1, 2, 3, 4, 2, 0, 0, 0, 1, 11]);
    }

    #[test]
    fn an_unknown_kind_is_refused_by_number() {
        let error = read_message(&mut [0_u8, 0, 0, 1, 9, 0, 0, 0, 0].as_slice()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "(relay link): expected a message kind of open | data | close | received: 9"
        );
    }

    #[test]
    fn a_length_out_of_bounds_is_refused_before_anything_is_allocated() {
        let too_long = u32::try_from(MAX_FRAME_LENGTH + 1).unwrap().to_be_bytes();
        let mut header = vec![0, 0, 0, 1, 2];
        header.extend_from_slice(&too_long);
        let error = read_message(&mut header.as_slice()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "(relay link data payload): expected a length in 1..=262144 | received: 262145"
        );

        let empty_data = [0_u8, 0, 0, 1, 2, 0, 0, 0, 0];
        let error = read_message(&mut empty_data.as_slice()).unwrap_err();
        assert!(error.to_string().contains("expected a length in 1..="), "received: {error}");
    }

    #[test]
    fn a_link_cut_inside_a_message_is_an_unexpected_end() {
        for cut in [&[0_u8, 0, 0][..], &[0, 0, 0, 1, 2, 0, 0, 0, 3, 11]] {
            let error = read_message(&mut &cut[..]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "(cut {cut:?}): {error}");
        }
    }

    #[test]
    fn a_payload_the_other_side_would_refuse_is_not_written() {
        let mut output = FlushCountingWriter::default();
        let error = write_message(&mut output, 1, Kind::Data, &[]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let oversized = vec![0_u8; MAX_FRAME_LENGTH + 1];
        assert!(write_message(&mut output, 1, Kind::Open, &oversized).is_err());
        assert!(output.written.is_empty());
    }

    #[test]
    fn kinds_read_as_their_names() {
        let names: Vec<String> =
            [Kind::Open, Kind::Data, Kind::Close].iter().map(ToString::to_string).collect();
        assert_eq!(names, ["open", "data", "close"]);
    }
}
