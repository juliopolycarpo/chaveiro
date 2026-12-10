// SPDX-License-Identifier: MIT OR Apache-2.0

//! Platforms without a backend. Every call fails with `Unsupported`, so no [`crate::Peer`] can
//! exist and the pin type has no values.

use std::io;

use crate::{PinStrength, ProcessInfo};

#[derive(Debug)]
pub(crate) enum Pin {}

pub(crate) fn pin_strength(pin: &Pin) -> PinStrength {
    match *pin {}
}

#[cfg(unix)]
pub(crate) fn peer_of_unix_stream(
    _stream: &std::os::unix::net::UnixStream,
) -> io::Result<crate::Peer> {
    Err(unsupported())
}

pub(crate) fn is_alive(pin: &Pin, _process_id: u32) -> bool {
    match *pin {}
}

pub(crate) fn describe_pinned(pin: &Pin, _process_id: u32) -> io::Result<ProcessInfo> {
    match *pin {}
}

pub(crate) fn describe(_process_id: u32) -> io::Result<ProcessInfo> {
    Err(unsupported())
}

pub(crate) fn working_directory(
    _process_id: u32,
    _start_time: u64,
) -> io::Result<std::path::PathBuf> {
    Err(unsupported())
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "(platform): expected Linux, macOS or Windows | received: {}",
            std::env::consts::OS
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_entry_point_is_unsupported() {
        let error = ProcessInfo::of(std::process::id()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let error = working_directory(std::process::id(), 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        #[cfg(unix)]
        {
            let (server_end, _client_end) = std::os::unix::net::UnixStream::pair().unwrap();
            let error = crate::Peer::of_unix_stream(&server_end).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        }
    }
}
