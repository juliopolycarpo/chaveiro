// SPDX-License-Identifier: MIT OR Apache-2.0

//! Platforms without a backend. Starting fails with `Unsupported`, so no monitor exists and
//! the type has no values.

use std::io;
use std::sync::Arc;

use crate::delivery::Delivery;

pub(crate) enum Monitor {}

impl Monitor {
    pub(crate) fn start(_delivery: Arc<Delivery>) -> io::Result<Monitor> {
        Err(io::Error::new(io::ErrorKind::Unsupported, unsupported_message()))
    }
}

/// What the error says. macOS gets its own text: it is the one system here with a backend
/// planned (`com.apple.screenIsLocked` and the workspace sleep notifications).
fn unsupported_message() -> String {
    if cfg!(target_os = "macos") {
        "(session events): not supported on macOS yet | received: no screen lock or sleep \
         monitor is implemented"
            .to_owned()
    } else {
        format!("(platform): expected Linux or Windows | received: {}", std::env::consts::OS)
    }
}

#[cfg(test)]
mod tests {
    use crate::SessionMonitor;
    use std::io;

    #[test]
    fn start_is_unsupported() {
        let error = SessionMonitor::start(|_| {}).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "received: {error}");
    }

    #[test]
    fn the_message_names_the_feature_on_macos_and_the_system_elsewhere() {
        let message = super::unsupported_message();
        let expected = if cfg!(target_os = "macos") {
            "(session events): not supported on macOS yet"
        } else {
            "(platform): expected Linux or Windows"
        };
        assert!(message.starts_with(expected), "expected {expected:?} | received: {message}");
    }
}
