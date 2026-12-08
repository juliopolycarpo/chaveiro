// SPDX-License-Identifier: GPL-3.0-or-later

//! The hello: who a connection on the agent's WSL pipe speaks for.
//!
//! On the WSL pipe the process the daemon sees is the relay, a Windows program that carries
//! requests for every client inside WSL. The listener inside WSL knows the real client from
//! its socket and describes it in a hello, sent as the first frame of the connection: a
//! JSON object, so its first byte is `{`, which no ssh-agent request starts with.
//!
//! Whoever connects to the pipe writes the hello, so the daemon treats it as a claim. It is
//! shown in the dialog and the audit log and feeds burst grants, and never grants access by
//! itself. [`Hello::decode`] bounds every length and count and strips the characters that
//! could disguise what the dialog shows.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The version this build writes and accepts.
pub const HELLO_VERSION: u32 = 1;

/// The longest hello accepted, in bytes. A full one is far below it.
pub const MAX_HELLO_LENGTH: usize = 16 * 1024;

/// Most ancestors kept: as many as the daemon reads for a local process.
pub const MAX_HELLO_ANCESTORS: usize = 8;

/// Most characters kept of a process or distribution name.
const MAX_NAME_CHARS: usize = 64;

/// Most characters kept of an executable path.
const MAX_PATH_CHARS: usize = 512;

/// The client of a connection, as the WSL listener describes it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// [`HELLO_VERSION`] when written by this build.
    pub version: u32,
    /// The WSL distribution the client runs in, from `WSL_DISTRO_NAME`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    /// The process that connected. `None` when the listener could not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<HelloProcess>,
    /// Its parent, grandparent and so on, nearest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<HelloProcess>,
}

/// One process of a [`Hello`]. Ids and times are those of the Linux side.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloProcess {
    /// Process id.
    pub pid: u32,
    /// Executable name.
    pub name: String,
    /// Full path of the executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    /// Start time in clock ticks since boot, which tells a reused process id apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<u64>,
    /// Process group id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_group: Option<u32>,
}

/// Why a hello was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloError {
    /// Longer than [`MAX_HELLO_LENGTH`].
    TooLong(usize),
    /// Not the JSON object described by [`Hello`].
    Malformed(String),
    /// A version this build does not speak.
    UnsupportedVersion(u32),
}

impl fmt::Display for HelloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong(length) => write!(
                f,
                "(wsl hello): expected at most {MAX_HELLO_LENGTH} bytes | received: {length}"
            ),
            Self::Malformed(reason) => {
                write!(f, "(wsl hello): expected a JSON hello object | received: {reason}")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "(wsl hello): expected version {HELLO_VERSION} | received: {version}")
            }
        }
    }
}

impl std::error::Error for HelloError {}

impl Hello {
    /// Whether the body of a connection's first frame is a hello rather than an ssh-agent
    /// request.
    #[must_use]
    pub fn starts(body: &[u8]) -> bool {
        body.first() == Some(&b'{')
    }

    /// The JSON body to send as the first frame.
    ///
    /// # Errors
    ///
    /// [`HelloError::Malformed`] if serialization fails, which a hello built from ordinary
    /// values does not do.
    pub fn encode(&self) -> Result<Vec<u8>, HelloError> {
        serde_json::to_vec(self).map_err(|error| HelloError::Malformed(error.to_string()))
    }

    /// Reads a hello from the body of a frame and makes it safe to show.
    ///
    /// # Errors
    ///
    /// A body over [`MAX_HELLO_LENGTH`], one that is not a hello, or another version.
    pub fn decode(body: &[u8]) -> Result<Self, HelloError> {
        if body.len() > MAX_HELLO_LENGTH {
            return Err(HelloError::TooLong(body.len()));
        }
        let hello: Self = serde_json::from_slice(body)
            .map_err(|error| HelloError::Malformed(error.to_string()))?;
        if hello.version != HELLO_VERSION {
            return Err(HelloError::UnsupportedVersion(hello.version));
        }
        Ok(hello.sanitized())
    }

    /// The same hello with every text cut to its limit and cleaned of control and
    /// direction characters, and at most [`MAX_HELLO_ANCESTORS`] ancestors.
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            version: self.version,
            distribution: self
                .distribution
                .map(|name| shown_safely(&name, MAX_NAME_CHARS))
                .filter(|name| !name.is_empty()),
            process: self.process.map(HelloProcess::sanitized),
            ancestors: self
                .ancestors
                .into_iter()
                .take(MAX_HELLO_ANCESTORS)
                .map(HelloProcess::sanitized)
                .collect(),
        }
    }
}

impl HelloProcess {
    fn sanitized(self) -> Self {
        Self {
            name: shown_safely(&self.name, MAX_NAME_CHARS),
            executable: self
                .executable
                .map(|path| shown_safely(&path, MAX_PATH_CHARS))
                .filter(|path| !path.is_empty()),
            ..self
        }
    }
}

/// `text` without what could change how the rest of a dialog line reads, cut to `limit`
/// characters: control characters (line breaks, escapes), bidirectional overrides and
/// invisible joiners, which can make `ssh` look like another name.
fn shown_safely(text: &str, limit: usize) -> String {
    text.chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
        })
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, name: &str) -> HelloProcess {
        HelloProcess {
            pid,
            name: name.to_owned(),
            executable: Some(format!("/usr/bin/{name}")),
            start_time: Some(u64::from(pid) * 10),
            process_group: Some(7),
        }
    }

    fn hello() -> Hello {
        Hello {
            version: HELLO_VERSION,
            distribution: Some("Ubuntu".to_owned()),
            process: Some(process(30, "ssh")),
            ancestors: vec![process(29, "git"), process(28, "bash")],
        }
    }

    #[test]
    fn a_hello_survives_the_round_trip_and_starts_with_a_brace() {
        let encoded = hello().encode().unwrap();
        assert!(Hello::starts(&encoded), "received: {}", String::from_utf8_lossy(&encoded));
        assert_eq!(Hello::decode(&encoded).unwrap(), hello());
    }

    #[test]
    fn an_ssh_agent_request_is_not_a_hello() {
        // REQUEST_IDENTITIES, SIGN_REQUEST, an extension: none starts with `{`.
        for body in [&[11_u8][..], &[13, 0, 0, 0, 1], &[27], &[]] {
            assert!(!Hello::starts(body), "body {body:?}");
        }
    }

    #[test]
    fn missing_optional_fields_and_unknown_ones_are_accepted() {
        let decoded = Hello::decode(br#"{"version":1,"later":"field"}"#).unwrap();
        assert_eq!(decoded, Hello { version: 1, ..Hello::default() });
    }

    #[test]
    fn another_version_is_refused_by_number() {
        let error = Hello::decode(br#"{"version":2}"#).unwrap_err();
        assert_eq!(error, HelloError::UnsupportedVersion(2));
        assert_eq!(error.to_string(), "(wsl hello): expected version 1 | received: 2");
    }

    #[test]
    fn oversized_and_malformed_hellos_are_refused() {
        let padded =
            format!(r#"{{"version":1,"distribution":"{}"}}"#, "x".repeat(MAX_HELLO_LENGTH));
        assert_eq!(
            Hello::decode(padded.as_bytes()),
            Err(HelloError::TooLong(padded.len())),
            "(oversized hello): expected TooLong"
        );
        for body in
            [&b"{"[..], b"{\"version\":\"one\"}", b"null", b"{\"version\":1,\"ancestors\":3}"]
        {
            let error = Hello::decode(body).unwrap_err();
            assert!(
                matches!(error, HelloError::Malformed(_)),
                "(body {}): expected Malformed | received: {error:?}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn texts_lose_control_and_direction_characters_and_are_cut_to_length() {
        let mut claimed = hello();
        claimed.distribution = Some("Ubu\nntu\u{1b}[31m".to_owned());
        let mut spoofed = process(30, "s\u{202E}hs\u{200B}");
        spoofed.executable = Some(format!("/usr/bin/{}", "a".repeat(2_000)));
        claimed.process = Some(spoofed);
        claimed.ancestors = (0..20).map(|pid| process(pid, &"n".repeat(100))).collect();

        let cleaned = Hello::decode(&claimed.encode().unwrap()).unwrap();
        assert_eq!(cleaned.distribution.as_deref(), Some("Ubuntu[31m"));
        let shown = cleaned.process.unwrap();
        assert_eq!(shown.name, "shs");
        assert_eq!(shown.executable.unwrap().chars().count(), MAX_PATH_CHARS);
        assert_eq!(cleaned.ancestors.len(), MAX_HELLO_ANCESTORS);
        assert!(cleaned.ancestors.iter().all(|ancestor| ancestor.name.len() == MAX_NAME_CHARS));
    }

    #[test]
    fn a_distribution_or_path_with_nothing_left_to_show_is_dropped() {
        let mut claimed = hello();
        claimed.distribution = Some("\u{7}\u{202E}".to_owned());
        claimed.process =
            Some(HelloProcess { executable: Some("\n".to_owned()), ..process(1, "ssh") });
        let cleaned = claimed.sanitized();
        assert_eq!(cleaned.distribution, None);
        assert_eq!(cleaned.process.unwrap().executable, None);
    }
}
