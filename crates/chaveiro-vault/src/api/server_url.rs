// SPDX-License-Identifier: GPL-3.0-or-later

//! The base URL of the server, checked at the trust boundary.

use std::fmt;

use super::ApiError;

/// A validated server base URL: `https://host[:port][/path]`, or `http://` for a loopback
/// host only. No credentials, query or fragment; no trailing slash.
///
/// The configuration layer validates the user's value too. This check is repeated here
/// because this is where the master password hash leaves the process.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerUrl {
    base: String,
}

impl ServerUrl {
    /// Checks `text` and strips trailing slashes.
    ///
    /// # Errors
    /// [`ApiError::InvalidServerUrl`] naming what is wrong.
    pub fn parse(text: &str) -> Result<Self, ApiError> {
        let invalid = |reason: &'static str| ApiError::InvalidServerUrl {
            reason,
            received: text.chars().take(200).collect(),
        };
        if text.chars().any(|character| character.is_whitespace() || character.is_control()) {
            return Err(invalid("no spaces or control characters"));
        }
        let (scheme, rest) = text.split_once("://").ok_or(invalid("a scheme"))?;
        let rest = rest.trim_end_matches('/');
        let trimmed = text.get(..scheme.len() + 3 + rest.len()).unwrap_or(text);
        if rest.contains(['?', '#']) {
            return Err(invalid("no query or fragment"));
        }
        let authority = rest.split('/').next().unwrap_or_default();
        // Parsers disagree on which `@` ends the credentials; that disagreement is how
        // `http://localhost@evil.example` passes a loopback check, so any `@` is refused.
        if authority.contains('@') {
            return Err(invalid("no credentials in the URL"));
        }
        let host = if authority.starts_with('[') {
            authority.split_inclusive(']').next().unwrap_or_default()
        } else {
            authority.split(':').next().unwrap_or_default()
        };
        if host.is_empty() {
            return Err(invalid("a host"));
        }
        // `127.0.0.01` reads as loopback here but not to `IpAddr`, and some resolvers
        // read a leading zero as octal. Refused, so every parser sees the same address.
        if has_leading_zero_octet(host) {
            return Err(invalid("IPv4 octets without leading zeros"));
        }
        let is_loopback = matches!(host.to_ascii_lowercase().as_str(), "localhost" | "[::1]")
            || host.starts_with("127.")
                && host.split('.').count() == 4
                && host.split('.').all(|part| part.parse::<u8>().is_ok());
        match scheme.to_ascii_lowercase().as_str() {
            "https" => {}
            "http" if is_loopback => {}
            "http" => return Err(invalid("https (http only for a loopback host)")),
            _ => return Err(invalid("an https:// URL")),
        }
        Ok(Self { base: trimmed.to_owned() })
    }

    /// The URL as text, without a trailing slash.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.base
    }

    /// The URL of `path` (which starts with `/`) under the base.
    pub(crate) fn join(&self, path: &str) -> String {
        let mut url = String::with_capacity(self.base.len() + path.len());
        url.push_str(&self.base);
        url.push_str(path);
        url
    }

    /// The host (with port) the base URL points at, to tell a redirect to another host.
    pub(crate) fn authority(&self) -> &str {
        self.base
            .split_once("://")
            .map_or("", |(_, rest)| rest.split('/').next().unwrap_or_default())
    }
}

/// True when `host` is all digits and dots, with some part longer than one digit that
/// starts with `0`.
fn has_leading_zero_octet(host: &str) -> bool {
    let mut parts = host.split('.');
    parts.clone().all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        && parts.any(|part| part.len() > 1 && part.starts_with('0'))
}

impl fmt::Debug for ServerUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServerUrl({})", self.base)
    }
}

impl fmt::Display for ServerUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_https_and_loopback_http() {
        for (input, expected) in [
            ("https://vault.example.com", "https://vault.example.com"),
            ("https://vault.example.com:8443/base/", "https://vault.example.com:8443/base"),
            ("http://localhost:8222", "http://localhost:8222"),
            ("http://127.0.0.1:8222/", "http://127.0.0.1:8222"),
            ("http://[::1]:8222", "http://[::1]:8222"),
        ] {
            let url = ServerUrl::parse(input).unwrap();
            assert_eq!(url.as_str(), expected, "input {input}");
            assert_eq!(url.to_string(), expected);
        }
        let url = ServerUrl::parse("https://vault.example.com:8443/base").unwrap();
        assert_eq!(url.join("/api/sync"), "https://vault.example.com:8443/base/api/sync");
        assert_eq!(url.authority(), "vault.example.com:8443");
        assert_eq!(format!("{url:?}"), "ServerUrl(https://vault.example.com:8443/base)");
    }

    #[test]
    fn refuses_what_could_leak_the_password_hash() {
        let cases = [
            ("http://vault.example.com", "https (http only for a loopback host)"),
            ("http://localhost@evil.example", "no credentials in the URL"),
            ("https://user:pw@vault.example.com", "no credentials in the URL"),
            ("ftp://vault.example.com", "an https:// URL"),
            ("vault.example.com", "a scheme"),
            ("https://", "a host"),
            ("https://vault.example.com/?x=1", "no query or fragment"),
            ("https://vault.example.com /", "no spaces or control characters"),
            ("http://127.0.0.1.evil.example", "https (http only for a loopback host)"),
            ("http://127.evil.example.com", "https (http only for a loopback host)"),
            ("http://127.0.0.01", "IPv4 octets without leading zeros"),
            ("http://127.000.000.001:8222", "IPv4 octets without leading zeros"),
            ("https://010.0.0.1", "IPv4 octets without leading zeros"),
        ];
        for (input, reason) in cases {
            let error = ServerUrl::parse(input).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("(server URL): expected {reason} | received: {input:?}"),
                "input {input}"
            );
        }
    }

    #[test]
    fn leading_zero_octets_are_told_from_plain_zeros_and_names() {
        for host in ["127.0.0.01", "127.000.000.001", "00.1.2.3", "1.2.3.007"] {
            assert!(
                has_leading_zero_octet(host),
                "expected a leading zero | received: none in {host}"
            );
        }
        for host in ["127.0.0.1", "10.0.0.0", "0.0.0.0", "vault01.example", "01.example", "[::1]"] {
            assert!(
                !has_leading_zero_octet(host),
                "expected no leading zero | received: one in {host}"
            );
        }
    }
}
