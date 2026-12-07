// SPDX-License-Identifier: GPL-3.0-or-later

//! The real transport: blocking `ureq` over rustls with the `ring` provider, checking
//! certificates with the operating system's verifier.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use zeroize::Zeroizing;

use super::transport::{HttpRequest, HttpResponse, HttpTransport, Method, TransportError};

/// Blocking HTTPS through `ureq`.
///
/// - Certificates are checked by the platform verifier (the OS trust store and its policy),
///   so a self-hosted server with a private CA trusted by the system works.
/// - Redirects are never followed: a redirect comes back as a 3xx response, and the API
///   layer reports it. Requests carry a password hash or a bearer token, and neither may
///   travel to wherever a `Location` header points.
/// - Connecting has its own timeout, and the whole exchange including the body has
///   another.
/// - Proxies from the environment (`HTTPS_PROXY` and friends) are honoured, as `ureq` does
///   by default.
pub struct UreqTransport {
    agent: Agent,
}

impl UreqTransport {
    /// Time allowed to resolve, connect and finish the TLS handshake.
    pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
    /// Time allowed for a whole exchange, body included. A large sync over a slow link is
    /// the longest exchange.
    pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(180);

    /// A transport with the platform verifier and the timeouts above.
    #[must_use]
    pub fn new() -> Self {
        // rustls deprecated its ring provider because ring has no post-quantum key
        // exchange; the provider that has one, aws-lc-rs, needs a C toolchain and NASM on
        // Windows and is kept out of the build. Classical X25519/ECDHE remains.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        let agent = Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_connect(Some(Self::CONNECT_TIMEOUT))
            .timeout_global(Some(Self::REQUEST_TIMEOUT))
            // The API layer sets its own User-Agent on every request.
            .user_agent("")
            .build()
            .new_agent();
        Self { agent }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for UreqTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UreqTransport")
    }
}

impl HttpTransport for UreqTransport {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut builder =
            ureq::http::Request::builder().method(request.method.as_str()).uri(&request.url);
        for (name, value) in &request.headers {
            builder = builder.header(*name, value.as_str());
        }
        let response = match request.method {
            Method::Get => builder.body(()).map(|built| self.agent.run(built)),
            Method::Post => {
                builder.body(request.body.as_slice()).map(|built| self.agent.run(built))
            }
        };
        let mut response = response
            .map_err(|error| TransportError::Protocol { detail: error.to_string() })?
            .map_err(classify)?;

        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned())
            })
            .collect();
        let length_hint = response
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok());
        let limit = request.response_limit;
        let reader = response
            .body_mut()
            .with_config()
            .limit(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
            .reader();
        let body = read_capped(reader, limit, length_hint)?;
        Ok(HttpResponse { status, headers, body })
    }
}

/// Reads at most `limit` bytes into a zeroizing buffer, failing on more. The buffer never
/// grows in place: when it fills, the contents move to a buffer twice the size and the old
/// one is wiped, so a token in the body leaves no unwiped copy behind.
fn read_capped(
    mut reader: impl Read,
    limit: usize,
    length_hint: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, TransportError> {
    const FIRST_CAPACITY: usize = 16 * 1024;
    let initial = length_hint.unwrap_or(FIRST_CAPACITY).min(limit).saturating_add(1);
    let mut body = Zeroizing::new(Vec::with_capacity(initial));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let read = match reader.read(chunk.as_mut_slice()) {
            Ok(0) => return Ok(body),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(classify(ureq::Error::from(error))),
        };
        if body.len() + read > limit {
            return Err(TransportError::BodyTooLarge { limit });
        }
        if body.len() + read > body.capacity() {
            let mut larger =
                Zeroizing::new(Vec::with_capacity((body.capacity() * 2).max(body.len() + read)));
            larger.extend_from_slice(&body);
            body = larger;
        }
        body.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
}

/// Sorts a `ureq` error into the transport's categories.
fn classify(error: ureq::Error) -> TransportError {
    match error {
        ureq::Error::Timeout(_) => TransportError::Timeout,
        ureq::Error::Rustls(inner) => TransportError::Tls { detail: inner.to_string() },
        ureq::Error::Tls(detail) => TransportError::Tls { detail: detail.to_owned() },
        ureq::Error::BodyExceedsLimit(limit) => {
            TransportError::BodyTooLarge { limit: usize::try_from(limit).unwrap_or(usize::MAX) }
        }
        ureq::Error::Io(inner) => {
            // rustls reports handshake failures as I/O errors that wrap its own error.
            match inner.get_ref().and_then(|source| source.downcast_ref::<rustls::Error>()) {
                Some(tls) => TransportError::Tls { detail: tls.to_string() },
                None if inner.kind() == std::io::ErrorKind::TimedOut => TransportError::Timeout,
                None => TransportError::Unreachable { detail: inner.to_string() },
            }
        }
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => {
            TransportError::Unreachable { detail: error.to_string() }
        }
        other => TransportError::Protocol { detail: other.to_string() },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// A one-shot HTTP server on a loopback port that answers every connection with
    /// `response` and reports the request head it read.
    struct OneShotHttpServer {
        url: String,
        handle: std::thread::JoinHandle<String>,
    }

    impl OneShotHttpServer {
        fn start(response: &'static [u8]) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let handle = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    head.push_str(&line);
                }
                stream.write_all(response).unwrap();
                head
            });
            Self { url, handle }
        }

        fn request_head(self) -> String {
            self.handle.join().unwrap()
        }
    }

    fn get(url: &str, limit: usize) -> HttpRequest {
        HttpRequest {
            method: Method::Get,
            url: url.to_owned(),
            headers: vec![("User-Agent", Zeroizing::new("chaveiro/test".into()))],
            body: Zeroizing::new(Vec::new()),
            response_limit: limit,
        }
    }

    #[test]
    fn reads_a_response_and_sends_the_given_headers() {
        let server = OneShotHttpServer::start(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Test: yes\r\nConnection: close\r\n\r\nhello",
        );
        let response = UreqTransport::new().send(get(&format!("{}/alive", server.url), 5)).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body.as_slice(), b"hello");
        assert_eq!(response.header("x-test"), Some("yes"));
        let head = server.request_head();
        assert!(head.starts_with("GET /alive HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("chaveiro/test"), "{head}");
    }

    #[test]
    fn redirects_come_back_unfollowed() {
        let server = OneShotHttpServer::start(
            b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let response = UreqTransport::new().send(get(&server.url, 100)).unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(response.header("location"), Some("https://elsewhere.example/"));
        server.request_head();
    }

    #[test]
    fn bodies_over_the_limit_are_refused() {
        let server = OneShotHttpServer::start(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntoobig",
        );
        let error = UreqTransport::new().send(get(&server.url, 5)).unwrap_err();
        assert_eq!(error, TransportError::BodyTooLarge { limit: 5 });
        server.request_head();
    }

    #[test]
    fn a_closed_port_is_unreachable() {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let error = UreqTransport::new().send(get(&format!("http://127.0.0.1:{port}/"), 5));
        assert!(
            matches!(error, Err(TransportError::Unreachable { .. })),
            "expected Unreachable | received: {error:?}"
        );
    }

    #[test]
    fn capped_reads_grow_by_moving_and_stop_at_the_limit() {
        let data = vec![7u8; 40_000];
        let body = read_capped(data.as_slice(), 40_000, None).unwrap();
        assert_eq!(body.len(), 40_000);
        assert_eq!(
            read_capped(data.as_slice(), 39_999, Some(10)).unwrap_err(),
            TransportError::BodyTooLarge { limit: 39_999 }
        );
        assert!(read_capped(&b""[..], 0, None).unwrap().is_empty());
    }
}
