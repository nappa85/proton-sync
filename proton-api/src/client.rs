pub const API_BASE: &str = "https://mail.proton.me/api";
pub const APP_VERSION: &str = "web-mail@6.3.2";

use crate::Result;
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::ResponseBuilderExt;
use std::time::Duration;

#[derive(Default)]
pub(crate) struct RequestPacer(std::sync::Mutex<Option<std::time::Instant>>);

impl RequestPacer {
    pub fn wait(&self) {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(start) = *last {
            if let Some(delay) = Duration::from_millis(100).checked_sub(start.elapsed()) {
                std::thread::sleep(delay);
            }
        }
        *last = Some(std::time::Instant::now());
    }
}

/// Bounds DNS + TCP + TLS setup, so an unreachable network surfaces as a
/// connect error (safe to retry) instead of an ambiguous overall timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

pub fn build_client(timeout: Duration) -> Client {
    // Deprecated only for lacking post-quantum key exchange; the alternative
    // (aws-lc) needs a C cross toolchain for the phone build.
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_root_certificates(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();
    Client::builder()
        .timeout(timeout)
        .connect_timeout(CONNECT_TIMEOUT)
        .user_agent("curl/8.0")
        .tls_backend_preconfigured(tls)
        .build()
        .expect("HTTP client")
}

/// Pauses before the second and third attempt.
#[cfg(not(test))]
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(4)];
#[cfg(test)]
const RETRY_DELAYS: [Duration; 2] = [Duration::from_millis(1); 2];

/// Run `attempt` until it succeeds, fails with an error `retryable`
/// rejects, or the attempts run out.
fn with_retries<T>(
    retryable: impl Fn(&reqwest::Error) -> bool,
    mut attempt: impl FnMut() -> reqwest::Result<T>,
) -> Result<T> {
    for delay in RETRY_DELAYS {
        match attempt() {
            Err(e) if retryable(&e) => std::thread::sleep(delay),
            other => return Ok(other?),
        }
    }
    Ok(attempt()?)
}

pub(crate) trait RequestExt {
    /// Send a read-only request, downloading the whole body, and retry
    /// transport failures (including a connection lost mid-body). HTTP
    /// error statuses are answers: they are returned, never retried.
    fn send_read(self) -> Result<Response>;

    /// Send a request that must not be processed twice: retried only when
    /// no connection was established, so the server cannot have seen it.
    fn send_once(self) -> Result<Response>;
}

impl RequestExt for RequestBuilder {
    fn send_read(self) -> Result<Response> {
        with_retries(
            |e| !e.is_builder(),
            || {
                let resp = self.try_clone().expect("bodyless request").send()?;
                let mut buffered = http::Response::builder()
                    .status(resp.status())
                    .url(resp.url().clone());
                if let Some(headers) = buffered.headers_mut() {
                    headers.clone_from(resp.headers());
                }
                let body = resp.bytes()?;
                Ok(Response::from(
                    buffered.body(body).expect("parts of a valid response"),
                ))
            },
        )
    }

    fn send_once(self) -> Result<Response> {
        with_retries(reqwest::Error::is_connect, || {
            self.try_clone().expect("in-memory request body").send()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Serves one canned raw reply per connection, then stops listening.
    fn serve(replies: &'static [&'static str]) -> (String, std::thread::JoinHandle<usize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            for reply in replies {
                let (mut conn, _) = listener.accept().unwrap();
                let _ = conn.read(&mut [0u8; 4096]);
                conn.write_all(reply.as_bytes()).unwrap();
            }
            replies.len()
        });
        (url, handle)
    }

    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    const TRUNCATED: &str =
        "HTTP/1.1 200 OK\r\nContent-Length: 50\r\nConnection: close\r\n\r\nhalf";

    fn client() -> Client {
        build_client(Duration::from_secs(5))
    }

    #[test]
    fn read_retries_dropped_connection_and_truncated_body() {
        let (url, server) = serve(&["", TRUNCATED, OK]);
        let resp = client().get(&url).send_read().unwrap();
        assert_eq!(resp.url().as_str(), url);
        assert_eq!(resp.text().unwrap(), "ok");
        assert_eq!(server.join().unwrap(), 3);
    }

    #[test]
    fn read_gives_up_with_a_network_error_naming_the_cause() {
        let (url, server) = serve(&[TRUNCATED, TRUNCATED, TRUNCATED]);
        let err = client().get(&url).send_read().unwrap_err();
        assert!(err.is_network(), "{err}");
        assert!(err.to_string().matches(": ").count() >= 2, "{err}");
        server.join().unwrap();
    }

    #[test]
    fn read_never_retries_http_statuses() {
        let mut server = mockito::Server::new();
        let mock = server.mock("GET", "/x").with_status(503).expect(1).create();
        let resp = client()
            .get(format!("{}/x", server.url()))
            .send_read()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 503);
        mock.assert();
    }

    #[test]
    fn once_does_not_repeat_a_request_the_server_may_have_seen() {
        let (url, server) = serve(&[""]);
        let err = client().post(&url).body("t").send_once().unwrap_err();
        // A second attempt would have hit the closed port instead.
        let crate::ProtonError::Http(e) = &err else {
            panic!("{err}")
        };
        assert!(!e.is_connect(), "{err}");
        assert!(err.is_network());
        server.join().unwrap();
    }

    #[test]
    fn bad_json_is_not_a_network_error() {
        let (url, server) = serve(&[OK]);
        let resp = client().get(&url).send_read().unwrap();
        let err = crate::ProtonError::from(resp.json::<serde_json::Value>().unwrap_err());
        assert!(!err.is_network(), "{err}");
        server.join().unwrap();
    }
}
