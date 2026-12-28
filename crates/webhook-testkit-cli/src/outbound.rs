//! Outbound HTTP(S) delivery shared by `webhook-testkit connect` (relay forwarding) and `webhook-testkit chaos run`
//! (replays): exact raw bytes out, status/latency/body back.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use tokio::sync::OnceCell;

pub type HttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Headers that describe the inbound hop rather than the webhook and must not reach the target.
pub const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, thiserror::Error)]
pub enum OutboundError {
    #[error("invalid target URL `{0}`: expected an absolute http:// or https:// URL")]
    InvalidUrl(String),
    #[error("cannot read CA certificates from `{path}`: {reason}")]
    CaFile { path: String, reason: String },
    #[error("TLS setup failed: {0}")]
    Tls(String),
}

/// Parses a delivery target: an absolute `http://` or `https://` URL.
pub fn parse_target_url(raw: &str) -> Result<Uri, OutboundError> {
    let uri: Uri = raw
        .trim()
        .parse()
        .map_err(|_| OutboundError::InvalidUrl(raw.to_owned()))?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.authority().is_none() {
        return Err(OutboundError::InvalidUrl(raw.to_owned()));
    }
    Ok(uri)
}

/// Builds a client that trusts the platform roots plus, optionally, the PEM certificates in
/// `extra_ca` (for a local dev server with a self-signed or mkcert certificate).
pub fn build_client(extra_ca: Option<&Path>) -> Result<HttpClient, OutboundError> {
    let mut roots = RootCertStore::empty();
    // Unreadable platform certificates are skipped: an `http://` target needs none, and an
    // `https://` target that needs them fails its handshake with a clear certificate error.
    let native = rustls_native_certs::load_native_certs();
    roots.add_parsable_certificates(native.certs);
    if let Some(path) = extra_ca {
        for cert in read_pem_certificates(path)? {
            roots.add(cert).map_err(|err| OutboundError::CaFile {
                path: path.display().to_string(),
                reason: err.to_string(),
            })?;
        }
    }
    client_with_roots(roots)
}

fn read_pem_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, OutboundError> {
    let fail = |reason: String| OutboundError::CaFile {
        path: path.display().to_string(),
        reason,
    };
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|err| fail(err.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| fail(err.to_string()))?;
    if certs.is_empty() {
        return Err(fail("no PEM CERTIFICATE blocks found".to_owned()));
    }
    Ok(certs)
}

/// Builds a client that trusts exactly `roots` for `https://` targets.
pub fn client_with_roots(roots: RootCertStore) -> Result<HttpClient, OutboundError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| OutboundError::Tls(err.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(connector))
}

/// A client built on first use. Reading the platform's trust store can take most of a second on
/// macOS, which `webhook-testkit listen` should not spend before it starts capturing.
pub struct LazyClient {
    extra_ca: Option<PathBuf>,
    client: OnceCell<HttpClient>,
}

impl LazyClient {
    pub fn new(extra_ca: Option<PathBuf>) -> Self {
        Self {
            extra_ca,
            client: OnceCell::new(),
        }
    }

    pub async fn get(&self) -> Result<&HttpClient, OutboundError> {
        self.client
            .get_or_try_init(async || {
                let extra_ca = self.extra_ca.clone();
                tokio::task::spawn_blocking(move || build_client(extra_ca.as_deref()))
                    .await
                    .map_err(|err| OutboundError::Tls(err.to_string()))?
            })
            .await
    }
}

/// Result of one outbound exchange. Transport failures are mapped onto gateway statuses (502
/// unreachable or invalid request, 504 timeout) and carry `error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchange {
    pub status_code: u16,
    pub duration_ms: u32,
    /// Wall time in microseconds, for sub-millisecond comparisons.
    pub duration_us: u64,
    pub body: Bytes,
    pub content_type: Option<HeaderValue>,
    pub error: Option<String>,
}

impl Exchange {
    /// A request that never got as far as the target.
    pub fn failed(status: http::StatusCode, error: String) -> Self {
        Self {
            status_code: status.as_u16(),
            duration_ms: 0,
            duration_us: 0,
            body: Bytes::new(),
            content_type: None,
            error: Some(error),
        }
    }
}

/// Sends `raw_body` verbatim to `target` with the given headers (minus hop-by-hop ones), and
/// reads the full response so the timing covers what a webhook sender would wait for.
pub async fn send(
    client: &HttpClient,
    target: &Uri,
    method: &str,
    headers: &BTreeMap<String, String>,
    raw_body: Vec<u8>,
    timeout: Duration,
) -> Exchange {
    let started = Instant::now();
    let failed = |status_code: u16, error: String| {
        let elapsed = started.elapsed();
        Exchange {
            status_code,
            duration_ms: u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX),
            duration_us: u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
            body: Bytes::new(),
            content_type: None,
            error: Some(error),
        }
    };

    let Ok(method) = Method::from_bytes(method.as_bytes()) else {
        return failed(502, format!("invalid HTTP method `{method}`"));
    };
    let mut builder = Request::builder().method(method).uri(target.clone());
    for (name, value) in headers {
        if HOP_BY_HOP_HEADERS
            .iter()
            .any(|hop| name.eq_ignore_ascii_case(hop))
        {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(name, value);
        }
    }
    let request = match builder.body(Full::new(Bytes::from(raw_body))) {
        Ok(request) => request,
        Err(err) => return failed(502, format!("build request: {err}")),
    };

    let exchange = async {
        let response = client.request(request).await.map_err(|err| {
            let mut message = err.to_string();
            let mut source = std::error::Error::source(&err);
            while let Some(inner) = source {
                message = format!("{message}: {inner}");
                source = inner.source();
            }
            message
        })?;
        let status = response.status().as_u16();
        let content_type = response.headers().get(CONTENT_TYPE).cloned();
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|err| format!("read response body: {err}"))?
            .to_bytes();
        Ok::<_, String>((status, content_type, body))
    };

    match tokio::time::timeout(timeout, exchange).await {
        Ok(Ok((status_code, content_type, body))) => {
            let elapsed = started.elapsed();
            Exchange {
                status_code,
                duration_ms: u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX),
                duration_us: u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
                body,
                content_type,
                error: None,
            }
        }
        Ok(Err(err)) => failed(502, format!("target unreachable: {err}")),
        Err(_) => failed(
            504,
            format!("target timed out after {} ms", timeout.as_millis()),
        ),
    }
}

#[cfg(test)]
#[path = "outbound_tls_tests.rs"]
mod tls_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_absolute_http_and_https_targets() {
        for ok in [
            "http://localhost:3000/webhooks",
            "https://localhost:3443/webhooks",
            " http://127.0.0.1:1 ",
        ] {
            assert!(parse_target_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "ws://localhost:1",
            "localhost:3000",
            "/webhooks",
            "",
            "ftp://x",
        ] {
            assert!(parse_target_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_a_ca_file_without_certificates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "not a certificate\n").expect("write");
        let err = build_client(Some(&empty)).expect_err("no certs");
        assert!(err.to_string().contains("no PEM CERTIFICATE"), "{err}");

        let missing = dir.path().join("missing.pem");
        assert!(matches!(
            build_client(Some(&missing)),
            Err(OutboundError::CaFile { .. })
        ));
    }
}
