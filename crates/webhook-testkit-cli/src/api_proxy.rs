//! Leads a server to the API stand-in although the address of the provider's API is fixed in its
//! code: `ci-gate --api-proxy`.
//!
//! The server gets an HTTPS proxy and a certificate authority in its environment, both made for
//! this run. The proxy answers for the provider's API host itself and passes every other host on
//! untouched. This works for a client that follows `HTTPS_PROXY` and trusts the certificates in
//! `SSL_CERT_FILE` or `NODE_EXTRA_CA_CERTS`. For one that does not, the gate can tell which of the
//! two is missing.

use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, NameConstraints, date_time_ymd,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use webhook_testkit_core::Provider;

use crate::provider_api::{self, ProviderApi, State};

const DAY: Duration = Duration::from_hours(24);

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error(
        "{0} is already set, and --api-proxy cannot send the server's other requests through that proxy; unset it for the gate"
    )]
    AnotherProxy(&'static str),
    #[error(
        "{0} holds a live key; if the server's HTTP client ignores the proxy, its requests would reach the real account. Use a test key for the gate"
    )]
    LiveKey(String),
    #[error("cannot start the proxy: {0}")]
    Io(#[from] std::io::Error),
    #[error("cannot make a certificate for the proxy: {0}")]
    Certificate(#[from] rcgen::Error),
    #[error("cannot use the certificate for the proxy: {0}")]
    Tls(#[from] rustls::Error),
}

/// What the server did with the proxy, to explain why nothing reached the stand-in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Connections to the API's host.
    pub connections: u64,
    /// Those the client gave up on because of the certificate.
    pub refused: u64,
}

/// The proxy while it runs. It stops, and its files are gone, when this is dropped.
pub struct ApiProxy {
    host: &'static str,
    /// What the server needs to know.
    pub env: Vec<(String, String)>,
    traffic: Arc<Mutex<Traffic>>,
    server: tokio::task::JoinHandle<()>,
    _files: tempfile::TempDir,
}

impl Drop for ApiProxy {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl ApiProxy {
    /// `lookup` reads the environment that the server inherits.
    pub async fn start(
        api: &ProviderApi,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ProxyError> {
        let set = |name: &str| lookup(name).filter(|value| !value.is_empty());
        if let Some(name) = ["HTTPS_PROXY", "https_proxy"]
            .into_iter()
            .find(|name| set(name).is_some())
        {
            return Err(ProxyError::AnotherProxy(name));
        }
        let host = provider_api::host(api.provider);
        let Identity { acceptor, ca_pem } = Identity::new(host)?;
        let files = tempfile::Builder::new()
            .prefix("webhook-testkit-")
            .tempdir()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let env = environment(listener.local_addr()?, files.path(), &ca_pem, &set)?;

        let traffic = Arc::new(Mutex::new(Traffic::default()));
        let route = Arc::new(Route {
            host,
            acceptor,
            api: api.shared(),
            traffic: Arc::clone(&traffic),
        });
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let route = Arc::clone(&route);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| connect(Arc::clone(&route), req));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
        Ok(Self {
            host,
            env,
            traffic,
            server,
            _files: files,
        })
    }

    /// Why no request of the server reached the stand-in, although it goes through the proxy.
    pub fn explain(&self, api_env: &str) -> String {
        let traffic = self
            .traffic
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let host = self.host;
        if traffic.refused > 0 {
            format!(
                "the server connected to {host} through the proxy, but its HTTP client refused the certificate: it has roots of its own and reads neither SSL_CERT_FILE nor NODE_EXTRA_CA_CERTS. Let the server take the API base from ${api_env} instead"
            )
        } else if traffic.connections > 0 {
            format!("the server connected to {host} through the proxy, but sent no request")
        } else {
            format!(
                "the server never connected to {host} through the proxy: either it did not call the API, or its HTTP client ignores HTTPS_PROXY. In that case let the server take the API base from ${api_env} instead"
            )
        }
    }
}

/// Finds a variable with a key for real money. Such a key has no place in a test in any case.
pub fn live_key(
    provider: Provider,
    env: impl IntoIterator<Item = (String, String)>,
) -> Result<(), ProxyError> {
    let prefixes: &[&str] = match provider {
        Provider::Stripe => &["sk_live_", "rk_live_"],
        Provider::TossPayments => &["live_sk_", "live_gsk_"],
        _ => &[],
    };
    env.into_iter()
        .find(|(_, value)| prefixes.iter().any(|prefix| value.starts_with(prefix)))
        .map_or(Ok(()), |(name, _)| Err(ProxyError::LiveKey(name)))
}

/// The certificate the proxy shows, and the authority that vouches for it.
struct Identity {
    acceptor: TlsAcceptor,
    ca_pem: String,
}

impl Identity {
    /// The authority can vouch for `host` only and its key is never stored, so that trusting it
    /// gives nobody more than this proxy.
    fn new(host: &str) -> Result<Self, ProxyError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let valid = |params: &mut CertificateParams| {
            params.not_before = date_time_ymd(1970, 1, 1) + now.saturating_sub(DAY);
            params.not_after = date_time_ymd(1970, 1, 1) + now + DAY;
        };

        let mut ca = CertificateParams::new(Vec::new())?;
        valid(&mut ca);
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName(host.to_owned())],
            excluded_subtrees: Vec::new(),
        });
        ca.distinguished_name
            .push(DnType::CommonName, "webhook-testkit ci-gate (one run)");
        let ca_key = KeyPair::generate()?;
        let ca_pem = ca.self_signed(&ca_key)?.pem();

        let mut leaf = CertificateParams::new(vec![host.to_owned()])?;
        valid(&mut leaf);
        leaf.distinguished_name.push(DnType::CommonName, host);
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf.use_authority_key_identifier_extension = true;
        let leaf_key = KeyPair::generate()?;
        let leaf = leaf.signed_by(&leaf_key, &Issuer::from_params(&ca, &ca_key))?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            ca_pem,
        })
    }
}

/// Writes the certificates to `dir` and names everything in the variables that clients read.
fn environment(
    proxy: SocketAddr,
    dir: &Path,
    ca_pem: &str,
    set: &impl Fn(&str) -> Option<String>,
) -> std::io::Result<Vec<(String, String)>> {
    // `SSL_CERT_FILE` replaces the roots of the system, and the server still talks to others.
    // Reading them follows a `SSL_CERT_FILE` that the user has set.
    let mut bundle = String::new();
    for cert in rustls_native_certs::load_native_certs().certs {
        bundle += &pem(&cert);
    }
    bundle += ca_pem;
    let bundle_path = dir.join("roots.pem");
    std::fs::write(&bundle_path, bundle)?;

    // This one adds to the roots that Node has built in.
    let mut extra = set("NODE_EXTRA_CA_CERTS")
        .and_then(|path| std::fs::read_to_string(path).ok())
        .unwrap_or_default();
    if !extra.is_empty() && !extra.ends_with('\n') {
        extra.push('\n');
    }
    extra += ca_pem;
    let extra_path = dir.join("extra.pem");
    std::fs::write(&extra_path, extra)?;

    let proxy = format!("http://{proxy}");
    let direct = ["NO_PROXY", "no_proxy"]
        .iter()
        .find_map(|name| set(name))
        .into_iter()
        .chain(["localhost,127.0.0.1,::1".to_owned()])
        .collect::<Vec<_>>()
        .join(",");
    let bundle = bundle_path.display().to_string();
    let extra = extra_path.display().to_string();
    Ok([
        ("HTTPS_PROXY", proxy.clone()),
        ("https_proxy", proxy),
        ("NO_PROXY", direct.clone()),
        ("no_proxy", direct),
        // OpenSSL, Go, and `rustls-native-certs`.
        ("SSL_CERT_FILE", bundle.clone()),
        ("CURL_CA_BUNDLE", bundle.clone()),
        ("REQUESTS_CA_BUNDLE", bundle),
        ("NODE_EXTRA_CA_CERTS", extra),
        // Node follows the proxy variables only when asked to.
        ("NODE_USE_ENV_PROXY", "1".to_owned()),
    ]
    .map(|(name, value)| (name.to_owned(), value))
    .into())
}

fn pem(cert: &CertificateDer<'_>) -> String {
    let text = BASE64.encode(cert);
    let mut out = "-----BEGIN CERTIFICATE-----\n".to_owned();
    let mut rest = text.as_str();
    while !rest.is_empty() {
        let (line, after) = rest.split_at(rest.len().min(64));
        let _ = writeln!(out, "{line}");
        rest = after;
    }
    out + "-----END CERTIFICATE-----\n"
}

struct Route {
    host: &'static str,
    acceptor: TlsAcceptor,
    api: Arc<Mutex<State>>,
    traffic: Arc<Mutex<Traffic>>,
}

impl Route {
    fn count(&self, change: impl FnOnce(&mut Traffic)) {
        change(&mut self.traffic.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

fn reply(status: StatusCode, text: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(text)));
    *response.status_mut() = status;
    response
}

/// Answers `CONNECT host:port` and then serves the API or copies bytes, without looking at them.
async fn connect(
    route: Arc<Route>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let Some(authority) = req
        .uri()
        .authority()
        .filter(|_| req.method() == Method::CONNECT)
        .cloned()
    else {
        return Ok(reply(
            StatusCode::NOT_IMPLEMENTED,
            "webhook-testkit's proxy is for https:// only".to_owned(),
        ));
    };
    let port = authority.port_u16().unwrap_or(443);
    if authority.host().eq_ignore_ascii_case(route.host) && port == 443 {
        route.count(|traffic| traffic.connections += 1);
        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                serve_api(&route, TokioIo::new(upgraded)).await;
            }
        });
        return Ok(Response::default());
    }
    let host = authority.host().trim_matches(['[', ']']).to_owned();
    match TcpStream::connect((host, port)).await {
        Ok(mut target) => {
            tokio::spawn(async move {
                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                    let mut client = TokioIo::new(upgraded);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                }
            });
            Ok(Response::default())
        }
        Err(err) => Ok(reply(
            StatusCode::BAD_GATEWAY,
            format!("webhook-testkit's proxy cannot reach {authority}: {err}"),
        )),
    }
}

async fn serve_api(
    route: &Route,
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
) {
    // A client that does not trust the certificate ends the handshake, with or without an alert.
    let Ok(tls) = route.acceptor.accept(stream).await else {
        route.count(|traffic| traffic.refused += 1);
        return;
    };
    let svc = service_fn(|req| provider_api::answer(Arc::clone(&route.api), req));
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(tls), svc)
        .await;
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    async fn start(vars: &[(&str, &str)]) -> Result<(ProviderApi, ApiProxy), ProxyError> {
        let api = ProviderApi::start(Provider::Stripe, SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("api");
        let lookup = |name: &str| {
            let found = vars.iter().find(|(known, _)| *known == name);
            found.map(|(_, value)| (*value).to_owned())
        };
        let proxy = ApiProxy::start(&api, lookup).await?;
        Ok((api, proxy))
    }

    fn env(proxy: &ApiProxy) -> BTreeMap<String, String> {
        proxy.env.iter().cloned().collect()
    }

    /// Sends `request` to the proxy and returns the connection with the head of the answer.
    async fn ask(proxy: &ApiProxy, request: &str) -> (TcpStream, String) {
        let address = env(proxy)["HTTPS_PROXY"].replace("http://", "");
        let mut stream = TcpStream::connect(address).await.expect("proxy");
        stream
            .write_all(format!("{request}\r\n\r\n").as_bytes())
            .await
            .expect("request");
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.expect("answer"));
        }
        (stream, String::from_utf8(head).expect("text"))
    }

    #[tokio::test]
    async fn other_hosts_are_reached_untouched() {
        let (_api, proxy) = start(&[]).await.expect("proxy");
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let target = echo.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.expect("accept");
            let (mut reader, mut writer) = stream.split();
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });
        let (mut stream, head) = ask(&proxy, &format!("CONNECT {target} HTTP/1.1")).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        stream.write_all(b"\x16\x03any bytes").await.expect("write");
        let mut back = [0; 11];
        stream.read_exact(&mut back).await.expect("echo");
        assert_eq!(&back, b"\x16\x03any bytes");

        let (_, head) = ask(&proxy, "CONNECT 127.0.0.1:1 HTTP/1.1").await;
        assert!(head.starts_with("HTTP/1.1 502"), "{head}");
        let (_, head) = ask(&proxy, "GET http://example.com/ HTTP/1.1").await;
        assert!(head.starts_with("HTTP/1.1 501"), "{head}");
        assert!(proxy.explain("STRIPE_API_BASE").contains("never connected"));
    }

    #[tokio::test]
    async fn a_client_that_gives_up_on_the_certificate_is_noticed() {
        let (_api, proxy) = start(&[]).await.expect("proxy");
        let (stream, head) = ask(&proxy, "CONNECT API.stripe.com:443 HTTP/1.1").await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        drop(stream);
        let why = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let why = proxy.explain("STRIPE_API_BASE");
                if why.contains("refused the certificate") {
                    return why;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("noticed");
        assert!(why.contains("$STRIPE_API_BASE"), "{why}");
    }

    #[tokio::test]
    async fn the_environment_adds_to_what_the_user_has() {
        let dir = tempfile::tempdir().expect("tempdir");
        let own = dir.path().join("own.pem");
        std::fs::write(&own, "OWN CERTIFICATE").expect("own");
        let (_api, proxy) = start(&[
            ("NO_PROXY", "db.internal"),
            ("NODE_EXTRA_CA_CERTS", own.to_str().expect("path")),
        ])
        .await
        .expect("proxy");
        let env = env(&proxy);
        assert_eq!(env["NO_PROXY"], "db.internal,localhost,127.0.0.1,::1");
        assert_eq!(env["https_proxy"], env["HTTPS_PROXY"]);
        let extra = std::fs::read_to_string(&env["NODE_EXTRA_CA_CERTS"]).expect("extra");
        assert!(extra.starts_with("OWN CERTIFICATE\n-----BEGIN"), "{extra}");
        let ours = extra.trim_start_matches("OWN CERTIFICATE\n");
        let roots = std::fs::read_to_string(&env["SSL_CERT_FILE"]).expect("roots");
        assert!(roots.ends_with(ours));
        assert!(!format!("{extra}{roots}").contains("PRIVATE KEY"));

        drop(proxy);
        assert!(!Path::new(&env["SSL_CERT_FILE"]).exists(), "cleaned up");
    }

    #[tokio::test]
    async fn refuses_another_proxy_and_live_keys() {
        let refused = start(&[("https_proxy", "http://proxy.corp:3128")]).await;
        let err = refused.err().expect("another proxy").to_string();
        assert!(err.contains("https_proxy"), "{err}");

        let env = |value: &str| [("STRIPE_KEY".to_owned(), value.to_owned())];
        let err = live_key(Provider::Stripe, env("sk_live_1234"))
            .expect_err("live")
            .to_string();
        assert!(err.contains("STRIPE_KEY") && !err.contains("1234"), "{err}");
        for (provider, value) in [
            (Provider::Stripe, "sk_test_1234"),
            (Provider::TossPayments, "test_sk_1234"),
            (Provider::PortOne, "anything"),
        ] {
            live_key(provider, env(value)).expect(value);
        }
        assert!(live_key(Provider::TossPayments, env("live_sk_1")).is_err());
    }
}
