//! `https://` delivery against a local TLS server with a self-signed certificate.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::{Request, Response};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;

use super::{build_client, client_with_roots, parse_target_url, send};

struct TlsTarget {
    addr: SocketAddr,
    cert_pem: String,
    cert_der: rustls::pki_types::CertificateDer<'static>,
}

/// Serves HTTPS on 127.0.0.1 for `localhost`, echoing the exact request body with status 201.
async fn spawn_tls_echo() -> TlsTarget {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
    let cert_der = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der.clone()], key)
    .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // A client that rejects the certificate aborts the handshake; that is expected.
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(async |req: Request<Incoming>| {
                    let body = req.into_body().collect().await.expect("body").to_bytes();
                    let mut response = Response::new(Full::new(body));
                    *response.status_mut() = http::StatusCode::CREATED;
                    Ok::<_, Infallible>(response)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    TlsTarget {
        addr,
        cert_pem: certified.cert.pem(),
        cert_der,
    }
}

#[tokio::test]
async fn delivers_exact_bytes_over_https_only_to_a_trusted_certificate() {
    let target = spawn_tls_echo().await;
    let uri =
        parse_target_url(&format!("https://localhost:{}/hooks", target.addr.port())).expect("uri");
    let body = b"{\"id\":\"evt_tls\",  \"amount\" : 1}\n".to_vec();
    let headers = BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]);
    let timeout = Duration::from_secs(5);

    let mut roots = RootCertStore::empty();
    roots.add(target.cert_der.clone()).expect("root");
    let trusted = client_with_roots(roots).expect("client");
    let ok = send(&trusted, &uri, "POST", &headers, body.clone(), timeout).await;
    assert_eq!(ok.error, None);
    assert_eq!(ok.status_code, 201);
    assert_eq!(ok.body.as_ref(), body.as_slice());

    // The same certificate supplied as a PEM file (`--forward-ca` / `--ca`).
    let dir = tempfile::tempdir().expect("tempdir");
    let ca = dir.path().join("dev-ca.pem");
    std::fs::write(&ca, &target.cert_pem).expect("write ca");
    let from_file = build_client(Some(&ca)).expect("client from pem");
    let ok = send(&from_file, &uri, "POST", &headers, body.clone(), timeout).await;
    assert_eq!((ok.status_code, ok.error), (201, None));

    // An untrusted self-signed certificate is a gateway failure, never a silent success.
    let untrusted = client_with_roots(RootCertStore::empty()).expect("client");
    let rejected = send(&untrusted, &uri, "POST", &headers, body, timeout).await;
    assert_eq!(rejected.status_code, 502);
    let error = rejected.error.expect("tls error");
    assert!(error.to_lowercase().contains("certificate"), "{error}");
}

#[tokio::test]
async fn reads_response_bodies_and_maps_timeouts_over_plain_http() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(async |req: Request<Incoming>| {
                    if req.uri().path() == "/slow" {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"seen"))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let client = build_client(None).expect("client");
    let headers = BTreeMap::new();

    let fast = parse_target_url(&format!("http://{addr}/fast")).expect("uri");
    let ok = send(
        &client,
        &fast,
        "POST",
        &headers,
        b"{}".to_vec(),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        (ok.status_code, ok.body.as_ref()),
        (200, b"seen".as_slice())
    );

    let slow = parse_target_url(&format!("http://{addr}/slow")).expect("uri");
    let late = send(
        &client,
        &slow,
        "POST",
        &headers,
        Vec::new(),
        Duration::from_millis(100),
    )
    .await;
    assert_eq!(late.status_code, 504);
}
