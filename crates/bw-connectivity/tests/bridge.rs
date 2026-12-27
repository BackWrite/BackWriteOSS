// SPDX-License-Identifier: Apache-2.0
// Disposable TLS peers test actual bytes and authentication, not a claimed database qualification.
use bw_connectivity::{check_gateway_ip, Bridge, BridgeOptions, Target, TlsMode};
use std::{io::BufReader, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn target(address: SocketAddr, mode: TlsMode) -> Target {
    Target {
        host: address.ip().to_string(),
        port: address.port(),
        server_name: "gateway.test".into(),
        tls_mode: mode,
        ca_file: Some(fixture("ca.pem")),
        client_cert: None,
        client_key: None,
        allow_loopback: true,
    }
}

#[allow(deprecated)] // Same pinned ring provider as the production bridge.
fn acceptor(require_client: bool) -> TlsAcceptor {
    let certs = rustls_pemfile::certs(&mut BufReader::new(
        std::fs::File::open(fixture("gateway.pem")).unwrap(),
    ))
    .collect::<std::io::Result<Vec<_>>>()
    .unwrap();
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        std::fs::File::open(fixture("gateway.key")).unwrap(),
    ))
    .unwrap()
    .unwrap();
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap();
    let builder = if require_client {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut BufReader::new(
            std::fs::File::open(fixture("ca.pem")).unwrap(),
        )) {
            roots.add(cert.unwrap()).unwrap();
        }
        builder.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()
            .unwrap(),
        )
    } else {
        builder.with_no_client_auth()
    };
    TlsAcceptor::from(Arc::new(builder.with_single_cert(certs, key).unwrap()))
}

async fn bridge(
    target: Target,
    options: BridgeOptions,
) -> (
    SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let bridge = Bridge::bind(target, options).await.unwrap();
    let address = bridge.local_addr().unwrap();
    assert!(address.ip().is_loopback());
    let (stop, done) = oneshot::channel();
    let task = tokio::spawn(bridge.run(async {
        let _ = done.await;
    }));
    (address, stop, task)
}

#[test]
fn egress_denies_metadata_local_and_mapped_aliases() {
    for address in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.2",
        "::127.0.0.1",
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::254",
    ] {
        assert!(
            check_gateway_ip(address.parse().unwrap(), false).is_err(),
            "{address}"
        );
    }
    for address in [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "fe80::1",
        "100.100.100.200",
        "fd00:ec2::254",
    ] {
        assert!(
            check_gateway_ip(address.parse().unwrap(), true).is_err(),
            "{address}"
        );
    }
    for address in ["127.0.0.1", "::1"] {
        assert!(check_gateway_ip(address.parse().unwrap(), true).is_ok());
    }
    for address in ["10.20.0.1", "192.168.2.2", "fd12::1", "203.0.113.1"] {
        assert!(check_gateway_ip(address.parse().unwrap(), false).is_ok());
    }
}

#[tokio::test]
async fn transfers_native_bytes_over_verified_tls_and_cleans_up_on_shutdown() {
    timeout(Duration::from_secs(10), async {
        for mode in [TlsMode::Direct, TlsMode::Postgres] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = target(listener.local_addr().unwrap(), mode);
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                if matches!(mode, TlsMode::Postgres) {
                    let mut packet = [0; 8];
                    stream.read_exact(&mut packet).await.unwrap();
                    assert_eq!(packet, [0, 0, 0, 8, 4, 210, 22, 47]);
                    stream.write_all(b"S").await.unwrap();
                }
                let mut stream = acceptor(false).accept(stream).await.unwrap();
                assert_eq!(
                    stream.get_ref().1.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                );
                let mut bytes = [0; 8];
                stream.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"DB\0bytes");
                stream.write_all(b"result\0\xff").await.unwrap();
                let mut one = [0];
                // Dropping a bridge closes the active remote socket, even when the client stays open.
                assert!(!matches!(stream.read(&mut one).await, Ok(n) if n > 0));
            });
            let (address, stop, task) = bridge(target, BridgeOptions::default()).await;
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(b"DB\0bytes").await.unwrap();
            let mut result = [0; 8];
            client.read_exact(&mut result).await.unwrap();
            assert_eq!(&result, b"result\0\xff");
            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
            server.await.unwrap();
            assert!(TcpStream::connect(address).await.is_err());
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_wrong_certificate_name_before_forwarding_payload() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut target = target(listener.local_addr().unwrap(), TlsMode::Direct);
        target.server_name = "wrong.test".into();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            assert!(acceptor(false).accept(socket).await.is_err());
        });
        let (address, stop, task) = bridge(target, BridgeOptions::default()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(b"must-not-leak").await.unwrap();
        assert!(!matches!(client.read(&mut [0]).await, Ok(n) if n > 0));
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn requires_trusted_ca_and_supports_mutual_tls() {
    timeout(Duration::from_secs(10), async {
        for trusted in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut target = target(listener.local_addr().unwrap(), TlsMode::Direct);
            target.client_cert = Some(fixture("gateway.pem"));
            target.client_key = Some(fixture("gateway.key"));
            if !trusted {
                target.ca_file = None;
            }
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let stream = acceptor(true).accept(stream).await;
                if trusted {
                    let mut stream = stream.unwrap();
                    assert!(stream.get_ref().1.peer_certificates().is_some());
                    let byte = stream.read_u8().await.unwrap();
                    stream.write_u8(byte).await.unwrap();
                } else {
                    assert!(stream.is_err());
                }
            });
            let (address, stop, task) = bridge(target, BridgeOptions::default()).await;
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_u8(42).await.unwrap();
            if trusted {
                assert_eq!(client.read_u8().await.unwrap(), 42);
            } else {
                assert!(client.read_u8().await.is_err());
            }
            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
            server.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn postgres_tls_refusal_never_forwards_plaintext() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target(listener.local_addr().unwrap(), TlsMode::Postgres);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 8];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(b"N").await.unwrap();
            assert_eq!(stream.read(&mut [0; 32]).await.unwrap(), 0);
        });
        let (address, stop, task) = bridge(target, BridgeOptions::default()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(b"secret").await.unwrap();
        assert!(!matches!(client.read(&mut [0]).await, Ok(n) if n > 0));
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn limits_connections_and_times_out_stalled_handshakes() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target(listener.local_addr().unwrap(), TlsMode::Postgres);
        let options = BridgeOptions {
            max_connections: 1,
            handshake_timeout: Duration::from_millis(300),
            ..BridgeOptions::default()
        };
        let (address, stop, task) = bridge(target, options).await;
        let mut first = TcpStream::connect(address).await.unwrap();
        let (mut stalled, _) = listener.accept().await.unwrap();
        let mut request = [0; 8];
        stalled.read_exact(&mut request).await.unwrap();
        // First owns the permit before the second local socket is accepted.
        let mut second = TcpStream::connect(address).await.unwrap();
        assert_eq!(second.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(stalled.read(&mut [0]).await.unwrap(), 0);
        let third = TcpStream::connect(address).await.unwrap();
        let _ = listener.accept().await.unwrap(); // Capacity returns after timeout.
        drop(third);
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn validates_bounds_and_certificate_pairs_before_binding() {
    let target = target("127.0.0.1:1234".parse().unwrap(), TlsMode::Direct);
    assert!(Bridge::bind(
        target.clone(),
        BridgeOptions {
            max_connections: 0,
            ..BridgeOptions::default()
        }
    )
    .await
    .is_err());
    let mut invalid = target.clone();
    invalid.client_cert = Some(fixture("gateway.pem"));
    assert!(Bridge::bind(invalid, BridgeOptions::default())
        .await
        .is_err());
    let mut invalid = target.clone();
    invalid.ca_file = Some(fixture("absent.pem"));
    assert!(Bridge::bind(invalid, BridgeOptions::default())
        .await
        .is_err());
    let mut invalid = target;
    invalid.server_name = "not a hostname".into();
    assert!(Bridge::bind(invalid, BridgeOptions::default())
        .await
        .is_err());
}

#[tokio::test]
async fn enforces_hard_session_lifetime_after_a_successful_handshake() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target(listener.local_addr().unwrap(), TlsMode::Direct);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor(false).accept(stream).await.unwrap();
            let byte = stream.read_u8().await.unwrap();
            stream.write_u8(byte).await.unwrap();
            assert!(!matches!(stream.read(&mut [0]).await, Ok(n) if n > 0));
        });
        let options = BridgeOptions {
            max_session: Duration::from_millis(200),
            ..BridgeOptions::default()
        };
        let (address, stop, task) = bridge(target, options).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_u8(12).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 12);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        server.await.unwrap();
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn loopback_requires_explicit_opt_in_before_any_dial() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut target = target(listener.local_addr().unwrap(), TlsMode::Direct);
        target.allow_loopback = false;
        let (address, stop, task) = bridge(target, BridgeOptions::default()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mutual_tls_rejects_missing_client_identity() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target(listener.local_addr().unwrap(), TlsMode::Direct);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            assert!(acceptor(true).accept(stream).await.is_err());
        });
        let (address, stop, task) = bridge(target, BridgeOptions::default()).await;
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(b"not-authorized").await.unwrap();
        assert!(!matches!(client.read(&mut [0]).await, Ok(n) if n > 0));
        server.await.unwrap();
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
