//! Public length-prefixed adapters use a different envelope from peer frames.
use std::time::Duration;

use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use yggdrasil_link::{
    Link, LinkConfig, LinkError, QuicLink, TcpLink, TlsClientLink, TlsServerLink,
    create_client_endpoint, create_insecure_client_config, create_server_config,
    create_server_endpoint,
};
use yggdrasil_types::PublicKey;

fn config() -> LinkConfig {
    LinkConfig {
        max_message_size: 257,
        ..Default::default()
    }
}

async fn exchange(a: &dyn Link, b: &dyn Link) {
    assert!(a.info().outbound);
    assert!(!b.info().outbound);
    for len in [0, 1, 256, 257] {
        let data = vec![3; len];
        a.send(&data).await.unwrap();
        assert_eq!(b.recv().await.unwrap(), data);
        b.send(&data).await.unwrap();
        assert_eq!(a.recv().await.unwrap(), data);
    }
    assert!(matches!(
        a.send(&[0; 258]).await,
        Err(LinkError::MessageTooLarge {
            size: 258,
            max: 257
        })
    ));
    // Starting a read must not prevent sending the request that will
    // produce its reply. This also checks concurrent TLS reads and writes.
    let mut reply = a.recv();
    assert!(futures::poll!(&mut reply).is_pending());
    a.send(b"request").await.unwrap();
    assert_eq!(b.recv().await.unwrap(), b"request");
    b.send(b"reply").await.unwrap();
    assert_eq!(reply.await.unwrap(), b"reply");

    let mut first = a.recv();
    let mut queued = a.recv();
    assert!(futures::poll!(&mut first).is_pending());
    assert!(futures::poll!(&mut queued).is_pending());
    a.close().await.unwrap();
    assert!(matches!(first.await, Err(LinkError::Closed)));
    assert!(matches!(queued.await, Err(LinkError::Closed)));
    assert!(!a.is_connected());
    assert!(matches!(a.recv().await, Err(LinkError::Closed)));
    assert!(matches!(a.send(&[0; 258]).await, Err(LinkError::Closed)));
}

#[tokio::test]
async fn tcp_adapters_exchange_in_both_directions() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = TcpLink::connect(
        listener.local_addr().unwrap(),
        PublicKey::default(),
        config(),
    )
    .await
    .unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let b = TcpLink::new(stream, PublicKey::default(), false, config()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), exchange(&a, &b))
        .await
        .unwrap();
}

#[tokio::test]
async fn closing_a_tcp_adapter_interrupts_an_incomplete_frame() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let link = TcpLink::connect(
        listener.local_addr().unwrap(),
        PublicKey::default(),
        config(),
    )
    .await
    .unwrap();
    let (mut socket, _) = listener.accept().await.unwrap();
    socket.write_all(&[0, 2, 42]).await.unwrap();
    let mut receive = link.recv();
    assert!(futures::poll!(&mut receive).is_pending());
    tokio::time::timeout(Duration::from_secs(2), async {
        link.close().await.unwrap();
        assert!(matches!(receive.await, Err(LinkError::Closed)));
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .expect("close must not wait for data from the peer");
}

#[tokio::test]
async fn tcp_length_prefix_and_read_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let link = TcpLink::connect(
        listener.local_addr().unwrap(),
        PublicKey::default(),
        config(),
    )
    .await
    .unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    link.send(&[7; 256]).await.unwrap();
    let mut frame = [0; 258];
    stream.read_exact(&mut frame).await.unwrap();
    assert_eq!(&frame[..2], [1, 0]);
    assert_eq!(&frame[2..], [7; 256]);
    stream.write_all(&[0, 0, 1, 2]).await.unwrap();
    assert_eq!(link.recv().await.unwrap(), Vec::<u8>::new());
    let result = tokio::time::timeout(Duration::from_secs(1), link.recv())
        .await
        .unwrap();
    assert!(matches!(
        result,
        Err(LinkError::MessageTooLarge {
            size: 258,
            max: 257
        })
    ));
}

#[tokio::test]
async fn tls_adapters_exchange_in_both_directions() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let acceptor =
        TlsAcceptor::from(create_server_config(cert.cert.der().clone(), key.into()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TlsClientLink::connect(
        addr,
        PublicKey::default(),
        config(),
        create_insecure_client_config(),
        "localhost",
    );
    let server = async {
        let (tcp, remote) = listener.accept().await.unwrap();
        TlsServerLink::new(
            acceptor.accept(tcp).await.unwrap(),
            PublicKey::default(),
            remote,
            addr,
            config(),
        )
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, server) = tokio::join!(client, server);
        exchange(&client.unwrap(), &server).await;
    })
    .await
    .unwrap();
}

async fn quic_pair() -> (
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let bind = "127.0.0.1:0".parse().unwrap();
    let server = create_server_endpoint(bind, cert.cert.der().clone(), key.into()).unwrap();
    let client = create_client_endpoint(bind).unwrap();
    let dial = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (outbound, inbound) = tokio::join!(dial, async { server.accept().await.unwrap().await });
    (client, server, outbound.unwrap(), inbound.unwrap())
}

#[tokio::test]
async fn quic_links_keep_direction_addresses_and_limits_on_both_sides() {
    tokio::time::timeout(Duration::from_secs(10), async {
        // The caller controls the flag even when opening the stream.
        for outbound in [true, false] {
            let (_client, _server, dial, accept) = quic_pair().await;
            let dial_addr = dial.remote_address();
            let accept_addr = accept.remote_address();
            let a = QuicLink::new(dial, PublicKey::default(), outbound, config())
                .await
                .unwrap();
            a.send(b"first").await.unwrap();
            let b = QuicLink::accept(accept, PublicKey::default(), config())
                .await
                .unwrap();
            assert_eq!(b.recv().await.unwrap(), b"first");
            assert_eq!(a.info().outbound, outbound);
            assert!(!b.info().outbound);
            for (link, addr) in [(&a, dial_addr), (&b, accept_addr)] {
                assert_eq!(link.info().link_type, "quic");
                assert_eq!(link.info().remote_addr, addr);
                assert_eq!(link.connection().remote_address(), addr);
                assert_eq!(link.info().local_addr.port(), 0);
                assert!(matches!(
                    link.send(&[0; 258]).await,
                    Err(LinkError::MessageTooLarge {
                        size: 258,
                        max: 257
                    })
                ));
            }
            let mut reply = a.recv();
            assert!(futures::poll!(&mut reply).is_pending());
            a.send(&[]).await.unwrap();
            assert!(b.recv().await.unwrap().is_empty());
            b.send(&[7; 257]).await.unwrap();
            assert_eq!(reply.await.unwrap(), [7; 257]);
            a.close().await.unwrap();
            assert!(!a.is_connected());
            assert!(matches!(a.recv().await, Err(LinkError::Closed)));
            assert!(matches!(a.send(&[]).await, Err(LinkError::Closed)));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_adapter_resumes_an_interrupted_frame_and_recognizes_stream_end() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let bytes = b"\0\x03abc\0\0\0\x01d";
        for cut in 1..5 {
            let (_client, _server, outbound, inbound) = quic_pair().await;
            let (mut sender, _reply) = outbound.open_bi().await.unwrap();
            // QUIC only exposes the stream once data arrives.
            sender.write_all(&bytes[..cut]).await.unwrap();
            let receiver = QuicLink::accept(inbound, PublicKey::default(), config())
                .await
                .unwrap();
            {
                let mut read = receiver.recv();
                assert!(futures::poll!(&mut read).is_pending());
            }
            sender.write_all(&bytes[cut..]).await.unwrap();
            sender.finish().unwrap();
            assert_eq!(receiver.recv().await.unwrap(), b"abc", "cut {cut}");
            assert!(receiver.recv().await.unwrap().is_empty());
            assert_eq!(receiver.recv().await.unwrap(), b"d");
            assert!(matches!(receiver.recv().await, Err(LinkError::Closed)));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_stream_reset_preserves_the_transport_error() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_client, _server, outbound, inbound) = quic_pair().await;
        let (mut sender, _reply) = outbound.open_bi().await.unwrap();
        sender.write_all(b"\0\x01a").await.unwrap();
        let link = QuicLink::accept(inbound, PublicKey::default(), config())
            .await
            .unwrap();
        assert_eq!(link.recv().await.unwrap(), b"a");
        sender.reset(19u32.into()).unwrap();
        let Err(LinkError::Io(error)) = link.recv().await else {
            panic!("expected a QUIC stream reset");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert!(
            matches!(error.get_ref().unwrap().downcast_ref::<quinn::ReadError>(),
            Some(quinn::ReadError::Reset(code)) if *code == 19u32.into())
        );
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_adapters_exchange_in_both_directions() {
    let (a, b) = tokio::net::UnixStream::pair().unwrap();
    let a = yggdrasil_link::UnixLink::new(a, PublicKey::default(), true, config());
    let b = yggdrasil_link::UnixLink::new(b, PublicKey::default(), false, config());
    tokio::time::timeout(Duration::from_secs(5), exchange(&a, &b))
        .await
        .unwrap();
}

#[tokio::test]
async fn an_oversized_setting_cannot_wrap_the_wire_length() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = LinkConfig {
        max_message_size: 100_000,
        ..Default::default()
    };
    let link = TcpLink::connect(listener.local_addr().unwrap(), PublicKey::default(), config)
        .await
        .unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    let large = vec![42; 65_536];
    let result = tokio::time::timeout(Duration::from_secs(3), link.send(&large))
        .await
        .unwrap();
    assert!(matches!(
        result,
        Err(LinkError::MessageTooLarge {
            size: 65_536,
            max: 65_535
        })
    ));
    let (sent, frame) = tokio::join!(link.send(&large[..65_535]), async {
        let mut frame = vec![0; 65_537];
        stream.read_exact(&mut frame).await.unwrap();
        frame
    });
    sent.unwrap();
    assert_eq!(&frame[..2], [0xff, 0xff]);
    assert_eq!(&frame[2..], &large[..65_535]);
}
