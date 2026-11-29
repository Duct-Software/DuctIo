// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
use duct_ffi as ffi;
use ductio::{
    duct_ct_equal, duct_hmac_sha256, duct_random_bytes, DuctConnCounters, DuctCustomWire,
    DuctDialId, DuctEngine, DuctError, DuctFrameAction, DuctFrameCtx, DuctHandler, DuctInterHost,
    DuctNoiseKeypair, DuctParseResult, DuctProto, DuctResult, DuctSession,
    DUCT_SESSION_TIMER_KEYS,
};
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    sync::{
        mpsc::{self, Sender},
        Arc, Mutex,
    },
    time::Duration,
};

#[cfg(feature = "tls-openssl")]
#[test]
fn tls_server_echoes_to_openssl_client() {
    use ductio::DuctTlsWire;
    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        ssl::{SslConnector, SslContextBuilder, SslMethod, SslVerifyMode},
        x509::{X509NameBuilder, X509},
    };

    let _serial = TEST_ENGINE.lock().unwrap();
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate
        .set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
        .unwrap();
    certificate
        .set_not_after(Asn1Time::days_from_now(1).unwrap().as_ref())
        .unwrap();
    certificate.sign(&key, MessageDigest::sha256()).unwrap();
    let mut context = SslContextBuilder::new(SslMethod::tls_server()).unwrap();
    context.set_certificate(&certificate.build()).unwrap();
    context.set_private_key(&key).unwrap();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let (tx, rx) = mpsc::channel();
    let protocol = engine.add_proto(
        DuctProto::tls_server(
            "tls-echo",
            DuctTlsWire::server(context.build()).unwrap(),
            Arc::new(Echo(tx)),
        )
        .unwrap(),
    );
    let mut listener = engine
        .bind_tcp(
            protocol,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap();
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    let stream = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, listener.port())).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut stream = connector.build().connect("localhost", stream).unwrap();
    stream.write_all(b"tls-wire").unwrap();
    let mut received = [0_u8; 8];
    stream.read_exact(&mut received).unwrap();
    assert_eq!(&received, b"tls-wire");
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        Event::Open(_)
    ));
    assert!(
        matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Frame(ref p) if p == b"tls-wire")
    );
    drop(stream);
    engine.close_listener(&mut listener).unwrap();
    engine.stop().unwrap();
}

static TEST_ENGINE: Mutex<()> = Mutex::new(());

#[derive(Debug)]
enum Event {
    Open(DuctSession),
    PeerKey,
    Frame(Vec<u8>),
    Close(u8),
    Join(u32),
    Timer(u32),
}

struct Echo(Sender<Event>);
impl DuctHandler for Echo {
    fn on_open(&self, tok: DuctSession) {
        let _ = self.0.send(Event::Open(tok));
    }
    fn on_frame(&self, _tok: DuctSession, ctx: &DuctFrameCtx<'_>) -> DuctFrameAction {
        let _ = self.0.send(Event::Frame(ctx.payload.to_vec()));
        DuctFrameAction::Accept(Some(ctx.payload.to_vec()))
    }
    fn on_peer_key(&self, _tok: DuctSession, _key: &[u8]) -> bool {
        let _ = self.0.send(Event::PeerKey);
        true
    }
    fn on_close(&self, _tok: DuctSession, reason: u8) {
        let _ = self.0.send(Event::Close(reason));
    }
    fn on_conn_join(&self, _tok: DuctSession, conn_id: u32) {
        let _ = self.0.send(Event::Join(conn_id));
    }
    fn on_timer(&self, _tok: DuctSession, key: u32) -> Option<Vec<u8>> {
        let _ = self.0.send(Event::Timer(key));
        None
    }
}

struct Client(Sender<Event>);
impl DuctHandler for Client {
    fn on_open(&self, tok: DuctSession) {
        let _ = self.0.send(Event::Open(tok));
    }
    fn on_frame(&self, _tok: DuctSession, ctx: &DuctFrameCtx<'_>) -> DuctFrameAction {
        let _ = self.0.send(Event::Frame(ctx.payload.to_vec()));
        DuctFrameAction::Accept(None)
    }
    fn on_peer_key(&self, _tok: DuctSession, _key: &[u8]) -> bool {
        let _ = self.0.send(Event::PeerKey);
        true
    }
    fn on_close(&self, _tok: DuctSession, reason: u8) {
        let _ = self.0.send(Event::Close(reason));
    }
    fn on_conn_join(&self, _tok: DuctSession, conn_id: u32) {
        let _ = self.0.send(Event::Join(conn_id));
    }
}

struct DialFailure(Sender<(DuctDialId, i32)>);
impl DuctHandler for DialFailure {
    fn on_dial_error(&self, id: DuctDialId, code: i32) {
        let _ = self.0.send((id, code));
    }
}

struct PacketSink(Sender<(DuctSession, u32, Vec<u8>)>);
impl DuctInterHost for PacketSink {
    fn on_packet_out(&self, token: DuctSession, conn_id: u32, packet: Vec<u8>) {
        let _ = self.0.send((token, conn_id, packet));
    }
}

struct TwoByteLength;
impl DuctCustomWire for TwoByteLength {
    fn header_size(&self) -> usize {
        2
    }
    fn max_frame(&self) -> usize {
        64 * 1024
    }
    fn parse(&self, input: &[u8]) -> DuctParseResult {
        if input.len() < 2 {
            return DuctParseResult::Need(2);
        }
        let len = u16::from_be_bytes([input[0], input[1]]) as usize;
        if len > self.max_frame() {
            return DuctParseResult::Invalid { discard: 2 };
        }
        let total = 2 + len;
        if input.len() < total {
            return DuctParseResult::Need(total);
        }
        DuctParseResult::Frame {
            consumed: total,
            payload_len: len,
            flags: 0,
            stream_id: 0,
        }
    }
    fn pack_header(
        &self,
        payload: &[u8],
        _flags: u8,
        _stream_id: u32,
        out: &mut [u8],
    ) -> DuctResult<usize> {
        let len: u16 = payload
            .len()
            .try_into()
            .map_err(|_| DuctError::InvalidInput)?;
        if out.len() < 2 {
            return Err(DuctError::InvalidInput);
        }
        out[..2].copy_from_slice(&len.to_be_bytes());
        Ok(2)
    }
}

fn is_retryable_native(rc: i32) -> bool {
    rc == ffi::duct_result_rc_again || rc == ffi::duct_result_rc_no_memory
}

#[test]
fn sealed_tcp_echo_and_stop() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server_keys = DuctNoiseKeypair::from_private([7u8; 32]).unwrap();
    let client_keys = DuctNoiseKeypair::from_private([9u8; 32]).unwrap();
    let server_public = server_keys.public_key();
    let responder = server_keys
        .into_wire(None, [0; 32], false, false)
        .unwrap()
        .verify_with(|_| true);
    let initiator = client_keys
        .into_wire(Some(server_public), [0; 32], true, false)
        .unwrap();
    let server = engine.add_proto(DuctProto::sealed("server", responder, Arc::new(Echo(stx))).unwrap());
    let client =
        engine.add_proto(DuctProto::sealed("client", initiator, Arc::new(Client(ctx))).unwrap());
    let port = engine
        .listen_tcp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_tcp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        )
        .unwrap();
    let token = match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
        Event::Open(t) => t,
        _ => panic!("expected open"),
    };
    for rx in [&crx, &srx] {
        let mut seen = false;
        for _ in 0..3 {
            if matches!(
                rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                Event::PeerKey
            ) {
                seen = true;
                break;
            }
        }
        assert!(seen);
    }
    engine.post(token, b"ductio-rust-sealed".to_vec()).unwrap();
    assert!(
        matches!(crx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Frame(ref p) if p == b"ductio-rust-sealed")
    );
    let burst = vec![0x5a; 16 * 1024];
    for _ in 0..64 {
        engine.post(token, burst.clone()).unwrap();
    }
    engine.close(token).unwrap();
    engine.stop().unwrap();
}

fn sealed_tcp_bulk(window: u64, batches: u64) {
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server_keys = DuctNoiseKeypair::from_private([17u8; 32]).unwrap();
    let client_keys = DuctNoiseKeypair::from_private([19u8; 32]).unwrap();
    let responder = server_keys
        .into_wire(None, [0; 32], false, false)
        .unwrap()
        .verify_with(|_| true);
    let initiator = client_keys
        .into_wire(
            Some(DuctNoiseKeypair::from_private([17u8; 32]).unwrap().public_key()),
            [0; 32],
            true,
            false,
        )
        .unwrap();
    let server =
        engine.add_proto(DuctProto::sealed("bulk-server", responder, Arc::new(Echo(stx))).unwrap());
    let client =
        engine.add_proto(DuctProto::sealed("bulk-client", initiator, Arc::new(Client(ctx))).unwrap());
    let port = engine
        .listen_tcp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_tcp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        )
        .unwrap();
    let token = loop {
        match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
                Event::Open(token) => break token,
                Event::Close(r) => panic!("bulk session closed before open: {r}"),
                _ => {}
            }
        };
        for rx in [&crx, &srx] {
            loop {
                match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                    Event::PeerKey => break,
                    Event::Close(r) => panic!("bulk session closed before authentication: {r}"),
                    _ => {}
                }
            }
        }
        for batch in 0..batches {
            let frame_size = if batch < batches / 2 { 4000 } else { 15000 };
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            for index in 0..window {
                let sequence = batch * window + index;
                let mut payload = vec![0x5a; frame_size];
                payload[..8].copy_from_slice(&sequence.to_be_bytes());
                loop {
                    match engine.post(token, payload.clone()) {
                        Ok(()) => break,
                        Err(DuctError::Native(rc)) if is_retryable_native(rc) => {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "native queue did not drain: sequence={}, echoes={}",
                                sequence,
                                crx.try_iter()
                                    .filter(|e| matches!(e, Event::Frame(_)))
                                    .count()
                            );
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(error) => {
                            let ce: Vec<_> = crx.try_iter().filter(|e| !matches!(e, Event::Frame(_))).collect();
                            let se: Vec<_> = srx.try_iter().filter(|e| !matches!(e, Event::Frame(_))).collect();
                            panic!("bulk post {sequence}: {error}; client={ce:?}; server={se:?}");
                        }
                    }
                }
            }
            for index in 0..window {
                let expected = batch * window + index;
                loop {
                    match crx
                        .recv_timeout(Duration::from_secs(10))
                        .unwrap_or_else(|error| {
                            panic!(
                                "echo timeout at {expected}: {error:?}, server_frames={}",
                                srx.try_iter()
                                    .filter(|e| matches!(e, Event::Frame(_)))
                                    .count()
                            )
                        }) {
                        Event::Frame(frame) => {
                            assert_eq!(frame.len(), frame_size);
                            assert_eq!(u64::from_be_bytes(frame[..8].try_into().unwrap()), expected);
                            break;
                        }
                        Event::Close(r) => panic!("bulk session closed at frame {expected}: {r}"),
                        _ => {}
                    }
                }
            }
        }
    engine.stop().unwrap();
}

#[test]
fn sealed_tcp_bulk_delivers_every_frame() {
    sealed_tcp_bulk(128, 32);
}

#[test]
fn sealed_tcp_large_window_drains_without_application_reads() {
    use std::sync::atomic::{AtomicU64, Ordering};
    struct PacedClient {
        inner: Client,
        frontier: Arc<AtomicU64>,
    }
    impl DuctHandler for PacedClient {
        fn on_open(&self, tok: DuctSession) {
            self.inner.on_open(tok);
        }
        fn on_frame(&self, tok: DuctSession, ctx: &DuctFrameCtx<'_>) -> DuctFrameAction {
            self.inner.on_frame(tok, ctx)
        }
        fn on_peer_key(&self, tok: DuctSession, key: &[u8]) -> bool {
            self.inner.on_peer_key(tok, key)
        }
        fn on_close(&self, tok: DuctSession, reason: u8) {
            self.inner.on_close(tok, reason);
        }
        fn on_send_done(
            &self,
            _tok: DuctSession,
            _conn_id: u32,
            frontier: u64,
            _result: i32,
        ) {
            self.frontier.store(frontier, Ordering::Release);
        }
    }

    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let frontier = Arc::new(AtomicU64::new(0));
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server_keys = DuctNoiseKeypair::from_private([17u8; 32]).unwrap();
    let client_keys = DuctNoiseKeypair::from_private([19u8; 32]).unwrap();
    let responder = server_keys
        .into_wire(None, [0; 32], false, false)
        .unwrap()
        .verify_with(|_| true);
    let initiator = client_keys
        .into_wire(
            Some(
                DuctNoiseKeypair::from_private([17u8; 32])
                    .unwrap()
                    .public_key(),
            ),
            [0; 32],
            true,
            false,
        )
        .unwrap();
    let server = engine.add_proto(
        DuctProto::sealed("large-win-s", responder, Arc::new(Echo(stx))).unwrap(),
    );
    let client = engine.add_proto(
        DuctProto::sealed(
            "large-win-c",
            initiator,
            Arc::new(PacedClient {
                inner: Client(ctx),
                frontier: frontier.clone(),
            }),
        )
        .unwrap(),
    );
    let port = engine
        .listen_tcp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_tcp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        )
        .unwrap();
    let token = loop {
        match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
            Event::Open(token) => break token,
            Event::Close(r) => panic!("large-window session closed before open: {r}"),
            _ => {}
        }
    };
    for rx in [&crx, &srx] {
        loop {
            match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                Event::PeerKey => break,
                Event::Close(r) => panic!("large-window session closed before authentication: {r}"),
                _ => {}
            }
        }
    }
    const WINDOW: u64 = 4096;
    const INFLIGHT_CAP: u64 = 128; // Under C's DUCT_CONN_RETRY_TX_NODES (192).
    let mut submitted = 0u64;
    for batch in 0..2u64 {
        let frame_size = if batch == 0 { 4000 } else { 15000 };
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        for index in 0..WINDOW {
            let sequence = batch * WINDOW + index;
            while submitted - frontier.load(Ordering::Acquire) >= INFLIGHT_CAP {
                assert!(
                    std::time::Instant::now() < deadline,
                    "send_done frontier stalled at {} (submitted {submitted})",
                    frontier.load(Ordering::Acquire)
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            let mut payload = vec![0x5a; frame_size];
            payload[..8].copy_from_slice(&sequence.to_be_bytes());
            engine.post_to(token, 0, payload, true).unwrap();
            submitted += 1;
        }
        for index in 0..WINDOW {
            let expected = batch * WINDOW + index;
            loop {
                match crx.recv_timeout(Duration::from_secs(10)).unwrap() {
                    Event::Frame(frame) => {
                        assert_eq!(frame.len(), frame_size);
                        assert_eq!(u64::from_be_bytes(frame[..8].try_into().unwrap()), expected);
                        break;
                    }
                    Event::Close(r) => panic!("large-window session closed at frame {expected}: {r}"),
                    _ => {}
                }
            }
        }
    }
    engine.stop().unwrap();
}

#[test]
fn sealed_tcp_two_concurrent_sessions_deliver_bulk() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server_keys = DuctNoiseKeypair::from_private([27u8; 32]).unwrap();
    let client_keys = DuctNoiseKeypair::from_private([29u8; 32]).unwrap();
    let server_public = server_keys.public_key();
    let server = engine.add_proto(
        DuctProto::sealed(
            "multi-server",
            server_keys
                .into_wire(None, [0; 32], false, false)
                .unwrap()
                .verify_with(|_| true),
            Arc::new(Echo(stx)),
        )
        .unwrap(),
    );
    let client = engine.add_proto(
        DuctProto::sealed(
            "multi-client",
            client_keys
                .into_wire(Some(server_public), [0; 32], true, false)
                .unwrap(),
            Arc::new(Client(ctx)),
        )
        .unwrap(),
    );
    let port = engine
        .listen_tcp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    let mut tokens = Vec::new();
    for _ in 0..2 {
        engine
            .dial_tcp(
                client,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            )
            .unwrap();
        loop {
            match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
                Event::Open(token) => {
                    tokens.push(token);
                    break;
                }
                Event::Close(_) => panic!("multi-session closed before open"),
                _ => {}
            }
        }
        for rx in [&crx, &srx] {
            loop {
                match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                    Event::PeerKey => break,
                    Event::Close(_) => panic!("multi-session closed before authentication"),
                    _ => {}
                }
            }
        }
    }
    for batch in 0..16u64 {
        let frame_size = if batch < 8 { 4000 } else { 15000 };
        for index in 0..64u64 {
            let sequence = batch * 64 + index;
            for (channel, token) in tokens.iter().enumerate() {
                let mut payload = vec![0x5a; frame_size];
                payload[0] = channel as u8;
                payload[1..9].copy_from_slice(&sequence.to_be_bytes());
                loop {
                    match engine.post(*token, payload.clone()) {
                        Ok(()) => break,
                        Err(DuctError::Native(rc)) if is_retryable_native(rc) => {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(error) => panic!("multi-session post {sequence}: {error}"),
                    }
                }
            }
        }
        let mut seen = std::collections::HashSet::new();
        while seen.len() < 128 {
            match crx.recv_timeout(Duration::from_secs(10)).unwrap() {
                Event::Frame(frame) => {
                    assert_eq!(frame.len(), frame_size);
                    let channel = frame[0];
                    let sequence = u64::from_be_bytes(frame[1..9].try_into().unwrap());
                    assert!(channel < 2);
                    assert!((batch * 64..(batch + 1) * 64).contains(&sequence));
                    assert!(seen.insert((channel, sequence)), "duplicate echo");
                }
                Event::Close(_) => panic!("multi-session closed during bulk"),
                _ => {}
            }
        }
    }
    engine.stop().unwrap();
}

#[test]
fn engine_is_singleton_and_drop_releases_it() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let engine = DuctEngine::launch(1, 1).unwrap();
    assert!(matches!(
        DuctEngine::launch(1, 1),
        Err(DuctError::AlreadyRunning)
    ));
    drop(engine);
    assert!(DuctEngine::launch(1, 1).is_ok());
}

#[test]
fn error_display_decodes_native_result_name() {
    let msg = DuctError::Native(ffi::duct_result_rc_closed).to_string();
    assert!(msg.contains("rc_closed"), "unexpected message: {msg}");
}

#[test]
fn generated_noise_identity_has_a_public_key() {
    let pair = DuctNoiseKeypair::generate().unwrap();
    assert_ne!(pair.public_key(), [0; 32]);
}

#[test]
fn failed_dial_is_correlated_without_session_state() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let (tx, rx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let protocol = engine.add_proto(
        DuctProto::plain("failed-dial", 0, Arc::new(DialFailure(tx))).unwrap(),
    );
    let id = engine.dial_tcp(protocol, addr).unwrap();
    let (reported, code) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(reported, id);
    assert_ne!(code, 0);
    engine.stop().unwrap();
}

#[test]
fn udp_datagram_echo_and_listener_revocation() {
    struct MetadataEcho {
        echo: Echo,
        info: Sender<(u32, u8, DuctConnCounters)>,
    }
    impl DuctHandler for MetadataEcho {
        fn on_open(&self, token: DuctSession) {
            self.echo.on_open(token);
        }
        fn on_frame(&self, token: DuctSession, ctx: &DuctFrameCtx<'_>) -> DuctFrameAction {
            self.info
                .send((ctx.conn_id, ctx.flags, ctx.counters))
                .unwrap();
            self.echo.on_frame(token, ctx)
        }
    }
    let _serial = TEST_ENGINE.lock().unwrap();
    let (itx, irx) = mpsc::channel();
    let (stx, srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server = engine.add_proto(
        DuctProto::datagram(
            "udp-server",
            0,
            Arc::new(MetadataEcho {
                echo: Echo(stx),
                info: itx,
            }),
        )
        .unwrap(),
    );
    let client =
        engine.add_proto(DuctProto::datagram("udp-client", 0, Arc::new(Client(ctx))).unwrap());
    let mut listener = engine
        .bind_udp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    assert_ne!(listener.port(), 0);
    engine
        .dial_udp_via(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port()),
            0,
        )
        .unwrap();
    let token = match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
        Event::Open(t) => t,
        _ => panic!("expected UDP client open"),
    };
    engine.post(token, b"packet-boundary".to_vec()).unwrap();
    assert!(matches!(
        srx.recv_timeout(Duration::from_secs(5)).unwrap(),
        Event::Open(_)
    ));
    assert!(
        matches!(srx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Frame(ref p) if p == b"packet-boundary")
    );
    assert!(
        matches!(crx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Frame(ref p) if p == b"packet-boundary")
    );
    let (conn_id, _, counters) = irx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(conn_id, 0);
    assert_eq!(counters.rx_frames, 0);
    engine.post(token, b"second".to_vec()).unwrap();
    assert!(
        matches!(crx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Frame(ref bytes) if bytes == b"second")
    );
    let (_, _, second_counters) = irx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(second_counters.rx_frames, 1);
    assert_eq!(second_counters.rx_bytes, b"packet-boundary".len() as u64);
    engine.close_listener(&mut listener).unwrap();
    engine.stop().unwrap();
}

#[test]
fn sealed_udp_echo() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server_keys = DuctNoiseKeypair::from_private([11; 32]).unwrap();
    let client_keys = DuctNoiseKeypair::from_private([13; 32]).unwrap();
    let server_public = server_keys.public_key();
    let server_wire = server_keys
        .into_wire(None, [0; 32], false, true)
        .unwrap()
        .verify_with(|_| true);
    let client_wire = client_keys
        .into_wire(Some(server_public), [0; 32], true, true)
        .unwrap();
    let server = engine.add_proto(
        DuctProto::sealed("sealed-udp-server", server_wire, Arc::new(Echo(stx))).unwrap(),
    );
    let client = engine.add_proto(
        DuctProto::sealed("sealed-udp-client", client_wire, Arc::new(Client(ctx))).unwrap(),
    );
    let mut listener = engine
        .bind_udp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_udp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port()),
        )
        .unwrap();
    let client_token = match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
        Event::Open(token) => token,
        _ => panic!("expected client open"),
    };
    for rx in [&crx, &srx] {
        let mut authenticated = false;
        for _ in 0..3 {
            if matches!(
                rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                Event::PeerKey
            ) {
                authenticated = true;
                break;
            }
        }
        assert!(authenticated);
    }
    engine
        .post(client_token, b"sealed-datagram".to_vec())
        .unwrap();
    assert!(
        matches!(crx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Frame(ref p) if p == b"sealed-datagram")
    );
    engine.close_listener(&mut listener).unwrap();
    engine.stop().unwrap();
}

#[test]
fn inter_leg_roundtrip_and_stop_revokes_ingress() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, _srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let (ptx, prx) = mpsc::channel();
    let mut engine = DuctEngine::launch_with_inter(1, 1, Arc::new(PacketSink(ptx))).unwrap();
    let server =
        engine.add_proto(DuctProto::datagram("inter-server", 0, Arc::new(Echo(stx))).unwrap());
    let client =
        engine.add_proto(DuctProto::datagram("inter-client", 0, Arc::new(Echo(ctx))).unwrap());
    let mut listener = engine
        .bind_udp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_udp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port()),
        )
        .unwrap();
    let token = match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
        Event::Open(token) => token,
        _ => panic!("expected client open"),
    };
    engine.attach_inter(token, 1).unwrap();
    assert!(matches!(
        crx.recv_timeout(Duration::from_secs(5)).unwrap(),
        Event::Join(1)
    ));
    let mut ingress = engine.inter_ingress().unwrap();
    assert!(matches!(engine.inter_ingress(), Err(DuctError::InvalidInput)));
    ingress.batch(token, 1, &[b"first", b"second"]).unwrap();
    for expected in [b"first".as_slice(), b"second".as_slice()] {
        let (seen_token, conn_id, packet) = prx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(seen_token, token);
        assert_eq!(conn_id, 1);
        assert_eq!(packet, expected);
    }
    engine.close_listener(&mut listener).unwrap();
    engine.stop().unwrap();
    assert!(matches!(
        ingress.packet(token, 1, b"late"),
        Err(DuctError::Stopped)
    ));
}

#[cfg(unix)]
#[test]
fn packet_fd_ownership_and_roundtrip() {
    use std::os::unix::net::UnixDatagram;
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, _srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server =
        engine.add_proto(DuctProto::datagram("fd-server", 0, Arc::new(Echo(stx))).unwrap());
    let client =
        engine.add_proto(DuctProto::datagram("fd-client", 0, Arc::new(Echo(ctx))).unwrap());
    let mut listener = engine
        .bind_udp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_udp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port()),
        )
        .unwrap();
    let token = match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
        Event::Open(token) => token,
        _ => panic!("expected open"),
    };
    let (peer, attached) = UnixDatagram::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    engine
        .attach_packet_socket(token, 2, attached)
        .unwrap()
        .wait(Duration::from_secs(5))
        .unwrap();
    assert!(matches!(
        crx.recv_timeout(Duration::from_secs(5)).unwrap(),
        Event::Join(2)
    ));
    peer.send(b"packet-fd").unwrap();
    let mut buf = [0; 64];
    let n = peer.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"packet-fd");
    engine.close_listener(&mut listener).unwrap();
    engine.stop().unwrap();
}

#[cfg(unix)]
#[test]
fn unix_stream_socket_roundtrip() {
    use std::os::unix::net::UnixStream;
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, _srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server =
        engine.add_proto(DuctProto::plain("stream-fd-server", 0, Arc::new(Echo(stx))).unwrap());
    let client =
        engine.add_proto(DuctProto::plain("stream-fd-client", 0, Arc::new(Echo(ctx))).unwrap());
    let mut listener = engine
        .bind_tcp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_tcp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port()),
        )
        .unwrap();
    let token = match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
        Event::Open(token) => token,
        _ => panic!("expected open"),
    };
    let (mut peer, attached) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    engine
        .attach_stream_socket(token, 2, attached)
        .unwrap()
        .wait(Duration::from_secs(5))
        .unwrap();
    assert!(matches!(
        crx.recv_timeout(Duration::from_secs(5)).unwrap(),
        Event::Join(2)
    ));
    peer.write_all(&[0, 0, 0, 9]).unwrap();
    peer.write_all(b"stream-fd").unwrap();
    let mut output = [0; 13];
    peer.read_exact(&mut output).unwrap();
    assert_eq!(
        &output,
        &[0, 0, 0, 9, b's', b't', b'r', b'e', b'a', b'm', b'-', b'f', b'd']
    );
    engine.close_listener(&mut listener).unwrap();
    engine.stop().unwrap();
}

#[test]
fn tcp_stream_socket_attach_roundtrip() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, _srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server =
        engine.add_proto(DuctProto::plain("tcp-sock-server", 0, Arc::new(Echo(stx))).unwrap());
    let client =
        engine.add_proto(DuctProto::plain("tcp-sock-client", 0, Arc::new(Echo(ctx))).unwrap());
    let mut listener = engine
        .bind_tcp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_tcp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port()),
        )
        .unwrap();
    let token = match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
        Event::Open(token) => token,
        _ => panic!("expected open"),
    };
    let aux = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut peer = std::net::TcpStream::connect(aux.local_addr().unwrap()).unwrap();
    let (attached, _) = aux.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    engine
        .attach_stream_socket(token, 2, attached)
        .unwrap()
        .wait(Duration::from_secs(5))
        .unwrap();
    assert!(matches!(
        crx.recv_timeout(Duration::from_secs(5)).unwrap(),
        Event::Join(2)
    ));
    peer.write_all(&[0, 0, 0, 8]).unwrap();
    peer.write_all(b"win-sock").unwrap();
    let mut output = [0; 12];
    peer.read_exact(&mut output).unwrap();
    assert_eq!(
        &output,
        &[0, 0, 0, 8, b'w', b'i', b'n', b'-', b's', b'o', b'c', b'k']
    );
    engine.close_listener(&mut listener).unwrap();
    engine.stop().unwrap();
}

#[test]
fn keyed_timers_fire_replace_cancel_and_enforce_8_key_ceiling() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, _srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server =
        engine.add_proto(DuctProto::datagram("timer-server", 0, Arc::new(Echo(stx))).unwrap());
    let client =
        engine.add_proto(DuctProto::datagram("timer-client", 0, Arc::new(Echo(ctx))).unwrap());
    let mut listener = engine
        .bind_udp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_udp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port()),
        )
        .unwrap();
    let token = match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
        Event::Open(token) => token,
        _ => panic!("expected open"),
    };

    // Total cancellation succeeds even before scheduling.
    engine.timer_cancel(token, 7).unwrap();
    assert!(matches!(
        engine.timer_set(token, 0, Duration::from_millis(10), Duration::ZERO),
        Err(DuctError::InvalidInput)
    ));

    // Arm every DUCT_SESSION_TIMER_KEYS key slot, then one distinct key past the ceiling.
    for key in 1..=(DUCT_SESSION_TIMER_KEYS as u32) {
        engine
            .timer_set(token, key, Duration::from_millis(40), Duration::ZERO)
            .unwrap();
    }
    engine
        .timer_set(
            token,
            (DUCT_SESSION_TIMER_KEYS as u32) + 1,
            Duration::from_millis(20),
            Duration::ZERO,
        )
        .unwrap();

    let mut fired = Vec::new();
    for _ in 0..DUCT_SESSION_TIMER_KEYS {
        match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
            Event::Timer(k) => fired.push(k),
            other => panic!("expected timer, got {other:?}"),
        }
    }
    fired.sort_unstable();
    assert_eq!(fired, (1..=(DUCT_SESSION_TIMER_KEYS as u32)).collect::<Vec<_>>());
    // The key past the ceiling must have been dropped by the runtime and never fire.
    let extra_key = (DUCT_SESSION_TIMER_KEYS as u32) + 1;
    std::thread::sleep(Duration::from_millis(60));
    while let Ok(ev) = crx.try_recv() {
        assert!(
            !matches!(ev, Event::Timer(key) if key == extra_key),
            "timer key past the live-key ceiling should be absorbed by C runtime"
        );
    }

    // Repeating key and total cancel.
    engine
        .timer_set(token, 8, Duration::from_millis(15), Duration::from_millis(15))
        .unwrap();
    assert!(matches!(
        crx.recv_timeout(Duration::from_secs(5)).unwrap(),
        Event::Timer(8)
    ));
    engine.timer_cancel(token, 8).unwrap();
    engine.close_listener(&mut listener).unwrap();
    engine.stop().unwrap();
}

#[test]
fn empty_and_tracked_posts_report_per_connection_drain_frontiers() {
    struct TrackedClient {
        opened: Sender<DuctSession>,
        done: Sender<(DuctSession, u32, u64, i32)>,
    }
    impl DuctHandler for TrackedClient {
        fn on_open(&self, session: DuctSession) {
            self.opened.send(session).unwrap();
        }
        fn on_send_done(&self, session: DuctSession, conn_id: u32, frontier: u64, result: i32) {
            self.done.send((session, conn_id, frontier, result)).unwrap();
        }
    }
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, _srx) = mpsc::channel();
    let (opened, rx) = mpsc::channel();
    let (done, settlements) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server = engine.add_proto(DuctProto::plain("tracked-server", 0, Arc::new(Echo(stx))).unwrap());
    let client = engine.add_proto(
        DuctProto::plain("tracked-client", 0, Arc::new(TrackedClient { opened, done })).unwrap(),
    );
    let mut listener = engine
        .bind_tcp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_tcp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port()),
        )
        .unwrap();
    let session = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    engine.post_to(session, 0, Vec::new(), true).unwrap();
    engine
        .post_to(session, 0, b"untracked".to_vec(), false)
        .unwrap();
    engine
        .post_to(session, 0, b"tracked-one".to_vec(), true)
        .unwrap();
    engine
        .post_to(session, 0, b"tracked-two".to_vec(), true)
        .unwrap();
    let mut last = 0;
    while last < 3 {
        let (reported_session, conn, frontier, result) =
            settlements.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(reported_session, session);
        assert_eq!(conn, 0);
        assert_eq!(result, 0);
        assert!(frontier > last && frontier <= 3);
        last = frontier;
    }
    engine.close_listener(&mut listener).unwrap();
    engine.stop().unwrap();
}

#[test]
fn custom_wire_frames_tcp_past_16k_without_host_clamp() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let (stx, _srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let server = engine.add_proto(
        DuctProto::custom(
            "custom-server",
            Arc::new(TwoByteLength),
            Arc::new(Echo(stx)),
        )
        .unwrap(),
    );
    let client = engine.add_proto(
        DuctProto::custom(
            "custom-client",
            Arc::new(TwoByteLength),
            Arc::new(Client(ctx)),
        )
        .unwrap(),
    );
    let mut listener = engine
        .bind_tcp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_tcp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port()),
        )
        .unwrap();
    let token = match crx.recv_timeout(Duration::from_secs(5)).unwrap() {
        Event::Open(token) => token,
        _ => panic!("expected open"),
    };
    let big = vec![0x7au8; 24 * 1024];
    engine.post(token, big.clone()).unwrap();
    let result = crx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        matches!(result, Event::Frame(ref bytes) if bytes == &big),
        "{result:?}"
    );
    engine.close_listener(&mut listener).unwrap();
    engine.stop().unwrap();
}

#[test]
fn tcp_listener_can_be_revoked_and_stats_are_readable() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let (tx, _) = mpsc::channel();
    let protocol =
        engine.add_proto(DuctProto::plain("revocable", 0, Arc::new(Echo(tx))).unwrap());
    let mut listener = engine
        .bind_tcp(
            protocol,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap();
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, listener.port())).is_err());
    let _ = engine.stats();
    engine.close_listener(&mut listener).unwrap();
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, listener.port())).is_ok());
    engine.stop().unwrap();
    assert!(engine.stats().is_none());
    assert!(matches!(
        engine.bind_tcp(
            protocol,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        ),
        Err(DuctError::Stopped)
    ));
}

#[test]
fn compact_udp_admits_owned_allow_list_peer_psk_and_hello() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let (stx, srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let server_keys = DuctNoiseKeypair::from_private([91; 32]).unwrap();
    let client_keys = DuctNoiseKeypair::from_private([93; 32]).unwrap();
    let server_pub = server_keys.public_key();
    let client_pub = client_keys.public_key();
    let responder = server_keys
        .into_wire(None, [0; 32], false, true)
        .unwrap()
        .with_wire_key([95; 32])
        .with_hello(&[0; 5])
        .unwrap()
        .with_allowed_peers(vec![client_pub])
        .unwrap()
        .with_peer_psk(move |peer, hello| {
            if peer == &client_pub
                && hello.starts_with(b"alice")
                && hello[5..].iter().all(|byte| *byte == 0)
            {
                Some([97; 32])
            } else {
                None
            }
        })
        .with_join_lead([99; 16])
        .unwrap();
    let initiator = client_keys
        .into_wire(Some(server_pub), [97; 32], true, true)
        .unwrap()
        .with_wire_key([95; 32])
        .with_hello(b"alice")
        .unwrap()
        .with_join_lead([99; 16])
        .unwrap();
    let server = engine.add_proto(
        DuctProto::sealed("compact-server", responder, Arc::new(Echo(stx))).unwrap(),
    );
    let client = engine.add_proto(
        DuctProto::sealed("compact-client", initiator, Arc::new(Client(ctx))).unwrap(),
    );
    let listener = engine
        .bind_udp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_udp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port()),
        )
        .unwrap();
    let mut token = None;
    for receiver in [&crx, &srx] {
        loop {
            match receiver.recv_timeout(Duration::from_secs(5)).unwrap() {
                Event::Open(t) if token.is_none() => token = Some(t),
                Event::PeerKey => break,
                Event::Close(_) => panic!("PSK/hello admission failed"),
                _ => {}
            }
        }
    }
    engine
        .post(token.unwrap(), b"compact-echo".to_vec())
        .unwrap();
    loop {
        if let Event::Frame(bytes) = crx.recv_timeout(Duration::from_secs(5)).unwrap() {
            assert_eq!(bytes, b"compact-echo");
            break;
        }
    }
    engine.stop().unwrap();
}

fn owned_hello_peer_psk_echo(datagram: bool) {
    let _serial = TEST_ENGINE.lock().unwrap();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let (stx, srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let server_keys = DuctNoiseKeypair::from_private([101; 32]).unwrap();
    let client_keys = DuctNoiseKeypair::from_private([103; 32]).unwrap();
    let server_pub = server_keys.public_key();
    let client_pub = client_keys.public_key();
    let expected = [0x5a; 32];
    let mut server_input = vec![0; expected.len()];
    let mut responder = server_keys
        .into_wire(None, [0; 32], false, datagram)
        .unwrap()
        .with_wire_key([105; 32])
        .with_hello(&server_input)
        .unwrap()
        .with_peer_psk(move |peer, hello| {
            (peer == &client_pub
                && hello.starts_with(&expected)
                && hello[expected.len()..].iter().all(|byte| *byte == 0))
            .then_some([107; 32])
        });
    server_input.fill(0xa5);
    drop(server_input);
    let mut client_input = expected.to_vec();
    let mut initiator = client_keys
        .into_wire(Some(server_pub), [107; 32], true, datagram)
        .unwrap()
        .with_wire_key([105; 32])
        .with_hello(b"replace me")
        .unwrap()
        .with_hello(&client_input)
        .unwrap();
    client_input.fill(0xa5);
    drop(client_input);
    if datagram {
        responder = responder.with_join_lead([109; 16]).unwrap();
        initiator = initiator.with_join_lead([109; 16]).unwrap();
    }
    let server = engine.add_proto(
        DuctProto::sealed("owned-hello-server", responder, Arc::new(Echo(stx))).unwrap(),
    );
    let client = engine.add_proto(
        DuctProto::sealed("owned-hello-client", initiator, Arc::new(Client(ctx))).unwrap(),
    );
    let localhost = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = if datagram {
        engine.bind_udp(server, localhost)
    } else {
        engine.bind_tcp(server, localhost)
    }
    .unwrap();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.port());
    if datagram {
        engine.dial_udp(client, addr)
    } else {
        engine.dial_tcp(client, addr)
    }
    .unwrap();
    let mut token = None;
    for receiver in [&crx, &srx] {
        loop {
            match receiver.recv_timeout(Duration::from_secs(5)).unwrap() {
                Event::Open(t) if token.is_none() => token = Some(t),
                Event::PeerKey => break,
                Event::Close(_) => panic!("owned hello/PSK admission failed"),
                _ => {}
            }
        }
    }
    engine
        .post(token.unwrap(), b"hello-after-caller-drop".to_vec())
        .unwrap();
    loop {
        if let Event::Frame(bytes) = crx.recv_timeout(Duration::from_secs(5)).unwrap() {
            assert_eq!(bytes, b"hello-after-caller-drop");
            break;
        }
    }
    engine.stop().unwrap();
}

#[test]
fn owned_hello_survives_caller_drop_and_engine_moves_over_tcp() {
    owned_hello_peer_psk_echo(false);
}

#[test]
fn owned_hello_survives_caller_drop_and_engine_moves_over_udp() {
    owned_hello_peer_psk_echo(true);
}

#[test]
fn sealed_tcp_echo_supports_large_hello_and_pattern_selection() {
    let _serial = TEST_ENGINE.lock().unwrap();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let (stx, srx) = mpsc::channel();
    let (ctx, crx) = mpsc::channel();
    let server_keys = DuctNoiseKeypair::from_private([111; 32]).unwrap();
    let client_keys = DuctNoiseKeypair::from_private([113; 32]).unwrap();
    let server_pub = server_keys.public_key();
    let client_pub = client_keys.public_key();
    let big_hello = vec![0x3cu8; 256];
    let expected_hello = big_hello.clone();

    let responder = server_keys
        .into_wire(None, [117; 32], false, false)
        .unwrap()
        .with_pattern(ffi::duct_noise_pattern_noise_pattern_xkpsk3)
        .unwrap()
        .with_hello(&vec![0u8; big_hello.len()])
        .unwrap()
        .with_hello_check(move |h| {
            h.starts_with(expected_hello.as_slice())
                && h[expected_hello.len()..].iter().all(|&b| b == 0)
        })
        .verify_with(move |peer| peer == &client_pub);
    let initiator = client_keys
        .into_wire(Some(server_pub), [117; 32], true, false)
        .unwrap()
        .with_pattern(ffi::duct_noise_pattern_noise_pattern_xkpsk3)
        .unwrap()
        .with_hello(&big_hello)
        .unwrap();

    let server = engine
        .add_proto(DuctProto::sealed("big-hello-s", responder, Arc::new(Echo(stx))).unwrap());
    let client = engine
        .add_proto(DuctProto::sealed("big-hello-c", initiator, Arc::new(Client(ctx))).unwrap());
    let port = engine
        .listen_tcp(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .unwrap();
    engine
        .dial_tcp(
            client,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        )
        .unwrap();

    let mut token = None;
    for rx in [&crx, &srx] {
        loop {
            match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                Event::Open(t) if token.is_none() => token = Some(t),
                Event::PeerKey => break,
                Event::Close(_) => panic!("large hello xkpsk3 handshake failed"),
                _ => {}
            }
        }
    }
    engine
        .post(token.unwrap(), b"xkpsk3-large-hello".to_vec())
        .unwrap();
    loop {
        if let Event::Frame(bytes) = crx.recv_timeout(Duration::from_secs(5)).unwrap() {
            assert_eq!(bytes, b"xkpsk3-large-hello");
            break;
        }
    }
    engine.stop().unwrap();
}

#[test]
fn engine_timer_stop_request_and_pool_readings() {
    struct Timer(Sender<u64>);
    impl DuctHandler for Timer {
        fn on_engine_timer(&self, tag: u64) {
            self.0.send(tag).unwrap();
        }
    }
    let _serial = TEST_ENGINE.lock().unwrap();
    let mut engine = DuctEngine::launch(1, 1).unwrap();
    let (tx, rx) = mpsc::channel();
    let proto = engine.add_proto(DuctProto::plain("free-timer", 0, Arc::new(Timer(tx))).unwrap());
    let before = engine.conn_pool().unwrap();
    assert!(before.free > 0);
    engine
        .engine_timer_set(proto, Duration::ZERO, 42)
        .unwrap();
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), 42);
    assert_eq!(engine.conn_pool().unwrap(), before);
    engine.request_stop().unwrap();
    engine.wait_for_stop().unwrap();
    assert!(matches!(engine.conn_pool(), Err(DuctError::Stopped)));
}

#[test]
fn native_crypto_helpers_match_known_hmac_vector() {
    let mut random = [0; 64];
    duct_random_bytes(&mut random).unwrap();
    assert!(random.iter().any(|b| *b != 0));
    let digest = duct_hmac_sha256(&[0x0b; 20], b"Hi There").unwrap();
    assert_eq!(
        digest,
        [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7
        ]
    );
    assert!(duct_ct_equal(&digest, &digest));
    assert!(!duct_ct_equal(&digest, &random[..32]));
    assert!(!duct_ct_equal(&digest, &[]));
}
