//! Loopback TLS 1.3 peers with explicit access to the bytes on both sides of the relay.

use super::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
};
use std::io::{Read, Write};

pub(super) struct Https {
    pub listener: TcpListener,
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
}

impl Https {
    pub async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key.pem");
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-outform",
                "DER",
                "-keyout",
            ])
            .arg(&key)
            .output()
            .expect("install openssl for this manual measurement");
        assert!(output.status.success());
        let cert = CertificateDer::from(output.stdout);
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let versions = &[&rustls::version::TLS13];
        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], PrivateKeyDer::from_pem_file(key).unwrap())
            .unwrap();
        server.send_tls13_tickets = 0;
        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            client: Arc::new(client),
            server: Arc::new(server),
        }
    }

    fn client(&self) -> Connection {
        ClientConnection::new(self.client.clone(), "localhost".try_into().unwrap())
            .unwrap()
            .into()
    }

    pub fn hello(&self) -> Vec<u8> {
        flight(&mut self.client())
    }

    pub async fn open(
        &self,
        addr: SocketAddr,
        hello: &[u8],
        fragmented: bool,
    ) -> (TcpStream, TcpStream, Instant) {
        let mut front = TcpStream::connect(addr).await.unwrap();
        front.set_nodelay(true).unwrap();
        let mut offset = 0;
        if fragmented {
            for end in [1, 4, 5, 23] {
                front.write_all(&hello[offset..end]).await.unwrap();
                offset = end;
                tokio::task::yield_now().await;
            }
        }
        let start = Instant::now();
        front.write_all(&hello[offset..]).await.unwrap();
        let (mut back, _) = self.listener.accept().await.unwrap();
        back.set_nodelay(true).unwrap();
        receive(&mut back, hello).await;
        (front, back, start)
    }

    pub async fn request(
        &self,
        addr: SocketAddr,
        fragmented: bool,
        client_first: bool,
        shaped: bool,
    ) -> Duration {
        const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let mut client = self.client();
        let mut server = Connection::Server(ServerConnection::new(self.server.clone()).unwrap());
        let hello = flight(&mut client);
        let (mut front, mut back, start) = self.open(addr, &hello, fragmented).await;
        ingest(&mut server, &hello);
        let reply = flight(&mut server);
        back.write_all(&reply).await.unwrap();
        let first = front.read_u8().await.unwrap();
        let latency = start.elapsed();
        assert_eq!(first, reply[0]);
        receive(&mut front, &reply[1..]).await;
        ingest(&mut client, &reply);
        assert!(!client.is_handshaking());

        client.writer().write_all(GET).unwrap();
        if client_first {
            client.send_close_notify();
        }
        let mut sent =
            hello.len() + transfer(&mut client, &mut front, &mut back, &mut server, GET).await;
        assert!(!server.is_handshaking());
        if client_first {
            front.shutdown().await.unwrap();
            if !shaped {
                expect_eof(&mut back).await;
            }
        }

        server.writer().write_all(OK).unwrap();
        server.send_close_notify();
        transfer(&mut server, &mut back, &mut front, &mut client, OK).await;
        back.shutdown().await.unwrap();
        expect_eof(&mut front).await;
        if !client_first {
            // The upstream direction must still carry the client's final TLS alert.
            client.send_close_notify();
            sent += transfer(&mut client, &mut front, &mut back, &mut server, &[]).await;
            front.shutdown().await.unwrap();
        }

        // Default shaping delays upstream FIN until the reverse copy completes.
        if shaped {
            let mut tail = Vec::new();
            back.take(4097).read_to_end(&mut tail).await.unwrap();
            assert_eq!(sent + tail.len(), sent.next_power_of_two().max(512));
        } else if !client_first {
            expect_eof(&mut back).await;
        }
        latency
    }
}

fn flight(tls: &mut Connection) -> Vec<u8> {
    let mut bytes = Vec::new();
    while tls.wants_write() {
        assert!(tls.write_tls(&mut bytes).unwrap() > 0);
    }
    assert!(!bytes.is_empty());
    bytes
}

fn ingest(tls: &mut Connection, mut wire: &[u8]) {
    while !wire.is_empty() {
        assert!(tls.read_tls(&mut wire).unwrap() > 0);
        tls.process_new_packets().unwrap();
    }
}

async fn receive(reader: &mut TcpStream, expected: &[u8]) {
    let mut bytes = vec![0; expected.len()];
    reader.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, expected);
}

async fn transfer(
    sender: &mut Connection,
    from: &mut TcpStream,
    to: &mut TcpStream,
    receiver: &mut Connection,
    plaintext: &[u8],
) -> usize {
    let wire = flight(sender);
    from.write_all(&wire).await.unwrap();
    receive(to, &wire).await;
    ingest(receiver, &wire);
    let mut bytes = vec![0; plaintext.len()];
    receiver.reader().read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, plaintext);
    wire.len()
}
