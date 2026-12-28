use super::{Stats, UpstreamConfig, UpstreamManager, UpstreamRouteKind};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context, SubscriberExt};

const LOGIN: &str = "sentinel-socks-login";
const PASSWORD: &str = "sentinel-socks-password";
const SCOPE: &str = "sentinel-socks-scope";

type DebugFields = HashMap<&'static str, String>;

#[derive(Clone, Default)]
struct DebugCapture {
    events: Arc<Mutex<Vec<DebugFields>>>,
    output: Arc<Mutex<Vec<u8>>>,
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for DebugCapture {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        if *event.metadata().level() == tracing::Level::DEBUG {
            let mut fields = DebugFields::new();
            event.record(
                &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                    fields.insert(field.name(), format!("{value:?}"));
                },
            );
            self.events.lock().unwrap().push(fields);
        }
    }
}

impl<'a> MakeWriter<'a> for DebugCapture {
    type Writer = <Mutex<Vec<u8>> as MakeWriter<'a>>::Writer;

    fn make_writer(&'a self) -> Self::Writer {
        self.output.make_writer()
    }
}

async fn accept_socks5(listener: &TcpListener, login: &str, password: &str) {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 4];
    socket.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 2, 0, 2]);
    socket.write_all(&[5, 2]).await.unwrap();

    assert_eq!(socket.read_u8().await.unwrap(), 1);
    for expected in [login, password] {
        let mut bytes = vec![0; socket.read_u8().await.unwrap() as usize];
        socket.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, expected.as_bytes());
    }
    socket.write_all(&[1, 0]).await.unwrap();

    let mut request = [0; 10];
    socket.read_exact(&mut request).await.unwrap();
    assert_eq!(request, [5, 1, 0, 1, 192, 0, 2, 1, 1, 187]);
    socket
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
}

#[tokio::test]
async fn socks5_debug_omits_credentials_and_preserves_scope_authentication() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let plain: UpstreamConfig = toml::from_str(&format!(
        "type = 'socks5'\naddress = '{address}'\nusername = '{LOGIN}'\npassword = '{PASSWORD}'"
    ))
    .unwrap();
    let mut scoped = plain.clone();
    scoped.scopes = SCOPE.to_string();
    let manager = UpstreamManager::new(
        vec![plain, scoped],
        1,
        0,
        3000,
        3,
        1,
        false,
        Arc::new(Stats::new()),
    );
    let target = "192.0.2.1:443".parse().unwrap();
    let capture = DebugCapture::default();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_subscriber::filter::LevelFilter::DEBUG)
        .with(capture.clone())
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(capture.clone()),
        );
    let _guard = tracing::subscriber::set_default(subscriber);

    for (id, scope, login, password) in [(0, None, LOGIN, PASSWORD), (1, Some(SCOPE), SCOPE, SCOPE)]
    {
        let (connected, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                manager.connect_with_details(target, None, scope),
                accept_socks5(&listener, login, password)
            )
        })
        .await
        .expect("local SOCKS5 handshake timed out");
        let (_, egress) = connected.unwrap();
        assert_eq!(egress.upstream_id, id);
        assert_eq!(egress.route_kind, UpstreamRouteKind::Socks5);
    }

    let events = capture.events.lock().unwrap();
    let output = capture.output.lock().unwrap();
    let text = std::str::from_utf8(&output).unwrap();
    for secret in [LOGIN, PASSWORD, SCOPE] {
        assert!(
            events
                .iter()
                .flat_map(DebugFields::values)
                .all(|value| !value.contains(secret))
        );
        assert!(!text.contains(secret));
    }
    assert_eq!(text.matches("Socks5 connection").count(), 2);
    let mut connections = events.iter().filter(|fields| {
        fields
            .get("message")
            .is_some_and(|message| message == "Socks5 connection")
    });
    for id in ["0", "1"] {
        let fields = connections.next().expect("missing SOCKS5 debug event");
        assert_eq!(fields.len(), 3);
        assert_eq!(fields["upstream"], id);
        assert_eq!(fields["route_kind"], "\"socks5\"");
    }
    assert!(connections.next().is_none());
}
