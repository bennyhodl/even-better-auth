//! The relay query behind a profile lookup, `SimplePool.get` in
//! nostr-tools: every relay is asked at once for the author's kind 0 event,
//! each answers until its end of stored events, and the newest event wins.
//!
//! A relay that cannot be reached, or does not finish in time, counts as
//! having nothing.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use better_auth::logger::Logger;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use url::{Host, Url};

use crate::nip98::verify_event;

const SUBSCRIPTION: &str = "profile";
/// nostr-tools' `maxWaitForConnection`.
const MAX_WAIT_FOR_CONNECTION: Duration = Duration::from_millis(3000);
/// nostr-tools' `baseEoseTimeout`, the wait when none is given.
const BASE_EOSE_TIMEOUT: Duration = Duration::from_millis(4400);

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The newest kind 0 event by `pubkey` that `relays` hold. Each relay gets
/// `max_wait_ms` to send its stored events once it is connected.
pub async fn newest_profile(relays: &[Url], pubkey: &str, max_wait_ms: u64, logger: &Logger) -> Option<Value> {
	let max_wait = Duration::from_millis(max_wait_ms);
	let answers = futures_util::future::join_all(relays.iter().map(|relay| async move {
		stored_profiles(relay, pubkey, max_wait).await.unwrap_or_else(|e| {
			logger.debug(&format!("Nostr relay {relay} gave no profile: {e}"));
			vec![]
		})
	}))
	.await;
	// The first of the newest, as a stable sort by `created_at` leaves it.
	answers.into_iter().flatten().fold(None, |newest: Option<Value>, event| match newest {
		Some(n) if n["created_at"].as_f64() >= event["created_at"].as_f64() => Some(n),
		_ => Some(event),
	})
}

/// One relay's answer: the matching, correctly signed events it sent before
/// its end of stored events.
async fn stored_profiles(relay: &Url, pubkey: &str, max_wait: Duration) -> Result<Vec<Value>, String> {
	let connect_timeout = if MAX_WAIT_FOR_CONNECTION < max_wait {
		max_wait.mul_f64(0.8).max(max_wait.saturating_sub(Duration::from_secs(1)))
	} else {
		MAX_WAIT_FOR_CONNECTION
	};
	let mut socket = timeout(connect_timeout, connect(relay)).await.map_err(|_| "connection timed out")??;
	let request = json!(["REQ", SUBSCRIPTION, { "kinds": [0], "authors": [pubkey], "limit": 1 }]);
	socket.send(Message::text(request.to_string())).await.map_err(|e| e.to_string())?;
	let mut events = vec![];
	let stored = async {
		while let Some(Ok(message)) = socket.next().await {
			let Message::Text(text) = message else { continue };
			let Ok(Value::Array(parts)) = serde_json::from_str::<Value>(&text) else { continue };
			if parts.get(1).and_then(Value::as_str) != Some(SUBSCRIPTION) {
				continue;
			}
			match (parts[0].as_str(), parts.get(2)) {
				(Some("EVENT"), Some(event)) if is_profile_of(event, pubkey) && verify_event(event) => events.push(event.clone()),
				(Some("EOSE" | "CLOSED"), _) => break,
				_ => {}
			}
		}
	};
	let _ = timeout(if max_wait.is_zero() { BASE_EOSE_TIMEOUT } else { max_wait }, stored).await;
	let _ = socket.send(Message::Close(None)).await;
	Ok(events)
}

/// `matchFilter` for the request above: a kind 0 event by `pubkey`.
fn is_profile_of(event: &Value, pubkey: &str) -> bool {
	event["kind"].as_f64() == Some(0.0) && event["pubkey"].as_str() == Some(pubkey)
}

async fn connect(relay: &Url) -> Result<WebSocketStream<Box<dyn Io>>, String> {
	let host = match relay.host().ok_or("no host")? {
		Host::Domain(name) => name.to_string(),
		Host::Ipv4(address) => address.to_string(),
		Host::Ipv6(address) => address.to_string(),
	};
	let port = relay.port_or_known_default().ok_or("no port")?;
	let tcp = TcpStream::connect((host.as_str(), port)).await.map_err(|e| e.to_string())?;
	let stream: Box<dyn Io> = if relay.scheme() == "wss" {
		let name = rustls::pki_types::ServerName::try_from(host).map_err(|e| e.to_string())?;
		Box::new(tokio_rustls::TlsConnector::from(tls()).connect(name, tcp).await.map_err(|e| e.to_string())?)
	} else {
		Box::new(tcp)
	};
	let (socket, _) = tokio_tungstenite::client_async(relay.as_str(), stream).await.map_err(|e| e.to_string())?;
	Ok(socket)
}

/// TLS against the Mozilla roots. The provider is named here rather than
/// taken from the process default, which rustls only has when exactly one
/// is compiled in.
fn tls() -> Arc<rustls::ClientConfig> {
	static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
	CONFIG
		.get_or_init(|| {
			let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
			let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
				.with_safe_default_protocol_versions()
				.expect("ring supports the default TLS versions")
				.with_root_certificates(roots)
				.with_no_client_auth();
			Arc::new(config)
		})
		.clone()
}
