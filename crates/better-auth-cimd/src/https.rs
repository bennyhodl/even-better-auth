//! The transport a native server fetches metadata resources with,
//! `node.ts` upstream: the host name resolved once, every answer public,
//! the connection pinned to the checked addresses, no redirect followed,
//! the deadline honored through DNS and the request, the body bounded.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use better_auth::host::{HostKind, classify_host, is_public_routable_host};
use better_auth::{Error, Result};
use better_auth_oauth_provider::{
	DNS_LOOKUP_ABORTED_CODE, DNS_LOOKUP_LIMIT_CODE, MetadataRequest, MetadataResource, REQUEST_ABORTED_CODE, fetch_error,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::MetadataFetch;

/// `getaddrinfo` cannot be cancelled: a lookup abandoned at the deadline
/// runs until it settles. At most this many may be outstanding per
/// transport, abandoned ones included.
const MAX_OUTSTANDING_DNS_LOOKUPS: usize = 16;
/// Statuses whose response has no body.
const BODY_FORBIDDEN_RESPONSE_STATUSES: [u16; 3] = [204, 205, 304];
const NOT_PUBLIC: &str = "metadata hostname must resolve only to public-routable addresses";

fn type_error(message: &str) -> Error {
	Error::Internal { name: "TypeError".into(), message: message.into(), cause: None }
}

/// An I/O failure with Node's code for its kind, so a reset or refused
/// connection classifies as transient the way Node's does.
fn io_error(context: &str, e: &std::io::Error) -> Error {
	use std::io::ErrorKind::*;
	let code = match e.kind() {
		ConnectionReset | ConnectionAborted => "ECONNRESET",
		ConnectionRefused => "ECONNREFUSED",
		TimedOut => "ETIMEDOUT",
		HostUnreachable => "EHOSTUNREACH",
		NetworkUnreachable => "ENETUNREACH",
		BrokenPipe => "EPIPE",
		_ => "EIO",
	};
	fetch_error(format!("{context}: {e}"), code)
}

/// A failure inside hyper: the I/O error under it with its code, or a
/// malformed answer, which is not transient.
fn hyper_error(context: &str, e: &hyper::Error) -> Error {
	let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
	while let Some(inner) = source {
		if let Some(io) = inner.downcast_ref::<std::io::Error>() {
			return io_error(context, io);
		}
		source = inner.source();
	}
	type_error(&format!("{context}: {e}"))
}

/// A byte stream to the metadata host, with TLS done.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Resolves a host name to its addresses: one lookup per fetch.
#[async_trait::async_trait]
pub trait Resolve: Send + Sync {
	async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// The system resolver (`getaddrinfo`), every address it answers.
pub struct SystemResolver;

#[async_trait::async_trait]
impl Resolve for SystemResolver {
	async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
		Ok(tokio::net::lookup_host((host, 0)).await?.map(|a| a.ip()).collect())
	}
}

/// Opens the connection to an address already checked. It must not resolve
/// anything itself.
#[async_trait::async_trait]
pub trait Connect: Send + Sync {
	/// A connection to `address`, which `host` resolved to, secured with
	/// TLS for `host`: its name is the SNI and the certificate identity, or,
	/// for an IP literal, no SNI and a certificate that names the address.
	async fn connect(&self, host: &str, address: SocketAddr) -> std::io::Result<Box<dyn Stream>>;
}

/// TCP and TLS (rustls, the web PKI roots), HTTP/1.1 only.
#[derive(Clone)]
pub struct TlsConnector {
	config: Arc<rustls::ClientConfig>,
}

impl TlsConnector {
	pub fn new() -> Result<Self> {
		let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
		let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
			.with_safe_default_protocol_versions()
			.map_err(|e| Error::internal(format!("TLS configuration: {e}")))?
			.with_root_certificates(roots)
			.with_no_client_auth();
		Ok(TlsConnector::with_config(config))
	}

	/// With a TLS configuration of the caller's, such as other roots.
	pub fn with_config(mut config: rustls::ClientConfig) -> Self {
		config.alpn_protocols = vec![b"http/1.1".to_vec()];
		TlsConnector { config: Arc::new(config) }
	}
}

#[async_trait::async_trait]
impl Connect for TlsConnector {
	async fn connect(&self, host: &str, address: SocketAddr) -> std::io::Result<Box<dyn Stream>> {
		let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
		let tcp = tokio::net::TcpStream::connect(address).await?;
		let tls = tokio_rustls::TlsConnector::from(self.config.clone()).connect(name, tcp).await?;
		Ok(Box::new(tls))
	}
}

/// `fetchClientMetadataResource` of `@better-auth/cimd/node`: the
/// [`MetadataFetch`] a native server uses.
///
/// Every address a host name resolves to must be public, and the
/// connection goes only to those addresses, so a second lookup cannot
/// answer differently (DNS rebinding). An IP-literal host is connected to
/// directly once it is public. A redirect is returned, never followed.
#[derive(Clone)]
pub struct HttpsFetch {
	resolver: Arc<dyn Resolve>,
	connector: Arc<dyn Connect>,
	outstanding_lookups: Arc<AtomicUsize>,
}

impl HttpsFetch {
	/// The system resolver and [`TlsConnector`].
	pub fn new() -> Result<Self> {
		Ok(HttpsFetch::with(SystemResolver, TlsConnector::new()?))
	}

	/// With another resolver or connector: a DNS-over-HTTPS client, a
	/// proxy, or a test double. The checks stay the transport's.
	pub fn with(resolver: impl Resolve + 'static, connector: impl Connect + 'static) -> Self {
		HttpsFetch { resolver: Arc::new(resolver), connector: Arc::new(connector), outstanding_lookups: Arc::default() }
	}

	/// The host's checked addresses: the literal itself, or every answer of
	/// one lookup.
	async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>> {
		let classified = classify_host(host);
		if classified.literal != "fqdn" {
			if classified.kind != HostKind::Public {
				return Err(type_error(NOT_PUBLIC));
			}
			return Ok(vec![classified.canonical.parse().map_err(|_| type_error(NOT_PUBLIC))?]);
		}
		if self.outstanding_lookups.fetch_add(1, Ordering::SeqCst) >= MAX_OUTSTANDING_DNS_LOOKUPS {
			self.outstanding_lookups.fetch_sub(1, Ordering::SeqCst);
			// The code marks a local limit, apart from a refusal of the host.
			return Err(fetch_error("metadata DNS lookup limit exceeded", DNS_LOOKUP_LIMIT_CODE));
		}
		// The lookup runs on its own task, which keeps its slot until it
		// settles even when the deadline abandons it.
		let (resolver, outstanding, name) = (self.resolver.clone(), self.outstanding_lookups.clone(), host.to_string());
		let lookup = tokio::spawn(async move {
			let answer = resolver.resolve(&name).await;
			outstanding.fetch_sub(1, Ordering::SeqCst);
			answer
		});
		let addresses = match lookup.await {
			Ok(Ok(addresses)) => addresses,
			Ok(Err(e)) => return Err(io_error("metadata DNS lookup failed", &e)),
			Err(e) => return Err(Error::internal(format!("metadata DNS lookup failed: {e}"))),
		};
		if addresses.is_empty() {
			return Err(type_error("metadata hostname returned no DNS addresses"));
		}
		if !addresses.iter().all(|address| is_public_routable_host(&address.to_string())) {
			return Err(type_error(NOT_PUBLIC));
		}
		Ok(addresses)
	}

	async fn run(&self, url: &url::Url, request: &MetadataRequest, reached: &AtomicBool) -> Result<MetadataResource> {
		let host = url.host_str().ok_or_else(|| type_error("metadata URL has no host"))?;
		let addresses = self.addresses(host).await?;
		reached.store(true, Ordering::SeqCst);
		let port = url.port_or_known_default().unwrap_or(443);
		// Every address passed, so the connection falls back between them
		// without another lookup.
		let tls_name = host.trim_start_matches('[').trim_end_matches(']');
		let mut stream = None;
		let mut last_error = None;
		for address in &addresses {
			match self.connector.connect(tls_name, SocketAddr::new(*address, port)).await {
				Ok(s) => {
					stream = Some(s);
					break;
				}
				Err(e) => last_error = Some(e),
			}
		}
		let stream = match (stream, last_error) {
			(Some(stream), _) => stream,
			(None, Some(e)) => return Err(io_error("metadata connection failed", &e)),
			(None, None) => return Err(type_error("metadata hostname returned no DNS addresses")),
		};
		let (mut sender, connection) =
			hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.map_err(|e| hyper_error("metadata connection failed", &e))?;
		// Dropped with this fetch, at the deadline too, so the connection
		// closes rather than outlive the request.
		let connection = AbortOnDrop(tokio::spawn(connection));
		let host_header = match url.port() {
			Some(port) => format!("{host}:{port}"),
			None => host.to_string(),
		};
		let target = match url.query() {
			Some(query) => format!("{}?{query}", url.path()),
			None => url.path().to_string(),
		};
		let mut builder = http::Request::builder().method("GET").uri(target).header("host", host_header);
		for (name, value) in &request.headers {
			builder = builder.header(name.as_str(), value.as_str());
		}
		let outgoing = builder.body(Empty::<Bytes>::new()).map_err(|e| type_error(&e.to_string()))?;
		let response = sender.send_request(outgoing).await.map_err(|e| hyper_error("metadata request closed before a response", &e))?;
		let status = response.status().as_u16();
		if status == 101 {
			return Err(type_error("metadata server answered with a protocol upgrade"));
		}
		let headers = response.headers().iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
		let mut body = vec![];
		if !BODY_FORBIDDEN_RESPONSE_STATUSES.contains(&status) {
			let mut incoming = response.into_body();
			// Past the limit the rest is not read: the caller refuses the body.
			while body.len() <= request.max_body_bytes {
				match incoming.frame().await {
					None => break,
					Some(Ok(frame)) => {
						if let Some(data) = frame.data_ref() {
							body.extend_from_slice(data);
						}
					}
					Some(Err(e)) => return Err(hyper_error("metadata response failed", &e)),
				}
			}
		}
		drop(connection);
		Ok(MetadataResource { status, headers, body, redirected: false })
	}
}

struct AbortOnDrop(tokio::task::JoinHandle<std::result::Result<(), hyper::Error>>);

impl Drop for AbortOnDrop {
	fn drop(&mut self) {
		self.0.abort();
	}
}

#[async_trait::async_trait]
impl MetadataFetch for HttpsFetch {
	async fn fetch(&self, request: &MetadataRequest) -> Result<MetadataResource> {
		let url = url::Url::parse(&request.url).map_err(|_| type_error("metadata URL is not a valid URL"))?;
		if url.scheme() != "https" {
			return Err(type_error("CIMD transport requires an HTTPS URL"));
		}
		let reached = AtomicBool::new(false);
		let deadline = std::time::Duration::from_millis(request.timeout_ms);
		match tokio::time::timeout(deadline, self.run(&url, request, &reached)).await {
			Ok(result) => result,
			// After the lookup the request was the host's to answer, so its
			// timeout can count as an outage of that host.
			Err(_) if reached.load(Ordering::SeqCst) => Err(fetch_error("metadata request aborted", REQUEST_ABORTED_CODE)),
			Err(_) => Err(fetch_error("metadata DNS lookup aborted", DNS_LOOKUP_ABORTED_CODE)),
		}
	}
}
