//! Doubles of the network for the default transport: DNS answers, and a
//! host at the far end of an in-memory stream.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use better_auth_cimd::{Connect, Resolve, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An HTTP/1.1 response.
pub fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
	let mut head = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\n", body.len());
	for (name, value) in headers {
		head.push_str(&format!("{name}: {value}\r\n"));
	}
	head.push_str("\r\n");
	let mut out = head.into_bytes();
	out.extend_from_slice(body);
	out
}

/// DNS answers by host, and how many lookups were made.
#[derive(Clone, Default)]
pub struct Answers {
	pub by_host: HashMap<String, Vec<IpAddr>>,
	pub lookups: Arc<AtomicUsize>,
	/// Never answer, as a resolver stuck behind other lookups.
	pub hang: bool,
}

impl Answers {
	pub fn of(host: &str, addresses: &[&str]) -> Self {
		let mut by_host = HashMap::new();
		by_host.insert(host.to_string(), addresses.iter().map(|a| a.parse().unwrap()).collect());
		Answers { by_host, ..Default::default() }
	}
}

#[async_trait::async_trait]
impl Resolve for Answers {
	async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
		self.lookups.fetch_add(1, Ordering::SeqCst);
		if self.hang {
			std::future::pending::<()>().await;
		}
		Ok(self.by_host.get(host).cloned().unwrap_or_default())
	}
}

/// The host at the far end: what it answers, the addresses connected to,
/// and the requests it read.
#[derive(Clone, Default)]
pub struct Host {
	pub response: Vec<u8>,
	/// Responses by request target, before `response`.
	pub routes: HashMap<String, Vec<u8>>,
	/// Accept the connection but never answer.
	pub silent: bool,
	/// Refuse connections to these addresses.
	pub refused: Vec<IpAddr>,
	pub connects: Arc<Mutex<Vec<(String, SocketAddr)>>>,
	pub requests: Arc<Mutex<Vec<String>>>,
}

impl Host {
	pub fn answering(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Self {
		Host { response: response(status, headers, body), ..Default::default() }
	}
	/// Also answers `target` with this response.
	pub fn route(mut self, target: &str, status: &str, headers: &[(&str, &str)], body: &[u8]) -> Self {
		self.routes.insert(target.to_string(), response(status, headers, body));
		self
	}
	pub fn connects(&self) -> Vec<(String, SocketAddr)> {
		self.connects.lock().unwrap().clone()
	}
}

#[async_trait::async_trait]
impl Connect for Host {
	async fn connect(&self, host: &str, address: SocketAddr) -> std::io::Result<Box<dyn Stream>> {
		self.connects.lock().unwrap().push((host.to_string(), address));
		if self.refused.contains(&address.ip()) {
			return Err(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused"));
		}
		let (client, mut server) = tokio::io::duplex(1 << 20);
		let (routes, fallback, silent, requests) = (self.routes.clone(), self.response.clone(), self.silent, self.requests.clone());
		tokio::spawn(async move {
			let mut request = vec![];
			let mut buffer = [0u8; 4096];
			while !request.windows(4).any(|w| w == b"\r\n\r\n") {
				match server.read(&mut buffer).await {
					Ok(0) | Err(_) => return,
					Ok(n) => request.extend_from_slice(&buffer[..n]),
				}
			}
			let request = String::from_utf8_lossy(&request).into_owned();
			let target = request.split(' ').nth(1).unwrap_or_default().to_string();
			requests.lock().unwrap().push(request);
			let response = routes.get(&target).cloned().unwrap_or(fallback);
			if silent {
				std::future::pending::<()>().await;
			}
			let _ = server.write_all(&response).await;
			let _ = server.flush().await;
			// Hold the stream open, as a server that keeps the connection.
			let _ = server.read(&mut buffer).await;
		});
		Ok(Box::new(client))
	}
}
