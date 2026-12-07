//! Host classification, `core/utils/host` upstream: loopback, private,
//! metadata and other non-public hosts.

use crate::ip::{is_ipv4, is_valid_ip, normalize_ip};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
	Loopback,
	Localhost,
	Unspecified,
	Private,
	LinkLocal,
	SharedAddressSpace,
	Documentation,
	Benchmarking,
	Multicast,
	Broadcast,
	Reserved,
	CloudMetadata,
	Public,
}

impl HostKind {
	pub fn as_str(self) -> &'static str {
		match self {
			HostKind::Loopback => "loopback",
			HostKind::Localhost => "localhost",
			HostKind::Unspecified => "unspecified",
			HostKind::Private => "private",
			HostKind::LinkLocal => "linkLocal",
			HostKind::SharedAddressSpace => "sharedAddressSpace",
			HostKind::Documentation => "documentation",
			HostKind::Benchmarking => "benchmarking",
			HostKind::Multicast => "multicast",
			HostKind::Broadcast => "broadcast",
			HostKind::Reserved => "reserved",
			HostKind::CloudMetadata => "cloudMetadata",
			HostKind::Public => "public",
		}
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostClassification {
	pub kind: HostKind,
	/// `"ipv4"`, `"ipv6"` or `"fqdn"`.
	pub literal: &'static str,
	pub canonical: String,
}

const CLOUD_METADATA_HOSTS: [&str; 5] =
	["metadata.google.internal", "metadata.goog", "metadata", "instance-data", "instance-data.ec2.internal"];

fn strip_port(host: &str) -> &str {
	if host.starts_with('[') {
		return match host.find(']') {
			Some(end) => &host[..=end],
			None => host,
		};
	}
	match host.find(':') {
		None => host,
		Some(first) if host[first + 1..].contains(':') => host,
		Some(first) => &host[..first],
	}
}

fn strip_brackets(host: &str) -> &str {
	if host.len() >= 2 && host.starts_with('[') && host.ends_with(']') { &host[1..host.len() - 1] } else { host }
}

fn strip_zone(host: &str) -> &str {
	host.split('%').next().unwrap_or(host)
}

fn looks_like_ipv4(h: &str) -> bool {
	let parts: Vec<&str> = h.split('.').collect();
	parts.len() == 4 && parts.iter().all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

fn ipv4_u32(ip: &str) -> u32 {
	ip.split('.').fold(0u32, |acc, p| (acc << 8) | (p.parse::<u32>().unwrap_or(0) & 0xff))
}

fn in_range(v: u32, prefix: &str, len: u32) -> bool {
	if len == 0 {
		return true;
	}
	let mask = if len == 32 { u32::MAX } else { !0u32 << (32 - len) };
	v & mask == ipv4_u32(prefix) & mask
}

fn classify_ipv4(ip: &str) -> HostKind {
	if ip == "0.0.0.0" {
		return HostKind::Unspecified;
	}
	if ip == "255.255.255.255" {
		return HostKind::Broadcast;
	}
	let n = ipv4_u32(ip);
	let table: [(&str, u32, HostKind); 16] = [
		("127.0.0.0", 8, HostKind::Loopback),
		("10.0.0.0", 8, HostKind::Private),
		("172.16.0.0", 12, HostKind::Private),
		("192.168.0.0", 16, HostKind::Private),
		("169.254.0.0", 16, HostKind::LinkLocal),
		("100.64.0.0", 10, HostKind::SharedAddressSpace),
		("192.0.2.0", 24, HostKind::Documentation),
		("198.51.100.0", 24, HostKind::Documentation),
		("203.0.113.0", 24, HostKind::Documentation),
		("198.18.0.0", 15, HostKind::Benchmarking),
		("224.0.0.0", 4, HostKind::Multicast),
		("0.0.0.0", 8, HostKind::Reserved),
		("192.0.0.0", 24, HostKind::Reserved),
		("192.88.99.0", 24, HostKind::Reserved),
		("240.0.0.0", 4, HostKind::Reserved),
		("255.255.255.255", 32, HostKind::Broadcast),
	];
	table.iter().find(|(p, l, _)| in_range(n, p, *l)).map(|(_, _, k)| *k).unwrap_or(HostKind::Public)
}

/// The IPv4 held in two 16-bit groups of an expanded IPv6 address, from
/// group `start_group`: group 1 in 6to4 (`2002:XXXX:YYYY::`), group 6 in
/// NAT64 (`64:ff9b::XXXX:YYYY`).
fn embedded_ipv4(expanded: &str, start_group: usize) -> Option<String> {
	let off = start_group * 5;
	let g1 = u32::from_str_radix(expanded.get(off..off + 4)?, 16).ok()?;
	let g2 = u32::from_str_radix(expanded.get(off + 5..off + 9)?, 16).ok()?;
	let c = (g1 << 16) | g2;
	Some(format!("{}.{}.{}.{}", (c >> 24) & 0xff, (c >> 16) & 0xff, (c >> 8) & 0xff, c & 0xff))
}

/// An expanded, lowercase IPv6 address. Only global unicast `2000::/3`
/// outside the special-purpose blocks below is `public`; everything else is
/// `reserved` unless it has a more specific kind. The well-known NAT64
/// prefix `64:ff9b::/96` takes the kind of its embedded IPv4, and so does a
/// non-public IPv4 inside 6to4, so a private destination can't hide behind
/// a syntactically public literal.
fn classify_ipv6(e: &str) -> HostKind {
	if e == "0000:0000:0000:0000:0000:0000:0000:0000" {
		return HostKind::Unspecified;
	}
	if e == "0000:0000:0000:0000:0000:0000:0000:0001" {
		return HostKind::Loopback;
	}
	let b0 = u8::from_str_radix(&e[0..2], 16).unwrap_or(0);
	let b1 = u8::from_str_radix(&e[2..4], 16).unwrap_or(0);
	if b0 == 0xff {
		return HostKind::Multicast;
	}
	if b0 == 0xfe && b1 & 0xc0 == 0x80 {
		return HostKind::LinkLocal;
	}
	if b0 & 0xfe == 0xfc {
		return HostKind::Private;
	}
	// RFC 6052: the well-known prefix only represents global IPv4, and DNS64
	// synthesizes it for names with only an A record.
	if e.starts_with("0064:ff9b:0000:0000:0000:0000:") {
		return match embedded_ipv4(e, 6) {
			Some(v4) if classify_ipv4(&v4) == HostKind::Public => HostKind::Public,
			_ => HostKind::Reserved,
		};
	}
	if b0 & 0xe0 != 0x20 {
		return HostKind::Reserved;
	}
	if e.starts_with("2001:0db8:") || e.starts_with("3fff:0") {
		return HostKind::Documentation;
	}
	if e.starts_with("2001:0002:0000:") {
		return HostKind::Benchmarking;
	}
	// Teredo embeds an obfuscated client IPv4.
	if e.starts_with("2001:0000:") {
		return HostKind::Reserved;
	}
	if e.starts_with("2002:")
		&& embedded_ipv4(e, 1).is_some_and(|v4| classify_ipv4(&v4) != HostKind::Public)
	{
		return HostKind::Reserved;
	}
	HostKind::Public
}

pub fn classify_host(host: &str) -> HostClassification {
	let stripped = strip_zone(strip_brackets(strip_port(host.trim()))).trim_end_matches('.');
	let lowered = stripped.to_lowercase();
	if lowered.is_empty() {
		return HostClassification { kind: HostKind::Reserved, literal: "fqdn", canonical: String::new() };
	}
	if !is_valid_ip(&lowered) {
		let kind = if lowered == "localhost" || lowered.ends_with(".localhost") {
			HostKind::Localhost
		} else if CLOUD_METADATA_HOSTS.contains(&lowered.as_str()) {
			HostKind::CloudMetadata
		} else {
			HostKind::Public
		};
		return HostClassification { kind, literal: "fqdn", canonical: lowered };
	}
	if looks_like_ipv4(&lowered) {
		return HostClassification { kind: classify_ipv4(&lowered), literal: "ipv4", canonical: lowered };
	}
	let canonical = normalize_ip(&lowered, Some(128));
	if looks_like_ipv4(&canonical) && is_ipv4(&canonical) {
		return HostClassification { kind: classify_ipv4(&canonical), literal: "ipv4", canonical };
	}
	HostClassification { kind: classify_ipv6(&canonical), literal: "ipv6", canonical }
}

pub fn is_loopback_ip(host: &str) -> bool {
	classify_host(host).kind == HostKind::Loopback
}

pub fn is_loopback_host(host: &str) -> bool {
	matches!(classify_host(host).kind, HostKind::Loopback | HostKind::Localhost)
}

pub fn is_public_routable_host(host: &str) -> bool {
	classify_host(host).kind == HostKind::Public
}
