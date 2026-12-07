//! Client IP resolution, `core/utils/ip` upstream.

use std::net::{Ipv4Addr, Ipv6Addr};

use http::HeaderMap;

use crate::env;
use crate::options::Options;

/// Strict dotted-quad check, as zod's `z.ipv4()`: no leading zeros.
pub fn is_ipv4(ip: &str) -> bool {
	let parts: Vec<&str> = ip.split('.').collect();
	parts.len() == 4
		&& parts.iter().all(|p| {
			!p.is_empty()
				&& p.len() <= 3
				&& p.bytes().all(|b| b.is_ascii_digit())
				&& (p.len() == 1 || !p.starts_with('0'))
				&& p.parse::<u16>().is_ok_and(|n| n <= 255)
		})
}

pub fn is_ipv6(ip: &str) -> bool {
	!ip.contains('%') && ip.parse::<Ipv6Addr>().is_ok()
}

pub fn is_valid_ip(ip: &str) -> bool {
	is_ipv4(ip) || is_ipv6(ip)
}

/// A trailing dotted IPv4 (`::ffff:808:127.0.0.1`) as two hex groups
/// (`::ffff:808:7f00:1`), so every group counts as 16 bits.
fn replace_dotted_ipv4_tail(ip: &str) -> String {
	let start = ip.rfind(':').map_or(0, |i| i + 1);
	let tail = &ip[start..];
	if !is_ipv4(tail) {
		return ip.to_string();
	}
	let o: Vec<u32> = tail.split('.').map(|p| p.parse().unwrap_or(0)).collect();
	format!("{}{:x}:{:x}", &ip[..start], (o[0] << 8) | o[1], (o[2] << 8) | o[3])
}

fn expand_ipv6(input: &str) -> Vec<String> {
	let ip = replace_dotted_ipv4_tail(input);
	let ip = ip.as_str();
	let pad = |g: &str| format!("{g:0>4}");
	if let Some((l, r)) = ip.split_once("::") {
		let left: Vec<&str> = if l.is_empty() { vec![] } else { l.split(':').collect() };
		let right: Vec<&str> = if r.is_empty() { vec![] } else { r.split(':').collect() };
		let missing = 8usize.saturating_sub(left.len() + right.len());
		let mut out: Vec<String> = left.iter().map(|g| pad(g)).collect();
		out.extend(std::iter::repeat_n("0000".to_string(), missing));
		out.extend(right.iter().map(|g| pad(g)));
		return out;
	}
	ip.split(':').map(pad).collect()
}

fn extract_mapped_ipv4(ip: &str) -> Option<String> {
	let lower = ip.to_lowercase();
	if let Some(rest) = lower.strip_prefix("::ffff:")
		&& is_ipv4(rest)
	{
		return Some(rest.to_string());
	}
	let parts: Vec<&str> = ip.split(':').collect();
	if parts.len() == 7 && parts[5].eq_ignore_ascii_case("ffff") && is_ipv4(parts[6]) {
		return Some(parts[6].to_string());
	}
	if lower.contains("::ffff:") || lower.contains(":ffff:") {
		let g = expand_ipv6(ip);
		if g.len() == 8 && g[..5].iter().all(|x| x == "0000") && g[5] == "ffff" {
			let byte = |s: &str| u8::from_str_radix(s, 16).unwrap_or(0);
			return Some(format!("{}.{}.{}.{}", byte(&g[6][0..2]), byte(&g[6][2..4]), byte(&g[7][0..2]), byte(&g[7][2..4])));
		}
	}
	None
}

fn normalize_ipv6(ip: &str, subnet: Option<u32>) -> String {
	let groups = expand_ipv6(ip);
	if let Some(prefix) = subnet.filter(|p| *p < 128) {
		let mut bits = prefix as i64;
		return groups
			.iter()
			.map(|g| {
				if bits <= 0 {
					return "0000".to_string();
				}
				if bits >= 16 {
					bits -= 16;
					return g.clone();
				}
				let v = u32::from_str_radix(g, 16).unwrap_or(0);
				let mask = (0xffffu32 << (16 - bits)) & 0xffff;
				bits = 0;
				format!("{:04x}", v & mask)
			})
			.collect::<Vec<_>>()
			.join(":")
			.to_lowercase();
	}
	groups.join(":").to_lowercase()
}

/// `normalizeIP`: lowercases, unwraps IPv4-mapped IPv6, and masks IPv6 to
/// its subnet (/64 by default).
pub fn normalize_ip(ip: &str, ipv6_subnet: Option<u32>) -> String {
	if is_ipv4(ip) || !is_ipv6(ip) {
		return ip.to_lowercase();
	}
	if let Some(v4) = extract_mapped_ipv4(ip) {
		return v4.to_lowercase();
	}
	normalize_ipv6(ip, Some(ipv6_subnet.unwrap_or(64)))
}

fn ip_to_bytes(ip: &str) -> Option<Vec<u8>> {
	if is_ipv4(ip) {
		return ip.parse::<Ipv4Addr>().ok().map(|a| a.octets().to_vec());
	}
	if !is_ipv6(ip) {
		return None;
	}
	if let Some(v4) = extract_mapped_ipv4(ip) {
		return v4.parse::<Ipv4Addr>().ok().map(|a| a.octets().to_vec());
	}
	let groups = expand_ipv6(ip);
	let mut out = Vec::with_capacity(16);
	for i in 0..8 {
		let g = groups.get(i).and_then(|g| u16::from_str_radix(g, 16).ok()).unwrap_or(0);
		out.extend(g.to_be_bytes());
	}
	Some(out)
}

struct Cidr {
	bytes: Vec<u8>,
	prefix: u32,
}

fn parse_cidr(value: &str) -> Option<Cidr> {
	let (addr, prefix) = match value.rfind('/') {
		Some(i) => (&value[..i], Some(&value[i + 1..])),
		None => (value, None),
	};
	let bytes = ip_to_bytes(addr)?;
	let max = bytes.len() as u32 * 8;
	match prefix {
		None => Some(Cidr { bytes, prefix: max }),
		Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
			let p: u32 = p.parse().ok()?;
			(p <= max).then_some(Cidr { bytes, prefix: p })
		}
		_ => None,
	}
}

fn matches_cidr(ip: &[u8], net: &Cidr) -> bool {
	if ip.len() != net.bytes.len() {
		return false;
	}
	let mut bits = net.prefix as i64;
	for (byte, net_byte) in ip.iter().zip(&net.bytes) {
		if bits <= 0 {
			break;
		}
		let take = bits.min(8);
		let mask: u8 = if take == 8 { 0xff } else { (0xffu16 << (8 - take)) as u8 };
		if byte & mask != net_byte & mask {
			return false;
		}
		bits -= 8;
	}
	true
}

/// Entries of `trustedProxies` that are not valid IPs or CIDRs.
pub fn find_invalid_trusted_proxies(entries: &[String]) -> Vec<String> {
	entries.iter().filter(|e| parse_cidr(e).is_none()).cloned().collect()
}

/// `getIPFromHeader`: the client IP in a forwarded-for chain. With trusted
/// proxies, the right-most untrusted hop; without, only a single-entry
/// header is believed.
pub fn ip_from_header(value: &str, ipv6_subnet: Option<u32>, trusted_proxies: &[String]) -> Option<String> {
	let ips: Vec<&str> = value.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
	if ips.is_empty() {
		return None;
	}
	let proxies: Vec<Cidr> = trusted_proxies.iter().filter_map(|p| parse_cidr(p)).collect();
	if !proxies.is_empty() {
		for ip in ips.iter().rev() {
			let bytes = ip_to_bytes(ip)?;
			if proxies.iter().any(|p| matches_cidr(&bytes, p)) {
				continue;
			}
			return Some(normalize_ip(ip, ipv6_subnet));
		}
		return None;
	}
	if ips.len() != 1 || !is_valid_ip(ips[0]) {
		return None;
	}
	Some(normalize_ip(ips[0], ipv6_subnet))
}

/// `getIP`: the request's client IP, or `None` when tracking is disabled
/// or no header yields one (`127.0.0.1` in test and development).
pub fn get_ip(headers: &HeaderMap, options: &Options) -> Option<String> {
	let ip = &options.advanced.ip_address;
	if ip.disable_ip_tracking {
		return None;
	}
	let default = vec!["x-forwarded-for".to_string()];
	let names = ip.ip_address_headers.as_ref().unwrap_or(&default);
	let trusted = ip.trusted_proxies.clone().unwrap_or_default();
	for name in names {
		if let Some(v) = headers.get(name.as_str()).and_then(|v| v.to_str().ok())
			&& let Some(found) = ip_from_header(v, ip.ipv6_subnet.map(u32::from), &trusted)
		{
			return Some(found);
		}
	}
	if env::is_test() || env::is_development() {
		return Some("127.0.0.1".into());
	}
	None
}

pub fn rate_limit_key(ip: &str, path: &str) -> String {
	format!("{ip}|{path}")
}
