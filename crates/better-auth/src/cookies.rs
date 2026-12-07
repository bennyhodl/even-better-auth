//! Cookie names, attributes, serialization and parsing.
//!
//! Serialization follows better-call byte for byte (attribute order, value
//! encoding, signature format), so clients and a TypeScript better-auth
//! sharing the secret read our cookies and we read theirs.

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::options::{CookieAttributes, Options};
use crate::url::{encode_uri_component, try_decode};

pub const SECURE_COOKIE_PREFIX: &str = "__Secure-";
pub const HOST_COOKIE_PREFIX: &str = "__Host-";

#[derive(Debug, Clone, PartialEq)]
pub struct AuthCookie {
	pub name: String,
	pub attributes: CookieAttributes,
}

/// `createCookieGetter`: builds named cookies with the configured prefix,
/// `Secure` flag, domain and attribute overrides.
#[derive(Debug, Clone)]
pub struct CookieFactory {
	secure: bool,
	domain: Option<String>,
	cross_subdomain: bool,
	prefix: String,
	overrides: IndexMap<String, crate::options::CookieOverride>,
	defaults: CookieAttributes,
}

impl CookieFactory {
	pub fn new(options: &Options) -> Result<Self> {
		let base_url = match &options.base_url {
			Some(crate::options::BaseUrl::Static(s)) if !s.is_empty() => Some(s.as_str()),
			_ => None,
		};
		let dynamic_protocol = match &options.base_url {
			Some(crate::options::BaseUrl::Dynamic(d)) => d.protocol.as_deref(),
			_ => None,
		};
		let secure = match options.advanced.use_secure_cookies {
			Some(v) => v,
			None => match dynamic_protocol {
				Some("https") => true,
				Some("http") => false,
				_ => match base_url {
					Some(u) => u.starts_with("https://"),
					None => crate::env::is_production(),
				},
			},
		};
		let cross = options.advanced.cross_sub_domain_cookies.as_ref().is_some_and(|c| c.enabled);
		let domain = if cross {
			options
				.advanced
				.cross_sub_domain_cookies
				.as_ref()
				.and_then(|c| c.domain.clone())
				.filter(|d| !d.is_empty())
				.or_else(|| base_url.and_then(|u| url::Url::parse(u).ok()).and_then(|u| u.host_str().map(String::from)))
		} else {
			None
		};
		let dynamic = matches!(options.base_url, Some(crate::options::BaseUrl::Dynamic(_)));
		if cross && domain.is_none() && !dynamic {
			return Err(Error::config("baseURL is required when crossSubdomainCookies are enabled."));
		}
		Ok(CookieFactory {
			secure,
			domain,
			cross_subdomain: cross,
			prefix: options.advanced.cookie_prefix.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| "better-auth".into()),
			overrides: options.advanced.cookies.clone(),
			defaults: options.advanced.default_cookie_attributes.clone(),
		})
	}

	pub fn secure(&self) -> bool {
		self.secure
	}

	pub fn prefix(&self) -> &str {
		&self.prefix
	}

	/// The cookie `name` (e.g. `"session_token"`) with `overrides` applied
	/// under any configured attributes.
	pub fn create(&self, name: &str, overrides: CookieAttributes) -> AuthCookie {
		let configured = self.overrides.get(name);
		let base_name = configured
			.and_then(|c| c.name.clone())
			.filter(|n| !n.is_empty())
			.unwrap_or_else(|| format!("{}.{name}", self.prefix));
		let mut attrs = CookieAttributes {
			secure: Some(self.secure),
			same_site: Some("lax".into()),
			path: Some("/".into()),
			http_only: Some(true),
			..Default::default()
		};
		if self.cross_subdomain {
			attrs.domain = self.domain.clone();
		}
		attrs = attrs.merge(&self.defaults).merge(&overrides);
		if let Some(c) = configured {
			attrs = attrs.merge(&c.attributes);
		}
		AuthCookie {
			name: format!("{}{base_name}", if self.secure { SECURE_COOKIE_PREFIX } else { "" }),
			attributes: attrs,
		}
	}
}

/// The four core cookies, `getCookies` upstream.
#[derive(Debug, Clone)]
pub struct AuthCookies {
	pub session_token: AuthCookie,
	pub session_data: AuthCookie,
	pub dont_remember: AuthCookie,
	pub account_data: AuthCookie,
}

impl AuthCookies {
	pub fn new(factory: &CookieFactory, options: &Options) -> Self {
		let session_max_age = options.session.expires_in.filter(|v| *v != 0).unwrap_or(60 * 60 * 24 * 7);
		let cache_max_age = options.session.cookie_cache.max_age.filter(|v| *v != 0).unwrap_or(60 * 5);
		let max_age = |n| CookieAttributes { max_age: Some(n), ..Default::default() };
		AuthCookies {
			session_token: factory.create("session_token", max_age(session_max_age)),
			session_data: factory.create("session_data", max_age(cache_max_age)),
			dont_remember: factory.create("dont_remember", CookieAttributes::default()),
			account_data: factory.create("account_data", max_age(cache_max_age)),
		}
	}
}

/// better-call's `serializeCookie`, with the value already encoded.
pub fn serialize_cookie_value(name: &str, value: &str, options: &CookieAttributes) -> Result<String> {
	let mut opts = options.clone();
	let mut name = name.to_string();
	if let Some(prefix) = &opts.prefix {
		match prefix.as_str() {
			"secure" => name = format!("{SECURE_COOKIE_PREFIX}{name}"),
			"host" => name = format!("{HOST_COOKIE_PREFIX}{name}"),
			_ => {}
		}
	}
	let lower = name.to_lowercase();
	if lower.starts_with("__host-") {
		opts.secure = Some(true);
		opts.path = Some("/".into());
		opts.domain = None;
	} else if lower.starts_with("__secure-") {
		opts.secure = Some(true);
	}
	if opts.partitioned == Some(true) || opts.same_site.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("none")) {
		opts.secure = Some(true);
	}
	let mut cookie = format!("{name}={value}");
	if let Some(max_age) = opts.max_age.filter(|m| *m >= 0) {
		if max_age > 34_560_000 {
			return Err(Error::internal(
				"Cookies Max-Age SHOULD NOT be greater than 400 days (34560000 seconds) in duration.",
			));
		}
		cookie.push_str(&format!("; Max-Age={max_age}"));
	}
	if let Some(d) = opts.domain.as_deref().filter(|d| !d.is_empty()) {
		cookie.push_str(&format!("; Domain={d}"));
	}
	if let Some(p) = opts.path.as_deref().filter(|p| !p.is_empty()) {
		cookie.push_str(&format!("; Path={p}"));
	}
	if let Some(expires) = opts.expires.as_ref().and_then(crate::time::to_ms) {
		let date = crate::runtime::from_ms(expires);
		cookie.push_str(&format!("; Expires={}", date.format("%a, %d %b %Y %H:%M:%S GMT")));
	}
	if opts.http_only == Some(true) {
		cookie.push_str("; HttpOnly");
	}
	if opts.secure == Some(true) {
		cookie.push_str("; Secure");
	}
	if let Some(s) = opts.same_site.as_deref().filter(|s| !s.is_empty()) {
		let mut c = s.chars();
		let cap = c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default();
		cookie.push_str(&format!("; SameSite={cap}"));
	}
	if opts.partitioned == Some(true) {
		cookie.push_str("; Partitioned");
	}
	Ok(cookie)
}

/// `serializeCookie`: encodes the value with `encodeURIComponent`.
pub fn serialize_cookie(name: &str, value: &str, options: &CookieAttributes) -> Result<String> {
	serialize_cookie_value(name, &encode_uri_component(value), options)
}

/// `serializeSignedCookie`.
pub fn serialize_signed_cookie(name: &str, value: &str, secret: &str, options: &CookieAttributes) -> Result<String> {
	serialize_cookie_value(name, &crate::crypto::sign_cookie_value(value, secret), options)
}

/// better-call's `parseCookies` (lenient; used for `ctx.getCookie`).
pub fn parse_cookies_lenient(s: &str) -> IndexMap<String, String> {
	let mut out = IndexMap::new();
	let mut index = 0;
	let b = s.as_bytes();
	while index < s.len() {
		let Some(eq) = s[index..].find('=').map(|i| i + index) else { break };
		let end = s[index..].find(';').map(|i| i + index);
		let end = match end {
			None => s.len(),
			Some(e) if e < eq => {
				index = s[..eq].rfind(';').map(|i| i + 1).unwrap_or(0);
				// Same as JS `lastIndexOf(";", eqIdx - 1) + 1`.
				if index <= e {
					index = e + 1;
				}
				continue;
			}
			Some(e) => e,
		};
		let key = s[index..eq].trim().to_string();
		if !out.contains_key(&key) {
			let mut val = s[eq + 1..end].trim();
			if val.as_bytes().first() == Some(&b'"') && !val.is_empty() {
				val = val.get(1..val.len().saturating_sub(1)).unwrap_or("");
			}
			out.insert(key, try_decode(val));
		}
		index = end + 1;
		let _ = b;
	}
	out
}

fn is_cookie_name(s: &str) -> bool {
	!s.is_empty()
		&& s.bytes().all(|c| {
			matches!(c, 0x21 | 0x23..=0x27 | 0x2A | 0x2B | 0x2D | 0x2E | 0x30..=0x39 | 0x41..=0x5A | 0x5E | 0x5F | 0x60 | 0x61..=0x7A | 0x7C | 0x7E)
		})
}

fn is_cookie_value(s: &str) -> bool {
	s.bytes().all(|c| matches!(c, 0x20 | 0x21 | 0x23..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E))
}

fn unquote(v: &str) -> &str {
	if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') { &v[1..v.len() - 1] } else { v }
}

/// better-auth's strict `parseCookies` (cookie-utils).
pub fn parse_cookies(s: &str) -> IndexMap<String, String> {
	let mut out = IndexMap::new();
	if s.len() < 2 {
		return out;
	}
	for chunk in s.split(';') {
		let Some(eq) = chunk.find('=') else { continue };
		let key = chunk[..eq].trim_matches([' ', '\t']);
		let val = unquote(chunk[eq + 1..].trim_matches([' ', '\t']));
		if is_cookie_name(key) && is_cookie_value(val) {
			out.insert(key.to_string(), try_decode(val));
		}
	}
	out
}

/// `splitSetCookieHeader`: splits a folded `set-cookie` header.
pub fn split_set_cookie_header(h: &str) -> Vec<String> {
	let mut out = vec![];
	if h.is_empty() {
		return out;
	}
	let b = h.as_bytes();
	let (mut start, mut i) = (0, 0);
	while i < b.len() {
		if b[i] == b',' {
			let mut j = i + 1;
			while j < b.len() && b[j] == b' ' {
				j += 1;
			}
			while j < b.len() && !matches!(b[j], b'=' | b';' | b',') {
				j += 1;
			}
			if j < b.len() && b[j] == b'=' {
				let part = h[start..i].trim();
				if !part.is_empty() {
					out.push(part.to_string());
				}
				start = i + 1;
				while start < b.len() && b[start] == b' ' {
					start += 1;
				}
				i = start;
				continue;
			}
		}
		i += 1;
	}
	let last = h[start..].trim();
	if !last.is_empty() {
		out.push(last.to_string());
	}
	out
}

/// The name of a `set-cookie` entry.
pub fn set_cookie_name(entry: &str) -> &str {
	entry.split(';').next().unwrap_or_default().split('=').next().unwrap_or_default().trim()
}

/// The decoded value of a `set-cookie` entry.
pub fn set_cookie_value(entry: &str) -> String {
	let pair = entry.split(';').next().unwrap_or_default();
	let value = pair.split_once('=').map(|(_, v)| v).unwrap_or_default();
	try_decode(unquote(value))
}

/// The `max-age` of a `set-cookie` entry.
pub fn set_cookie_max_age(entry: &str) -> Option<i64> {
	entry.split(';').skip(1).find_map(|a| {
		let (k, v) = a.split_once('=')?;
		k.trim().eq_ignore_ascii_case("max-age").then(|| v.trim().parse().ok()).flatten()
	})
}

/// `parseSetCookieHeader`: each cookie's decoded `value` and attributes
/// (`max-age`, `expires` as ISO, `domain`, `path`, `secure`, `httponly`,
/// `samesite`, `partitioned`, others as given); a later entry for a name
/// replaces an earlier one. A `max-age` that is not a number is `null`, an
/// `expires` that is not a date is `"Invalid Date"`.
pub fn parse_set_cookie_header(h: &str) -> IndexMap<String, serde_json::Map<String, serde_json::Value>> {
	use serde_json::{Value, json};
	let mut out = IndexMap::new();
	for entry in split_set_cookie_header(h) {
		let mut parts = entry.split(';').map(str::trim);
		let name_value = parts.next().unwrap_or_default();
		let (name, value) = name_value.split_once('=').unwrap_or((name_value, ""));
		if name.is_empty() {
			continue;
		}
		let mut attrs = serde_json::Map::new();
		attrs.insert("value".into(), json!(try_decode(unquote(value))));
		for attribute in parts {
			let (key, raw) = attribute.split_once('=').unwrap_or((attribute, ""));
			let key = key.trim().to_lowercase();
			let given = (!raw.is_empty()).then(|| raw.trim().to_string());
			let v = match key.as_str() {
				"max-age" => given.map(|v| crate::js::parse_int(&v).map(Value::from).unwrap_or(Value::Null)),
				"expires" => given.map(|v| json!(http_date(&v).unwrap_or_else(|| "Invalid Date".into()))),
				"domain" | "path" => given.map(Value::String),
				"secure" | "httponly" | "partitioned" => Some(json!(true)),
				"samesite" => given.map(|v| json!(v.to_lowercase())),
				_ => Some(given.map(Value::String).unwrap_or(json!(true))),
			};
			match v {
				Some(v) => attrs.insert(key, v),
				None => attrs.remove(&key),
			};
		}
		out.insert(name.to_string(), attrs);
	}
	out
}

/// An HTTP date (`Wed, 21 Oct 2015 07:28:00 GMT`) as an ISO string. Like
/// JS `Date`, the weekday is not checked against the date.
fn http_date(s: &str) -> Option<String> {
	let without_weekday = s.split_once(',').map(|(_, rest)| rest.trim()).unwrap_or(s);
	let parsed = chrono::DateTime::parse_from_rfc2822(without_weekday).or_else(|_| chrono::DateTime::parse_from_rfc3339(s)).ok()?;
	Some(crate::time::iso(parsed.with_timezone(&chrono::Utc)))
}

/// A `cookie` header from name-value pairs, values URI-encoded.
fn cookie_header(map: &IndexMap<String, String>) -> String {
	map.iter().map(|(k, v)| format!("{k}={}", encode_uri_component(v))).collect::<Vec<_>>().join("; ")
}

/// `setRequestCookie`: the `cookie` header with `name` set to `value`.
pub fn set_request_cookie(cookie_header_value: Option<&str>, name: &str, value: &str) -> String {
	let mut map = parse_cookies(cookie_header_value.unwrap_or_default());
	if is_cookie_name(name) {
		map.insert(name.to_string(), value.to_string());
	}
	cookie_header(&map)
}

/// `applySetCookies`: the `cookie` header with the cookies of `set_cookies`
/// applied, as a browser would send them next.
pub fn apply_set_cookies(cookie_header_value: Option<&str>, set_cookies: &[String]) -> String {
	let mut map = parse_cookies(cookie_header_value.unwrap_or_default());
	for set_cookie in set_cookies {
		for (name, attrs) in parse_set_cookie_header(set_cookie) {
			if is_cookie_name(&name) {
				map.insert(name, attrs["value"].as_str().unwrap_or_default().to_string());
			}
		}
	}
	cookie_header(&map)
}

/// `getSessionCookie`: the session token cookie in a `cookie` header,
/// `__Secure-` first, `prefix.name` before `prefix-name`.
pub fn get_session_cookie(cookie_header_value: &str, prefix: &str, name: &str) -> Option<String> {
	let cookies = parse_cookies(cookie_header_value);
	let get = |n: &str| cookies.get(&format!("{SECURE_COOKIE_PREFIX}{n}")).or_else(|| cookies.get(n)).cloned();
	[format!("{prefix}.{name}"), format!("{prefix}-{name}")].iter().find_map(|n| get(n).filter(|v| !v.is_empty()))
}

pub fn strip_secure_prefix(name: &str) -> &str {
	name.strip_prefix(SECURE_COOKIE_PREFIX).or_else(|| name.strip_prefix(HOST_COOKIE_PREFIX)).unwrap_or(name)
}

const MAX_COOKIE_SIZE: usize = 4050;
const MAX_COOKIE_CHUNKS: usize = 100;

/// Index of a chunk cookie `"<name>.<n>"`.
pub fn chunk_index(cookie_name: &str, name: &str) -> Option<usize> {
	let suffix = name.strip_prefix(cookie_name)?.strip_prefix('.')?;
	let n: usize = suffix.parse().ok()?;
	(n.to_string() == suffix).then_some(n)
}

/// One cookie to set.
#[derive(Debug, Clone)]
pub struct CookieWrite {
	pub name: String,
	pub value: String,
	pub attributes: CookieAttributes,
}

/// What `chunk` decides for a large value: the cookies to write, or a
/// warning that it was too large even chunked.
pub struct Chunked {
	pub writes: Vec<CookieWrite>,
	pub too_large: bool,
	pub chunk_count: usize,
}

/// The session/account store: writes a value split over `name.0`,
/// `name.1`, ... when it exceeds the cookie size limit, expiring chunks the
/// request had that are no longer needed.
pub fn chunk_store(cookie_name: &str, request_cookie_header: Option<&str>, value: Option<&str>, attrs: &CookieAttributes) -> Chunked {
	let existing: Vec<String> = request_cookie_header
		.map(parse_cookies)
		.unwrap_or_default()
		.into_keys()
		.filter(|n| n == cookie_name || chunk_index(cookie_name, n).is_some())
		.collect();
	let mut writes: IndexMap<String, CookieWrite> = existing
		.into_iter()
		.map(|name| {
			let w = CookieWrite { name: name.clone(), value: String::new(), attributes: CookieAttributes { max_age: Some(0), ..attrs.clone() } };
			(name, w)
		})
		.collect();
	let Some(value) = value else {
		return Chunked { writes: writes.into_values().collect(), too_large: false, chunk_count: 0 };
	};
	let probe = format!("{cookie_name}.{}", MAX_COOKIE_CHUNKS - 1);
	let overhead = serialize_cookie(&probe, "", attrs).map(|s| s.len()).unwrap_or(0);
	let chunk_size = MAX_COOKIE_SIZE.saturating_sub(overhead);
	let count = if chunk_size > 0 { value.len().div_ceil(chunk_size) } else { usize::MAX };
	if count <= 1 {
		writes.insert(
			cookie_name.into(),
			CookieWrite { name: cookie_name.into(), value: value.into(), attributes: attrs.clone() },
		);
		return Chunked { writes: writes.into_values().collect(), too_large: false, chunk_count: 1 };
	}
	if count > MAX_COOKIE_CHUNKS {
		return Chunked { writes: writes.into_values().collect(), too_large: true, chunk_count: count };
	}
	for i in 0..count {
		let name = format!("{cookie_name}.{i}");
		let end = ((i + 1) * chunk_size).min(value.len());
		let w = CookieWrite { name: name.clone(), value: value[i * chunk_size..end].to_string(), attributes: attrs.clone() };
		writes.insert(name, w);
	}
	Chunked { writes: writes.into_values().collect(), too_large: false, chunk_count: count }
}

/// Reads a cookie that may be split into chunks, `getChunkedCookie`.
pub fn read_chunked(cookie_name: &str, lenient: &IndexMap<String, String>, cookie_header: Option<&str>) -> Option<String> {
	if let Some(v) = lenient.get(cookie_name).filter(|v| !v.is_empty()) {
		return Some(v.clone());
	}
	let mut chunks: Vec<(usize, String)> = parse_cookies(cookie_header?)
		.into_iter()
		.filter_map(|(n, v)| chunk_index(cookie_name, &n).map(|i| (i, v)))
		.collect();
	if chunks.is_empty() {
		return None;
	}
	chunks.sort_by_key(|(i, _)| *i);
	Some(chunks.into_iter().map(|(_, v)| v).collect())
}
