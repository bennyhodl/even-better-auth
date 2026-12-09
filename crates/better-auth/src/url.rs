//! URL helpers: base URL resolution, origin matching, wildcards and JS-style
//! percent-encoding. `url::Url` implements the WHATWG URL standard, the same
//! parser behind JS `new URL()`.

use http::HeaderMap;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use url::Url;

use crate::env;
use crate::error::{Error, Result};
use crate::host::is_loopback_host;
use crate::options::DynamicBaseUrl;

/// `encodeURIComponent`'s unreserved set: `A-Z a-z 0-9 - _ . ! ~ * ' ( )`.
const URI_COMPONENT: &AsciiSet =
	&NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'!').remove(b'~').remove(b'*').remove(b'\'').remove(b'(').remove(b')');

pub fn encode_uri_component(s: &str) -> String {
	utf8_percent_encode(s, URI_COMPONENT).to_string()
}

/// `decodeURIComponent`, `None` where JS throws.
pub fn decode_uri_component(s: &str) -> Option<String> {
	if !s.contains('%') {
		return Some(s.to_string());
	}
	// JS rejects a `%` not followed by two hex digits.
	let b = s.as_bytes();
	let mut i = 0;
	while i < b.len() {
		if b[i] == b'%' {
			if !b.get(i + 1).is_some_and(u8::is_ascii_hexdigit) || !b.get(i + 2).is_some_and(u8::is_ascii_hexdigit) {
				return None;
			}
			i += 3;
		} else {
			i += 1;
		}
	}
	percent_decode_str(s).decode_utf8().ok().map(|c| c.into_owned())
}

/// better-call's `tryDecode`: decode when possible, else keep as-is.
pub fn try_decode(s: &str) -> String {
	decode_uri_component(s).unwrap_or_else(|| s.to_string())
}

pub fn trim_trailing_slashes(s: &str) -> &str {
	s.trim_end_matches('/')
}

fn has_path(url: &str) -> Result<bool> {
	let u = Url::parse(url).map_err(|_| Error::config(format!("Invalid base URL: {url}. Please provide a valid base URL.")))?;
	let p = trim_trailing_slashes(u.path());
	Ok(!p.is_empty() && p != "/")
}

fn assert_has_protocol(url: &str) -> Result<()> {
	match Url::parse(url) {
		Ok(u) if u.scheme() == "http" || u.scheme() == "https" => Ok(()),
		Ok(_) => Err(Error::config(format!("Invalid base URL: {url}. URL must include 'http://' or 'https://'"))),
		Err(_) => Err(Error::config(format!("Invalid base URL: {url}. Please provide a valid base URL."))),
	}
}

/// Appends `path` to `url` unless it already has a path.
pub fn with_path(url: &str, path: Option<&str>) -> Result<String> {
	assert_has_protocol(url)?;
	if has_path(url)? {
		return Ok(url.to_string());
	}
	let trimmed = trim_trailing_slashes(url);
	let path = path.unwrap_or("/api/auth");
	if path.is_empty() || path == "/" {
		return Ok(trimmed.to_string());
	}
	let path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
	Ok(format!("{trimmed}{path}"))
}

fn validate_proxy_header(header: &str, kind: &str) -> bool {
	if header.trim().is_empty() {
		return false;
	}
	if kind == "proto" {
		return header == "http" || header == "https";
	}
	let lower = header.to_lowercase();
	if header.contains("..")
		|| header.contains('\0')
		|| header.chars().any(char::is_whitespace)
		|| header.starts_with('.')
		|| header.contains(['<', '>', '\'', '"'])
		|| lower.contains("javascript:")
		|| lower.contains("file:")
		|| lower.contains("data:")
	{
		return false;
	}
	let host_re =
		regex_lite::Regex::new(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*(:[0-9]{1,5})?$")
			.unwrap();
	let v4 = regex_lite::Regex::new(r"^(\d{1,3}\.){3}\d{1,3}(:[0-9]{1,5})?$").unwrap();
	let v6 = regex_lite::Regex::new(r"^\[[0-9a-fA-F:]+\](:[0-9]{1,5})?$").unwrap();
	let localhost = regex_lite::Regex::new(r"(?i)^localhost(:[0-9]{1,5})?$").unwrap();
	host_re.is_match(header) || v4.is_match(header) || v6.is_match(header) || localhost.is_match(header)
}

/// What a request looks like to base URL resolution.
#[derive(Debug, Clone, Copy)]
pub struct Source<'a> {
	pub headers: &'a HeaderMap,
	/// The request URL, when there is a request (not just headers).
	pub url: Option<&'a str>,
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
	h.get(name).and_then(|v| v.to_str().ok())
}

/// `getBaseURL`: configured URL, then env, then trusted forwarded headers,
/// then the request's own origin.
pub fn get_base_url(
	url: Option<&str>,
	path: Option<&str>,
	request: Option<Source<'_>>,
	load_env: bool,
	trusted_proxy_headers: bool,
) -> Result<Option<String>> {
	if let Some(u) = url.filter(|u| !u.is_empty()) {
		return with_path(u, path).map(Some);
	}
	if load_env {
		let from_env =
			["BETTER_AUTH_URL", "NEXT_PUBLIC_BETTER_AUTH_URL", "PUBLIC_BETTER_AUTH_URL", "NUXT_PUBLIC_BETTER_AUTH_URL", "NUXT_PUBLIC_AUTH_URL"]
				.iter()
				.find_map(|k| env::var(k).filter(|v| !v.is_empty()))
				.or_else(|| env::var("BASE_URL").filter(|v| !v.is_empty() && v != "/"));
		if let Some(u) = from_env {
			return with_path(&u, path).map(Some);
		}
	}
	if let Some(req) = request {
		let (host, proto) = (header(req.headers, "x-forwarded-host"), header(req.headers, "x-forwarded-proto"));
		if let (Some(host), Some(proto)) = (host, proto)
			&& trusted_proxy_headers
			&& validate_proxy_header(proto, "proto")
			&& validate_proxy_header(host, "host")
			&& let Ok(u) = with_path(&format!("{proto}://{host}"), path)
		{
			return Ok(Some(u));
		}
		if let Some(u) = req.url {
			let origin = get_origin(u).ok_or_else(|| Error::config("Could not get origin from request. Please provide a valid base URL."))?;
			return with_path(&origin, path).map(Some);
		}
	}
	Ok(None)
}

/// `new URL(url).origin`, `None` for opaque origins and invalid URLs.
pub fn get_origin(url: &str) -> Option<String> {
	let u = Url::parse(url).ok()?;
	let origin = u.origin().ascii_serialization();
	(origin != "null").then_some(origin)
}

/// `new URL(url).protocol`, e.g. `"https:"`.
pub fn get_protocol(url: &str) -> Option<String> {
	Url::parse(url).ok().map(|u| format!("{}:", u.scheme()))
}

/// `new URL(url).host`, with the port.
pub fn get_host(url: &str) -> Option<String> {
	let u = Url::parse(url).ok()?;
	let host = u.host_str()?;
	Some(match u.port() {
		Some(p) => format!("{host}:{p}"),
		None => host.to_string(),
	})
}

pub fn get_host_from_source(source: Source<'_>, trusted_proxy_headers: bool) -> Option<String> {
	if trusted_proxy_headers && let Some(h) = header(source.headers, "x-forwarded-host").filter(|h| validate_proxy_header(h, "host")) {
		return Some(h.to_string());
	}
	if let Some(h) = header(source.headers, "host").filter(|h| validate_proxy_header(h, "host")) {
		return Some(h.to_string());
	}
	source.url.and_then(get_host)
}

pub fn get_protocol_from_source(source: Source<'_>, config: Option<&str>, trusted_proxy_headers: bool) -> &'static str {
	match config {
		Some("http") => return "http",
		Some("https") => return "https",
		_ => {}
	}
	if trusted_proxy_headers && let Some(p) = header(source.headers, "x-forwarded-proto").filter(|p| validate_proxy_header(p, "proto")) {
		return if p == "http" { "http" } else { "https" };
	}
	if let Some(u) = source.url.and_then(|u| Url::parse(u).ok()) {
		match u.scheme() {
			"http" => return "http",
			"https" => return "https",
			_ => {}
		}
	}
	if let Some(host) = get_host_from_source(source, trusted_proxy_headers) {
		let hostname = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host.as_str(), |(h, _)| h);
		let hostname = hostname.trim_start_matches('[').trim_end_matches(']').to_lowercase();
		if hostname == "localhost" || hostname.ends_with(".localhost") || hostname == "::1" || hostname.starts_with("127.") {
			return "http";
		}
	}
	"https"
}

pub fn matches_host_pattern(host: &str, pattern: &str) -> bool {
	if host.is_empty() || pattern.is_empty() {
		return false;
	}
	let norm = |s: &str| {
		let s = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")).unwrap_or(s);
		s.split('/').next().unwrap_or_default().to_lowercase()
	};
	let (h, p) = (norm(host), norm(pattern));
	if p.contains('*') || p.contains('?') {
		return wildcard_match(&p, &h);
	}
	h == p
}

pub fn resolve_dynamic_base_url(config: &DynamicBaseUrl, source: Source<'_>, base_path: &str, trusted_proxy_headers: bool) -> Result<String> {
	let Some(host) = get_host_from_source(source, trusted_proxy_headers) else {
		if let Some(f) = &config.fallback {
			return with_path(f, Some(base_path));
		}
		return Err(Error::config("Could not determine host from request headers. Please provide a fallback URL in your baseURL config."));
	};
	if config.allowed_hosts.iter().any(|p| matches_host_pattern(&host, p)) {
		let proto = get_protocol_from_source(source, config.protocol.as_deref(), trusted_proxy_headers);
		return with_path(&format!("{proto}://{host}"), Some(base_path));
	}
	if let Some(f) = &config.fallback {
		return with_path(f, Some(base_path));
	}
	Err(Error::config(format!(
		"Host \"{host}\" is not in the allowed hosts list. Allowed hosts: {}. Add this host to your allowedHosts config or provide a fallback URL.",
		config.allowed_hosts.join(", ")
	)))
}

/// `normalizePathname`: the request path relative to `base_path`, without
/// trailing slashes.
pub fn normalize_pathname(request_url: &str, base_path: &str) -> String {
	let Ok(u) = Url::parse(request_url) else { return "/".into() };
	let pathname = trim_trailing_slashes(u.path());
	let pathname = if pathname.is_empty() { "/" } else { pathname };
	let base = trim_trailing_slashes(base_path);
	if base.is_empty() {
		return pathname.to_string();
	}
	if pathname == base {
		return "/".into();
	}
	if let Some(rest) = pathname.strip_prefix(&format!("{base}/")) {
		let rest = trim_trailing_slashes(rest);
		return if rest.is_empty() { "/".into() } else { format!("/{rest}") };
	}
	pathname.to_string()
}

const URL_REFERENCE_ORIGIN: &str = "https://better-auth.invalid";

/// `appendQueryParams`: adds `params` to an absolute or root-relative URL.
pub fn append_query_params(input: &str, params: &[(&str, &str)]) -> Result<String> {
	let relative = input.starts_with('/');
	if input.starts_with("//") || input.starts_with("/\\") {
		return Err(Error::internal("Expected an absolute or root-relative URL"));
	}
	let mut parsed = if relative { Url::parse(URL_REFERENCE_ORIGIN).and_then(|b| b.join(input)) } else { Url::parse(input) }
		.map_err(|e| Error::internal(e.to_string()))?;
	if relative && parsed.origin().ascii_serialization() != URL_REFERENCE_ORIGIN {
		return Err(Error::internal("Expected an absolute or root-relative URL"));
	}
	let query = form_urlencode(params);
	if query.is_empty() {
		return Ok(input.to_string());
	}
	let search = parsed.query().unwrap_or_default().to_string();
	let new = if search.is_empty() {
		query
	} else if search.ends_with('&') {
		format!("{search}{query}")
	} else {
		format!("{search}&{query}")
	};
	parsed.set_query(Some(&new));
	let href = parsed.as_str().to_string();
	Ok(if relative { href[URL_REFERENCE_ORIGIN.len()..].to_string() } else { href })
}

/// `url.searchParams.set(key, value)`: in place of the first `key`, the
/// others dropped.
pub fn set_query_param(url: &mut Url, key: &str, value: &str) {
	let mut pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
	match pairs.iter().position(|(k, _)| k == key) {
		Some(first) => {
			pairs[first].1 = value.into();
			let mut at = 0;
			pairs.retain(|(k, _)| {
				at += 1;
				at - 1 == first || k != key
			});
		}
		None => pairs.push((key.into(), value.into())),
	}
	url.query_pairs_mut().clear().extend_pairs(pairs);
}

/// `new URLSearchParams(params).toString()`.
pub fn form_urlencode(params: &[(&str, &str)]) -> String {
	url::form_urlencoded::Serializer::new(String::new()).extend_pairs(params).finish()
}

pub const DANGEROUS_URL_SCHEMES: [&str; 3] = ["javascript:", "data:", "vbscript:"];

pub fn is_safe_url_scheme(value: &str) -> bool {
	match Url::parse(value) {
		Ok(u) => !DANGEROUS_URL_SCHEMES.contains(&format!("{}:", u.scheme()).as_str()),
		Err(_) => true,
	}
}

// ---- wildcard matching ------------------------------------------------------

fn escape_char(c: char, out: &mut String) {
	if "-^$+.()|[]{}*?\\".contains(c) {
		out.push('\\');
	}
	out.push(c);
}

/// `wildcardMatch(pattern)(sample)` with the default `/` separator: `?` is
/// one non-separator char, `*` any run of them, a `**` segment crosses
/// separators.
pub fn wildcard_match(pattern: &str, sample: &str) -> bool {
	let sep = r"[/\\]";
	let wildcard = r"[^/\\]";
	let required = format!("{sep}+?");
	let optional = format!("{sep}*?");
	let segments: Vec<&str> = pattern.split('/').collect();
	let mut re = String::from("^");
	for (s, segment) in segments.iter().enumerate() {
		if segment.is_empty() && s > 0 {
			continue;
		}
		let current = if s == segments.len() - 1 {
			optional.clone()
		} else if segments.get(s + 1) != Some(&"**") {
			required.clone()
		} else {
			String::new()
		};
		if *segment == "**" {
			if !current.is_empty() {
				if s != 0 {
					re.push_str(&current);
				}
				re.push_str(&format!("(?:{wildcard}*?{current})*?"));
			}
			continue;
		}
		let chars: Vec<char> = segment.chars().collect();
		let mut c = 0;
		while c < chars.len() {
			match chars[c] {
				'\\' => {
					if c < chars.len() - 1 {
						escape_char(chars[c + 1], &mut re);
						c += 1;
					}
				}
				'?' => re.push_str(wildcard),
				'*' => re.push_str(&format!("{wildcard}*?")),
				ch => escape_char(ch, &mut re),
			}
			c += 1;
		}
		re.push_str(&current);
	}
	re.push('$');
	regex_lite::Regex::new(&re).is_ok_and(|r| r.is_match(sample))
}

// ---- origin matching --------------------------------------------------------

fn has_control_char(s: &str) -> bool {
	s.chars().any(|c| ('\u{0}'..='\u{1f}').contains(&c) || ('\u{7f}'..='\u{9f}').contains(&c))
}

fn is_allowed_ipv4_host(pattern_authority: &str, authority: &str) -> bool {
	let pattern_host = pattern_authority.split(':').next().unwrap_or_default();
	let looks_ip = !pattern_host.is_empty()
		&& pattern_host.bytes().any(|b| b.is_ascii_digit())
		&& pattern_host.bytes().all(|b| b.is_ascii_digit() || b"*?.".contains(&b));
	if !looks_ip {
		return true;
	}
	crate::ip::is_ipv4(authority.split(':').next().unwrap_or_default())
}

fn normalize_path(path: &str) -> String {
	let decoded = decode_uri_component(path).unwrap_or_else(|| path.to_string());
	let mut segments: Vec<&str> = vec![];
	for seg in decoded.split('/') {
		match seg {
			".." => {
				segments.pop();
			}
			"." | "" => {}
			s => segments.push(s),
		}
	}
	if segments.is_empty() { String::new() } else { format!("/{}", segments.join("/")) }
}

struct CustomOrigin {
	scheme: String,
	authority: String,
	path: String,
}

fn parse_custom_scheme_origin(value: &str, wildcard: bool) -> Option<CustomOrigin> {
	if has_control_char(value) {
		return None;
	}
	let end = value.find(':').filter(|i| *i > 0)?;
	let scheme = value[..end].to_lowercase();
	let mut rest = &value[end + 1..];
	let mut authority = "";
	if let Some(r) = rest.strip_prefix("//") {
		let stop: &[char] = if wildcard { &['/', '#'] } else { &['/', '?', '#'] };
		match r.find(stop) {
			None => {
				authority = r;
				rest = "";
			}
			Some(i) => {
				authority = &r[..i];
				rest = &r[i..];
			}
		}
	}
	let stop: &[char] = if wildcard { &['#'] } else { &['?', '#'] };
	let path = match rest.find(stop) {
		None => rest,
		Some(i) => &rest[..i],
	};
	Some(CustomOrigin { scheme, authority: authority.to_lowercase(), path: normalize_path(path) })
}

fn is_safe_relative_url(value: &str) -> bool {
	if !value.starts_with('/') || value.starts_with("//") || value.contains('\\') || has_control_char(value) {
		return false;
	}
	let path = value.split(['?', '#']).next().unwrap_or_default();
	let lower = path.to_lowercase();
	if lower.contains("%2f") || lower.contains("%5c") {
		return false;
	}
	Url::parse(URL_REFERENCE_ORIGIN).and_then(|b| b.join(value)).is_ok_and(|u| u.origin().ascii_serialization() == URL_REFERENCE_ORIGIN)
}

/// `matchesOriginPattern`: whether `url` is covered by a trusted-origin
/// `pattern` (exact origins, wildcards, custom schemes, relative paths).
pub fn matches_origin_pattern(url: &str, pattern: &str, allow_relative_paths: bool) -> bool {
	if url.starts_with('/') {
		return allow_relative_paths && is_safe_relative_url(url);
	}
	let has_wildcard = pattern.contains('*') || pattern.contains('?');
	if has_wildcard && !pattern.contains("://") {
		let Some(host) = get_host(url) else { return false };
		return wildcard_match(pattern, &host) && is_allowed_ipv4_host(pattern, &host);
	}
	let protocol = get_protocol(url);
	if matches!(protocol.as_deref(), Some("http:") | Some("https:") | None) {
		if !has_wildcard {
			return get_origin(url).as_deref() == Some(pattern);
		}
		let Some(origin) = get_origin(url) else { return false };
		if !wildcard_match(pattern, &origin) {
			return false;
		}
		let after = |s: &str| s.find("://").map(|i| s[i + 3..].to_string()).unwrap_or_default();
		return is_allowed_ipv4_host(&after(pattern), &after(&origin));
	}
	let (Some(parsed), Some(pat)) = (parse_custom_scheme_origin(url, false), parse_custom_scheme_origin(pattern, has_wildcard)) else {
		return false;
	};
	if parsed.scheme != pat.scheme {
		return false;
	}
	if has_wildcard {
		if parsed.authority.contains('@') {
			return false;
		}
		if !pat.authority.is_empty()
			&& !(wildcard_match(&pat.authority, &parsed.authority) && is_allowed_ipv4_host(&pat.authority, &parsed.authority))
		{
			return false;
		}
		return pat.path.is_empty() || wildcard_match(&pat.path, if parsed.path.is_empty() { "/" } else { &parsed.path });
	}
	if !pat.authority.is_empty() && parsed.authority != pat.authority {
		return false;
	}
	if pat.path.is_empty() {
		return true;
	}
	parsed.path == pat.path || parsed.path.starts_with(&format!("{}/", pat.path))
}

/// Trusted origins implied by a dynamic base URL's allowed hosts.
pub fn dynamic_trusted_origins(config: &DynamicBaseUrl) -> Vec<String> {
	let mut out = vec![];
	let proto = config.protocol.as_deref();
	for host in &config.allowed_hosts {
		if !host.contains("://") {
			if matches!(proto, None | Some("https") | Some("auto")) {
				out.push(format!("https://{host}"));
			}
			if matches!(proto, Some("http") | Some("auto")) || is_loopback_host(host) {
				out.push(format!("http://{host}"));
			}
		} else {
			out.push(host.clone());
		}
	}
	if let Some(origin) = config.fallback.as_deref().and_then(get_origin) {
		out.push(origin);
	}
	out
}

/// Parses `application/x-www-form-urlencoded` bytes.
pub fn form_urlencoded_parse(body: &[u8]) -> Vec<(String, String)> {
	url::form_urlencoded::parse(body).into_owned().collect()
}
