//! The `WWW-Authenticate` challenges a resource server answers a failed
//! access token request with, `resource-challenge.ts` of
//! `@better-auth/oauth-provider` upstream: RFC 6750 with the RFC 9728
//! `resource_metadata` pointer, `insufficient_scope` for a step-up, and RFC
//! 9449's `DPoP` challenge.
//!
//! It lives beside [`verify`](super::verify) rather than in the provider
//! crate: a resource server that only checks tokens answers with these
//! challenges, and has no provider to depend on.

use http::HeaderMap;
use serde_json::{Map, Value, json};

use super::dpop::{self, SIGNING_ALGORITHMS as DPOP_SIGNING_ALGORITHMS, Scheme};
use super::verify::is_insufficient_scope_error;
use crate::error::{ApiError, Error, Result};

/// `challengeHeaders`: `WWW-Authenticate`, exposed to cross-origin callers,
/// since a browser hides it from them otherwise.
pub fn challenge_headers(challenge: &str) -> HeaderMap {
	let mut headers = HeaderMap::new();
	if let Ok(value) = challenge.parse() {
		headers.insert("www-authenticate", value);
	}
	headers.insert("access-control-expose-headers", "WWW-Authenticate".parse().unwrap());
	headers
}

fn type_error(message: impl Into<String>) -> Error {
	Error::Internal { name: "TypeError".into(), message: message.into(), cause: None }
}

/// `quoteAuthParam`.
fn quote(value: &str) -> Result<String> {
	if value.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f) {
		return Err(type_error("invalid WWW-Authenticate parameter"));
	}
	Ok(value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn is_scope_token(scope: &str) -> bool {
	!scope.is_empty() && scope.bytes().all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}

/// `serializeChallengeScopes`.
fn serialize_scopes(scopes: Option<&[String]>) -> Result<Option<String>> {
	let Some(scopes) = scopes else { return Ok(None) };
	let mut unique: Vec<&str> = vec![];
	for scope in scopes {
		if !is_scope_token(scope) {
			return Err(type_error(format!("invalid challenge scope: {}", Value::String(scope.clone()))));
		}
		if !unique.contains(&scope.as_str()) {
			unique.push(scope);
		}
	}
	Ok(Some(unique.join(" ")))
}

/// `formatErrorDescription`: a message in RFC 6750 §3's character set:
/// `"` becomes `'`, other excluded characters a space; nothing left is
/// none.
fn format_description(description: Option<&str>) -> Option<String> {
	let mut out = String::new();
	let mut pending_space = false;
	for c in description?.replace('"', "'").chars() {
		let allowed = matches!(c as u32, 0x20..=0x21 | 0x23..=0x5b | 0x5d..=0x7e);
		if !allowed || c == ' ' {
			pending_space = true;
			continue;
		}
		if pending_space && !out.is_empty() {
			out.push(' ');
		}
		pending_space = false;
		out.push(c);
	}
	(!out.is_empty()).then_some(out)
}

/// `buildDpopChallengeValue` (RFC 9449 §7.1).
pub fn dpop_challenge(error: &str, description: Option<&str>, algorithms: Option<&[String]>, scope: Option<&str>) -> Result<String> {
	let algorithms = algorithms.map(|a| a.join(" ")).unwrap_or_else(|| DPOP_SIGNING_ALGORITHMS.join(" "));
	let mut params = vec![format!("DPoP error=\"{}\"", quote(error)?)];
	if let Some(scope) = scope.filter(|s| !s.is_empty()) {
		params.push(format!("scope=\"{}\"", quote(scope)?));
	}
	if let Some(description) = format_description(description) {
		params.push(format!("error_description=\"{description}\""));
	}
	params.push(format!("algs=\"{}\"", quote(&algorithms)?));
	Ok(params.join(", "))
}

/// `extractTokenError`: the error's code, and its description or message.
fn token_error(error: &ApiError) -> (Option<String>, String) {
	let body = error.body.as_ref();
	let field = |k: &str| body.and_then(|b| b.get(k)).and_then(Value::as_str).map(String::from);
	let description = field("error_description").or_else(|| field("message")).unwrap_or_else(|| error.message());
	(field("error"), description)
}

/// A failure that only a DPoP proof fixes.
fn is_dpop_challenge_error(error: &ApiError) -> bool {
	let (code, description) = token_error(error);
	matches!(code.as_deref(), Some("invalid_dpop_proof")) || (code.as_deref() == Some("invalid_token") && description.contains("DPoP"))
}

/// `resolveResourceMetadataUrl`: the RFC 9728 metadata URL of a resource;
/// one without an origin (`urn:`) needs a mapping.
fn resource_metadata_url(resource: &str, mappings: Option<&Map<String, Value>>) -> Result<String> {
	if let Ok(url) = url::Url::parse(resource)
		&& url.origin().is_tuple()
	{
		let path = url.path().strip_suffix('/').unwrap_or(url.path());
		let search = url.query().map(|q| format!("?{q}")).unwrap_or_default();
		return Ok(format!("{}/.well-known/oauth-protected-resource{path}{search}", url.origin().ascii_serialization()));
	}
	mappings.and_then(|m| m.get(resource)).and_then(Value::as_str).filter(|m| !m.is_empty()).map(String::from).ok_or_else(|| {
		ApiError::new("INTERNAL_SERVER_ERROR", Some(json!({ "message": format!("missing resource_metadata mapping for {resource}") }))).into()
	})
}

/// One `Bearer` challenge per resource.
fn bearer_challenge(
	resources: &[String],
	mappings: Option<&Map<String, Value>>,
	params: impl Fn(&str) -> Result<Vec<Option<String>>>,
) -> Result<String> {
	let mut challenges = vec![];
	for resource in resources {
		let url = resource_metadata_url(resource, mappings)?;
		let params: Vec<String> = params(&url)?.into_iter().flatten().collect();
		challenges.push(format!("Bearer {}", params.join(", ")));
	}
	Ok(challenges.join(", "))
}

fn challenge_body(message: &str, code: Option<&str>, description: Option<&str>) -> Value {
	match code {
		None => json!({ "message": message }),
		Some(code) => {
			let mut body = json!({ "message": message, "error": code });
			if let Some(description) = description {
				body["error_description"] = json!(description);
			}
			body
		}
	}
}

/// What [`create_resource_server_challenge`] is told about the request.
#[derive(Default)]
pub struct ChallengeOptions<'a> {
	/// Metadata URLs of resources that are not URLs (`urn:`, a client id).
	pub resource_metadata_mappings: Option<&'a Map<String, Value>>,
	pub dpop_signing_algorithms: Option<&'a [String]>,
	/// Scopes to name in a bearer challenge, for a client that sent none.
	pub challenge_scopes: Option<&'a [String]>,
	/// The failed request's `Authorization` header. Its scheme picks the
	/// challenge: `DPoP` for a DPoP presentation, `Bearer` otherwise.
	pub authorization_header: Option<Option<&'a str>>,
}

/// `createResourceServerChallenge`: the 401 or 403 a resource server
/// answers `error` with, or `None` for an error no re-authorization fixes
/// (a plain 403 among them).
pub fn create_resource_server_challenge(error: &Error, resources: &[String], opts: ChallengeOptions<'_>) -> Result<Option<ApiError>> {
	let challenge_scope = serialize_scopes(opts.challenge_scopes)?;
	let scheme = opts.authorization_header.map(|h| dpop::parse_authorization(h).map(|a| a.scheme));
	let api = error.as_api();
	if let Some(api) = api.filter(|a| a.status.code() == 401) {
		let (code, description) = token_error(api);
		let presented_dpop = scheme == Some(Some(Scheme::DPoP));
		let may_be_dpop = scheme.is_none() || scheme == Some(Some(Scheme::Bearer));
		if presented_dpop || (may_be_dpop && is_dpop_challenge_error(api)) {
			let code = code.unwrap_or_else(|| "invalid_token".into());
			let mut e = ApiError::new("UNAUTHORIZED", Some(challenge_body(&api.message(), Some(&code), Some(&description))));
			e.headers = challenge_headers(&dpop_challenge(&code, Some(&description), opts.dpop_signing_algorithms, None)?);
			return Ok(Some(e));
		}
		// RFC 6750 §3.1: only a presented token that failed gets an error code.
		let invalid_token = code.as_deref() == Some("invalid_token");
		let error_description = if invalid_token { format_description(Some(&description)) } else { None };
		let challenge = bearer_challenge(resources, opts.resource_metadata_mappings, |url| {
			Ok(vec![
				invalid_token.then(|| "error=\"invalid_token\"".to_string()),
				error_description.as_ref().map(|d| format!("error_description=\"{d}\"")),
				Some(format!("resource_metadata=\"{}\"", quote(url)?)),
				challenge_scope.as_ref().map(|s| quote(s).map(|s| format!("scope=\"{s}\""))).transpose()?,
			])
		})?;
		let body_description =
			api.body.as_ref().and_then(|b| b.get("error_description")).and_then(Value::as_str).map(String::from).or(Some(description.clone()));
		let mut e = ApiError::new(
			"UNAUTHORIZED",
			Some(challenge_body(&api.message(), invalid_token.then_some("invalid_token"), body_description.as_deref())),
		);
		e.headers = challenge_headers(&challenge);
		return Ok(Some(e));
	}
	if is_insufficient_scope_error(error) {
		let api = api.expect("an insufficient scope error is an API error");
		let body = api.body.clone().unwrap_or(Value::Null);
		let description = body.get("error_description").and_then(Value::as_str).map(String::from).unwrap_or_else(|| api.message());
		let scope = body.get("scope").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from).or(challenge_scope.clone());
		let formatted = format_description(Some(&description));
		let challenge = if scheme == Some(Some(Scheme::DPoP)) {
			dpop_challenge("insufficient_scope", Some(&description), opts.dpop_signing_algorithms, scope.as_deref())?
		} else {
			bearer_challenge(resources, opts.resource_metadata_mappings, |url| {
				Ok(vec![
					Some("error=\"insufficient_scope\"".to_string()),
					scope.as_ref().map(|s| quote(s).map(|s| format!("scope=\"{s}\""))).transpose()?,
					Some(format!("resource_metadata=\"{}\"", quote(url)?)),
					formatted.as_ref().map(|d| format!("error_description=\"{d}\"")),
				])
			})?
		};
		let mut e = ApiError::new("FORBIDDEN", Some(challenge_body(&description, Some("insufficient_scope"), Some(&description))));
		e.headers = challenge_headers(&challenge);
		return Ok(Some(e));
	}
	Ok(None)
}
