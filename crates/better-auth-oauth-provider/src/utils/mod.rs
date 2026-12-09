//! Helpers the endpoints share, `utils/index.ts` upstream.

pub mod initial_access_token;

use better_auth::api::Ctx;
use better_auth::context::AuthContext;
use better_auth::crypto::{b64url_encode, constant_time_eq, make_signature, sha256, symmetric_encrypt};
use better_auth::db::{Record, Where};
use better_auth::host::is_loopback_host;
use better_auth::plugins::jwt;
use better_auth::{ApiError, Error, Result};
use http::HeaderMap;
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::schema::CLIENT;
use crate::signed_query::{canonicalize, to_base64url};
use crate::types::StoreClientSecret;
use crate::zod::host_of;

/// An OAuth error: `new APIError(status, { error, error_description })`.
pub fn oauth_error(status: &'static str, error: &str, description: impl Into<String>) -> Error {
	ApiError::new(status, Some(json!({ "error": error, "error_description": description.into() }))).into()
}

/// `NO_STORE_HEADERS`.
pub fn no_store_headers() -> HeaderMap {
	let mut headers = HeaderMap::new();
	headers.insert("cache-control", "no-store".parse().unwrap());
	headers.insert("pragma", "no-cache".parse().unwrap());
	headers
}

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

/// `parseBearerToken`: the credentials of an `Authorization: Bearer`
/// header, `None` for another scheme or no header.
pub fn parse_bearer_token(authorization: Option<&str>) -> Result<Option<String>> {
	let Some(authorization) = authorization.filter(|a| !a.is_empty()) else { return Ok(None) };
	let mut parts = better_auth::js::trim(authorization).split(|c: char| c.is_whitespace()).filter(|p| !p.is_empty());
	if !parts.next().is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer")) {
		return Ok(None);
	}
	match (parts.next(), parts.next()) {
		(Some(credentials), None) => Ok(Some(credentials.to_string())),
		_ => Err(oauth_error("BAD_REQUEST", "invalid_request", "Malformed Bearer Authorization header")),
	}
}

/// The JWT plugin's options (`getJwtPlugin(ctx).options`); a server whose
/// tokens the JWT plugin signs fails without it.
pub fn jwt_options(auth: &AuthContext) -> Result<&jwt::Options> {
	jwt::config(auth).map(|c| &c.options).ok_or_else(|| Error::config("jwt_config"))
}

/// `getAuthEndpointUrl`: the base URL without trailing slashes, then `path`.
pub fn auth_endpoint_url(auth: &AuthContext, path: &str) -> String {
	format!("{}{path}", auth.base_url.trim_end_matches('/'))
}

/// `parseClientMetadata`: a client's `metadata`, stored as JSON text or as
/// an object.
pub fn parse_client_metadata(metadata: Option<&Value>) -> Result<Option<Map<String, Value>>> {
	Ok(match metadata {
		Some(Value::String(text)) if !text.is_empty() => serde_json::from_str::<Value>(text)?.as_object().cloned(),
		Some(Value::Object(map)) => Some(map.clone()),
		_ => None,
	})
}

/// `assertNotTrustedClient`: cached trusted clients change only by hand.
pub async fn assert_not_trusted_client(provider: &OAuthProvider, client_id: &str) -> Result<()> {
	if provider.is_trusted_client(client_id).await? {
		return Err(oauth_error("BAD_REQUEST", "invalid_client", "trusted clients must be updated manually"));
	}
	Ok(())
}

/// `getClient`: a client by id, from the trusted client cache, the
/// database, or a client discovery that recognizes the id.
pub async fn get_client(ctx: &mut Ctx, provider: &OAuthProvider, client_id: &str) -> Result<Option<Record>> {
	if let Some(trusted) = provider.cached_trusted_client(client_id).filter(|c| is_absent(c.get("clientDiscoveryId"))) {
		return Ok(Some(trusted));
	}
	let found = ctx.scope().adapter().find_one(&provider.model(CLIENT), &[Where::eq("clientId", client_id)], None).await?;
	let discoveries = provider.client_discoveries();
	match found {
		Some(client) if !is_absent(client.get("clientDiscoveryId")) => {
			let id = client.get("clientDiscoveryId").and_then(Value::as_str).unwrap_or_default();
			let Some(discovery) = discoveries.iter().find(|d| d.id() == id) else { return Ok(None) };
			if !discovery.matches(client_id).await? {
				return Ok(None);
			}
			discovery.resolve(ctx, client_id, Some(client)).await
		}
		Some(client) => {
			if provider.is_trusted_client(client_id).await? {
				provider.cache_trusted_client(client_id, client.clone());
			}
			Ok(Some(client))
		}
		None => {
			for discovery in &discoveries {
				if !discovery.matches(client_id).await? {
					continue;
				}
				if let Some(resolved) = discovery.resolve(ctx, client_id, None).await? {
					return Ok(Some(resolved));
				}
			}
			Ok(None)
		}
	}
}

/// `undefined` or `null`.
pub fn is_absent(value: Option<&Value>) -> bool {
	value.is_none_or(Value::is_null)
}

/// The default hasher of secrets and tokens: base64url SHA-256.
pub fn default_hash(value: &str) -> String {
	b64url_encode(&sha256(value.as_bytes()))
}

/// `storeClientSecret`: the secret as `storeClientSecret` says to keep it.
pub async fn store_client_secret(ctx: &Ctx, provider: &OAuthProvider, secret: &str) -> Result<String> {
	let as_text = |v: Value| v.as_str().map(String::from).ok_or_else(|| Error::internal("storeClientSecret returned a non-string"));
	match provider.store_client_secret() {
		StoreClientSecret::Named(n) if n == "encrypted" => symmetric_encrypt(ctx.auth.symmetric_key(), secret),
		StoreClientSecret::Named(n) if n == "hashed" => Ok(default_hash(secret)),
		StoreClientSecret::Hash { hash, .. } => as_text(hash.call(vec![json!(secret)]).await?),
		StoreClientSecret::Encrypt { encrypt, .. } => as_text(encrypt.call(vec![json!(secret)]).await?),
		StoreClientSecret::Named(other) => Err(Error::config(format!("Unsupported storeClientSecret type '{other}'"))),
	}
}

/// A client secret the server generates: `generateClientSecret()`, else 32
/// random letters.
pub async fn generate_client_secret(provider: &OAuthProvider) -> Result<String> {
	if let Some(generate) = &provider.options().generate_client_secret
		&& let Some(secret) = generate.call(vec![]).await?.as_str().filter(|s| !s.is_empty())
	{
		return Ok(secret.to_string());
	}
	Ok(random_letters(32))
}

/// `generateRandomString(n, "a-z", "A-Z")`.
pub fn random_letters(n: usize) -> String {
	better_auth::id::random_string(n, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
}

/// `verifyOAuthQueryParams`: whether `oauth_query` carries this server's
/// signature and has not expired.
pub fn verify_oauth_query_params(oauth_query: &str, secret: &str) -> bool {
	let mut params: Vec<(String, String)> = url::form_urlencoded::parse(oauth_query.as_bytes()).into_owned().collect();
	let signatures: Vec<String> = params.iter().filter(|(k, _)| k == "sig").map(|(_, v)| v.clone()).collect();
	let exp = params.iter().find(|(k, _)| k == "exp").map(|(_, v)| v.clone());
	params.retain(|(k, _)| k != "sig");
	let expected = make_signature(&canonicalize(&params), secret);
	let [signature] = signatures.as_slice() else { return false };
	if signature.is_empty() || !constant_time_eq(&to_base64url(&signature.replace(' ', "+")), &to_base64url(&expected)) {
		return false;
	}
	// `new Date(Number(exp) * 1000) >= new Date()`: an absent or unreadable
	// `exp` is an invalid date, which compares false.
	let exp = match exp.as_deref().map(str::trim) {
		Some("") => Some(0.0),
		Some(text) => text.parse::<f64>().ok(),
		None => None,
	};
	exp.is_some_and(|exp| exp * 1000.0 >= better_auth::runtime::now_ms() as f64)
}

/// `isInsecureRedirectUriAllowed`: `allowInsecureRedirectUri` for an
/// `http:` URL, failing closed. A URL with credentials never passes.
pub async fn is_insecure_redirect_uri_allowed(provider: &OAuthProvider, url: &url::Url) -> bool {
	if !url.username().is_empty() || url.password().is_some() {
		return false;
	}
	let Some(allow) = &provider.options().allow_insecure_redirect_uri else { return false };
	matches!(allow.call(vec![json!({ "$url": url.as_str() })]).await, Ok(Value::Bool(true)))
}

/// `isRedirectUriTransportAllowed`: `http:` is fine on loopback for a
/// client that is not `web`, or when `allowInsecureRedirectUri` says so.
pub async fn is_redirect_uri_transport_allowed(provider: &OAuthProvider, uri: &str, is_web_client: bool) -> bool {
	let Ok(url) = url::Url::parse(uri) else { return false };
	if url.scheme() != "http" {
		return true;
	}
	if !is_web_client && is_loopback_host(&host_of(&url)) {
		return true;
	}
	is_insecure_redirect_uri_allowed(provider, &url).await
}

/// A session and its user as a callback's `user` and `session`.
pub fn session_args(session: &better_auth::db::SessionWithUser) -> Map<String, Value> {
	let mut args = Map::new();
	args.insert("user".into(), Value::Object(session.user.clone()));
	args.insert("session".into(), Value::Object(session.session.clone()));
	args
}

/// Request headers as a callback receives them: a `Headers` on the host.
pub fn headers_arg(headers: &HeaderMap) -> Value {
	json!({ "$headers": better_auth::api::ctx_headers_json(headers) })
}

/// `clientReference(session)`: the owner a user's clients belong to.
pub async fn client_reference(provider: &OAuthProvider, session: &better_auth::db::SessionWithUser) -> Result<Option<String>> {
	let Some(reference) = &provider.options().client_reference else { return Ok(None) };
	Ok(reference.call(vec![Value::Object(session_args(session))]).await?.as_str().filter(|s| !s.is_empty()).map(String::from))
}

/// Whether `session` owns `client`: its user, or with `clientReference`
/// its reference.
pub async fn owns_client(provider: &OAuthProvider, session: &better_auth::db::SessionWithUser, client: &Record) -> Result<bool> {
	if let Some(user_id) = client.get("userId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
		return Ok(Some(user_id) == session.user.get("id").and_then(Value::as_str));
	}
	match client.get("referenceId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
		Some(reference) if provider.options().client_reference.is_some() => {
			Ok(client_reference(provider, session).await?.as_deref() == Some(reference))
		}
		_ => Ok(false),
	}
}

/// A date column as seconds since the epoch, rounded.
pub fn epoch_seconds(value: Option<&Value>) -> Option<i64> {
	let ms = better_auth::time::to_ms(value?)?;
	Some((ms as f64 / 1000.0).round() as i64)
}

/// A date for a column: seconds since the epoch as an ISO string.
pub fn iso_at(seconds: i64) -> String {
	better_auth::time::iso(better_auth::runtime::from_ms(seconds * 1000))
}
