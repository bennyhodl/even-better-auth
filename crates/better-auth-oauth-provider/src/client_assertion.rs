//! `private_key_jwt` client authentication (RFC 7523),
//! `utils/client-assertion.ts` upstream: the assertion's signature against
//! the client's keys (inline, or fetched from its `jwks_uri` and cached),
//! its audience and lifetime, and single use of its `jti`.

use std::collections::HashMap;
use std::sync::Mutex;

use better_auth::api::Ctx;
use better_auth::db::{Record, Where};
use better_auth::host::is_public_routable_host;
use better_auth::http_client::{FetchRequest, FetchResult};
use better_auth::oauth2::client_assertion::{CLIENT_ASSERTION_TYPE, PRIVATE_KEY_JWT_SIGNING_ALGORITHMS};
use better_auth::oauth2::jwks::{VerifyError, VerifyOptions, verify_with_jwks};
use better_auth::{ApiError, Error, Result};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::client_jwks::validate_public_client_jwks;
use crate::extensions::{ClientDiscovery, MetadataResource};
use crate::schema::CLIENT_ASSERTION;
use crate::utils::{auth_endpoint_url, challenge_headers, get_client, now_seconds, oauth_error};

const JWKS_CACHE_TTL_MS: i64 = 5 * 60 * 1000;
const JWKS_CACHE_MAX_ENTRIES: usize = 500;
const JWKS_FETCH_TIMEOUT_MS: u64 = 5_000;
const MAX_JWKS_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_JWKS_STALE_IF_ERROR_SECONDS: f64 = 24.0 * 60.0 * 60.0;
const JWKS_STALE_REFETCH_INTERVAL_MS: i64 = 60_000;
/// RFC 7519 §4.1.4 leeway: "usually no more than a few minutes".
const MAX_ASSERTION_CLOCK_TOLERANCE_SECONDS: i64 = 60;
const TRANSIENT_NETWORK_ERROR_CODES: [&str; 11] = [
	"EAI_AGAIN",
	"ECONNRESET",
	"ECONNREFUSED",
	"ETIMEDOUT",
	"EHOSTUNREACH",
	"ENETUNREACH",
	"EPIPE",
	"UND_ERR_CONNECT_TIMEOUT",
	"UND_ERR_HEADERS_TIMEOUT",
	"UND_ERR_BODY_TIMEOUT",
	"UND_ERR_SOCKET",
];

/// A key set fetched from a `jwks_uri`.
struct CachedSet {
	jwks: Value,
	fetched_at: i64,
}

/// How the last fetch of a `jwks_uri` failed, since its last success.
enum Failure {
	Transient { failed_at: i64, reason: String },
	Terminal,
}

/// The key sets of clients' `jwks_uri`s, by discovery and URI: kept five
/// minutes, served stale while a refetch fails, at most 500.
#[derive(Default)]
pub struct ClientJwksCache {
	sets: Mutex<IndexMap<String, CachedSet>>,
	failures: Mutex<HashMap<String, Failure>>,
}

impl ClientJwksCache {
	fn read(&self, key: &str) -> Option<(Value, i64)> {
		let mut sets = self.sets.lock().unwrap();
		// Re-inserting keeps the least recently used first in line.
		let entry = sets.shift_remove(key)?;
		let out = (entry.jwks.clone(), entry.fetched_at);
		sets.insert(key.to_string(), entry);
		Some(out)
	}

	fn write(&self, key: &str, jwks: Value, fetched_at: i64) {
		let mut sets = self.sets.lock().unwrap();
		sets.shift_remove(key);
		sets.insert(key.to_string(), CachedSet { jwks, fetched_at });
		if sets.len() > JWKS_CACHE_MAX_ENTRIES {
			sets.shift_remove_index(0);
		}
		self.failures.lock().unwrap().remove(key);
	}

	fn record_failure(&self, key: &str, failure: Failure) {
		let mut failures = self.failures.lock().unwrap();
		// A transient failure does not hide a terminal one.
		if matches!(failure, Failure::Transient { .. }) && matches!(failures.get(key), Some(Failure::Terminal)) {
			return;
		}
		failures.insert(key.to_string(), failure);
	}

	fn last_failure(&self, key: &str) -> Option<(bool, i64, String)> {
		match self.failures.lock().unwrap().get(key)? {
			Failure::Transient { failed_at, reason } => Some((true, *failed_at, reason.clone())),
			Failure::Terminal => Some((false, 0, String::new())),
		}
	}
}

/// Why a fetch failed.
enum FetchFailure {
	/// The host may answer soon (a timeout, a 5xx, a reset connection).
	Transient(String),
	/// The answer was wrong: a redirect, another status, not JSON, too big.
	Terminal,
}

fn is_transient_error(e: &Error) -> bool {
	let Error::Internal { cause, .. } = e else { return false };
	let codes = |v: &Value| v.get("code").and_then(Value::as_str).is_some_and(|c| TRANSIENT_NETWORK_ERROR_CODES.contains(&c));
	cause.as_deref().is_some_and(codes)
}

/// `fetchJwksFromUri`: the key set at `uri`, through the discovery's
/// transport or the server's, as a public key set.
async fn fetch_jwks(ctx: &Ctx, discovery: Option<&dyn ClientDiscovery>, uri: &str) -> std::result::Result<Option<Value>, FetchFailure> {
	let response = match discovery {
		Some(discovery) => match discovery.fetch_metadata_resource(uri).await {
			Ok(response) => response,
			Err(e) if is_transient_error(&e) => return Err(FetchFailure::Transient(format!("JWKS fetch failed: {e}"))),
			Err(_) => return Err(FetchFailure::Terminal),
		},
		None => {
			let request = FetchRequest {
				plain_fetch: true,
				manual_redirects: true,
				timeout_ms: Some(JWKS_FETCH_TIMEOUT_MS),
				..FetchRequest::get(uri).header("accept", "application/json")
			};
			match ctx.auth.http.fetch(request).await {
				Ok(FetchResult::Data(data)) => MetadataResource {
					status: 200,
					headers: vec![("content-type".into(), "application/json".into())],
					body: data.to_string().into_bytes(),
					redirected: false,
				},
				Ok(FetchResult::Error { status, .. }) => MetadataResource { status, ..Default::default() },
				Ok(FetchResult::Redirect { .. }) => return Err(FetchFailure::Terminal),
				Err(e) if is_transient_error(&e) => return Err(FetchFailure::Transient(format!("JWKS fetch failed: {e}"))),
				Err(_) => return Err(FetchFailure::Terminal),
			}
		}
	};
	if response.redirected {
		return Err(FetchFailure::Terminal);
	}
	if matches!(response.status, 500 | 502 | 503 | 504) {
		return Err(FetchFailure::Transient(format!("JWKS fetch returned {}", response.status)));
	}
	if response.status != 200 {
		return Err(FetchFailure::Terminal);
	}
	let json_type = response.header("content-type").is_some_and(|t| {
		let media = t.split(';').next().unwrap_or_default().trim().to_lowercase();
		media.starts_with("application/") && (media == "application/json" || media.ends_with("+json"))
	});
	if !json_type || response.body.len() > MAX_JWKS_RESPONSE_BYTES {
		return Err(FetchFailure::Terminal);
	}
	let Ok(parsed) = serde_json::from_slice::<Value>(&response.body) else { return Ok(None) };
	Ok(validate_public_client_jwks(&parsed).is_ok().then_some(parsed))
}

fn invalid_client(description: impl Into<String>) -> Error {
	oauth_error("BAD_REQUEST", "invalid_client", description)
}

fn fetch_error() -> Error {
	invalid_client("failed to fetch client JWKS")
}

/// The discovery that owns a client, for its transport and policies.
fn discovery_of(provider: &OAuthProvider, client: &Record) -> Option<std::sync::Arc<dyn ClientDiscovery>> {
	let id = client.get("clientDiscoveryId").and_then(Value::as_str)?;
	provider.client_discoveries().into_iter().find(|d| d.id() == id)
}

/// The origin of a client id that is an `http(s)` URL.
fn url_client_id_origin(client_id: &str) -> Option<String> {
	let url = url::Url::parse(client_id).ok().filter(|u| u.scheme() == "https" || u.scheme() == "http")?;
	Some(url.origin().ascii_serialization())
}

/// `validateJwksUri`: HTTPS on a public host without credentials or a
/// fragment, and trusted: the discovered client's own origin, a trusted
/// origin, or one its discovery allows.
async fn validate_jwks_uri(ctx: &Ctx, uri: &str, client: &Record, discovery: Option<&dyn ClientDiscovery>) -> Result<()> {
	let parsed = url::Url::parse(uri).map_err(|_| invalid_client("Invalid URL"))?;
	if parsed.scheme() != "https" {
		return Err(invalid_client("jwks_uri must use HTTPS"));
	}
	if !parsed.username().is_empty() || parsed.password().is_some() {
		return Err(invalid_client("jwks_uri must not contain credentials"));
	}
	if uri.contains('#') {
		return Err(invalid_client("jwks_uri must not include a fragment component"));
	}
	if !is_public_routable_host(parsed.host_str().unwrap_or_default()) {
		return Err(invalid_client("jwks_uri must not point to a private or reserved address"));
	}
	let client_id = client.get("clientId").and_then(Value::as_str).unwrap_or_default();
	let discovered = client.get("clientDiscoveryId").is_some_and(better_auth::db::schema::truthy);
	if discovered && url_client_id_origin(client_id).as_deref() == Some(&parsed.origin().ascii_serialization()) {
		return Ok(());
	}
	if ctx.auth.is_trusted_origin(parsed.as_str(), false) {
		return Ok(());
	}
	if discovered && let Some(discovery) = discovery {
		match discovery.is_cross_origin_jwks_uri_allowed(ctx, client_id, uri).await {
			Ok(true) => return Ok(()),
			Ok(false) => {}
			Err(e) => {
				ctx.auth.logger.error_with(&format!("oauth-provider: client discovery \"{}\" isCrossOriginJwksUriAllowed failed", discovery.id()), e)
			}
		}
	}
	Err(invalid_client("client jwks_uri is not trusted"))
}

fn stale_if_error_ms(discovery: Option<&dyn ClientDiscovery>) -> i64 {
	match discovery.and_then(|d| d.jwks_stale_if_error()) {
		Some(seconds) if seconds.is_finite() && seconds >= 0.0 => (seconds.min(MAX_JWKS_STALE_IF_ERROR_SECONDS) * 1000.0) as i64,
		_ => 0,
	}
}

fn cache_key(client: &Record) -> String {
	let discovery = client.get("clientDiscoveryId").and_then(Value::as_str).unwrap_or("managed");
	format!("{discovery}:{}", client.get("jwksUri").and_then(Value::as_str).unwrap_or_default())
}

/// `fetchClientJwks`: the client's keys: inline, or from its `jwks_uri`
/// through the cache. A failed refetch falls back to the cached set for up
/// to two cache lifetimes, or longer within the discovery's
/// `jwksStaleIfError`.
async fn client_jwks(ctx: &Ctx, provider: &OAuthProvider, client: &Record, force: bool) -> Result<Value> {
	if let Some(jwks) = client.get("jwks").and_then(Value::as_str).filter(|j| !j.is_empty()) {
		return Ok(serde_json::from_str(jwks)?);
	}
	let Some(uri) = client.get("jwksUri").and_then(Value::as_str).filter(|u| !u.is_empty()) else {
		return Err(invalid_client("client has no JWKS configured"));
	};
	let discovery = discovery_of(provider, client);
	let discovered = client.get("clientDiscoveryId").is_some_and(better_auth::db::schema::truthy);
	if discovered && !discovery.as_ref().is_some_and(|d| d.fetches_metadata_resources()) {
		return Err(invalid_client("client discovery does not provide a metadata resource transport"));
	}
	validate_jwks_uri(ctx, uri, client, discovery.as_deref()).await?;
	let cache = provider.client_jwks_cache();
	let key = cache_key(client);
	let now = better_auth::runtime::now_ms();
	let cached = cache.read(&key);
	if !force
		&& let Some((jwks, fetched_at)) = &cached
		&& now - fetched_at < JWKS_CACHE_TTL_MS
	{
		return Ok(jwks.clone());
	}
	let stale_limit = JWKS_CACHE_TTL_MS * 2;
	let stale_if_error = stale_if_error_ms(discovery.as_deref());
	let serve_stale = |jwks: &Value, reason: &str| {
		ctx.auth.logger.warn(&format!(
			"oauth-provider is verifying client {} with cached keys from {uri} because refreshing them failed: {reason}",
			client.get("clientId").map(better_auth::js::string).unwrap_or_default()
		));
		jwks.clone()
	};
	let last = cache.last_failure(&key);
	if !force
		&& let (Some((jwks, fetched_at)), Some((true, failed_at, reason))) = (&cached, &last)
		&& now - fetched_at >= stale_limit
		&& now - fetched_at <= stale_if_error
		&& now - failed_at < JWKS_STALE_REFETCH_INTERVAL_MS
	{
		return Ok(serve_stale(jwks, reason));
	}
	match fetch_jwks(ctx, discovery.as_deref(), uri).await {
		Ok(Some(jwks)) => {
			cache.write(&key, jwks.clone(), now);
			Ok(jwks)
		}
		Ok(None) => {
			cache.record_failure(&key, Failure::Terminal);
			Err(fetch_error())
		}
		Err(failure) => {
			let failed_at = better_auth::runtime::now_ms();
			if stale_if_error > 0 {
				match &failure {
					FetchFailure::Transient(reason) => cache.record_failure(&key, Failure::Transient { failed_at, reason: reason.clone() }),
					FetchFailure::Terminal => cache.record_failure(&key, Failure::Terminal),
				}
			}
			if let Some((jwks, fetched_at)) = &cached {
				if now - fetched_at < stale_limit {
					return Ok(jwks.clone());
				}
				let terminal = matches!(cache.last_failure(&key), Some((false, _, _)));
				let servable = !terminal && failed_at - fetched_at <= stale_if_error;
				if let FetchFailure::Transient(reason) = &failure
					&& servable
				{
					return Ok(serve_stale(jwks, reason));
				}
			}
			Err(fetch_error())
		}
	}
}

fn assertion_clock_tolerance(provider: &OAuthProvider) -> i64 {
	provider.options().assertion_clock_tolerance.filter(|t| *t >= 0).map_or(0, |t| t.min(MAX_ASSERTION_CLOCK_TOLERANCE_SECONDS))
}

/// The claims [`consume_client_assertion`] checks.
pub struct AssertionClaims<'a> {
	/// Scopes the `jti`: the method and client (`private_key_jwt:<client>`).
	pub namespace: &'a str,
	pub payload: &'a Map<String, Value>,
	pub expected_audience: &'a str,
}

/// `consumeClientAssertion`: the assertion is for `expected_audience`
/// (RFC 7523 §3), expires within `assertionMaxLifetime`, and its `jti` is
/// used once: a row keyed by its digest, which a replay cannot insert
/// again. An extension's client authentication calls it after checking
/// the signature, for the same guarantees as `private_key_jwt`.
pub async fn consume_client_assertion(ctx: &Ctx, provider: &OAuthProvider, claims: AssertionClaims<'_>) -> Result<()> {
	let payload = claims.payload;
	let audiences: Vec<&Value> = match payload.get("aud") {
		Some(Value::Array(a)) => a.iter().collect(),
		Some(Value::Null) | None => vec![],
		Some(one) => vec![one],
	};
	if !audiences.iter().any(|a| a.as_str() == Some(claims.expected_audience)) {
		return Err(invalid_client("client assertion aud does not match the endpoint"));
	}
	let max_lifetime = provider.options().assertion_max_lifetime.unwrap_or(300);
	let tolerance = assertion_clock_tolerance(provider);
	let now = now_seconds();
	let Some(exp) = payload.get("exp").filter(|v| v.is_number()).and_then(Value::as_f64) else {
		return Err(invalid_client("client assertion must include exp claim"));
	};
	if exp <= (now - tolerance) as f64 {
		return Err(invalid_client("client assertion has expired"));
	}
	if exp - now as f64 > (max_lifetime + tolerance) as f64 {
		return Err(invalid_client(format!("client assertion exp is too far in the future (max {max_lifetime}s)")));
	}
	if let Some(iat) = payload.get("iat").and_then(Value::as_f64)
		&& now as f64 - iat > (max_lifetime + tolerance) as f64
	{
		return Err(invalid_client(format!("client assertion iat is too far in the past (max {max_lifetime}s)")));
	}
	let Some(jti) = payload.get("jti").and_then(Value::as_str).filter(|j| !j.is_empty()) else {
		return Err(invalid_client("client assertion must include jti claim"));
	};
	let digest = better_auth::crypto::sha256(format!("{}:{jti}", claims.namespace).as_bytes());
	let id = ctx.auth.ids.deterministic(&digest[..24], &ctx.auth.logger);
	let expires_at = better_auth::time::iso(better_auth::runtime::from_ms(((exp as i64) + tolerance) * 1000));
	let db = ctx.scope().adapter().clone();
	let row = json!({ "id": id, "expiresAt": expires_at });
	if let Err(e) = db.create(CLIENT_ASSERTION, row.as_object().cloned().unwrap_or_default(), true).await {
		let used = db.find_one(CLIENT_ASSERTION, &[Where::eq("id", id.as_str())], None).await.ok().flatten().is_some();
		if used {
			return Err(invalid_client("client assertion jti has already been used"));
		}
		return Err(e);
	}
	Ok(())
}

/// How [`verify_client_assertion`] binds the assertion.
#[derive(Default)]
pub struct AssertionCheck<'a> {
	/// The endpoint serving the assertion; the token endpoint by default.
	pub expected_audience: Option<&'a str>,
	/// Accept only the endpoint as audience, not the issuer: for endpoints
	/// that change a client's credentials.
	pub endpoint_audience_only: bool,
	/// The client's keys are being rotated: a client whose keys are not
	/// stored inline is refused before its keys are fetched or the `jti`
	/// spent.
	pub rotating: bool,
}

/// A verified assertion: the client it proves, as its keys were read.
pub struct VerifiedAssertion {
	pub client_id: String,
	pub client: Record,
}

fn signature_failed() -> Error {
	let mut e = ApiError::new(
		"UNAUTHORIZED",
		Some(json!({ "error_description": "client assertion signature verification failed", "error": "invalid_client" })),
	);
	e.headers = challenge_headers("Basic");
	e.into()
}

/// `verifyClientAssertion`: a `private_key_jwt` assertion, signed by the
/// client's key, issued and subject the client, for the endpoint (or the
/// issuer), unexpired and unused.
pub async fn verify_client_assertion(
	ctx: &mut Ctx,
	provider: &OAuthProvider,
	assertion: &str,
	assertion_type: &str,
	client_id_hint: Option<&str>,
	check: AssertionCheck<'_>,
) -> Result<VerifiedAssertion> {
	if assertion_type != CLIENT_ASSERTION_TYPE {
		return Err(invalid_client("unsupported client_assertion_type"));
	}
	let Some(header) = better_auth::jose::decode_header(assertion) else {
		return Err(invalid_client("malformed client assertion: invalid JWT header"));
	};
	let alg = header.get("alg").and_then(Value::as_str).unwrap_or_default();
	if !PRIVATE_KEY_JWT_SIGNING_ALGORITHMS.contains(&alg) {
		let shown = header.get("alg").map(better_auth::js::string).unwrap_or_else(|| "undefined".into());
		return Err(invalid_client(format!("unsupported assertion signing algorithm: {shown}")));
	}
	let Some(unverified) = better_auth::oauth2::decode_jwt(assertion) else {
		return Err(invalid_client("malformed client assertion: invalid JWT payload"));
	};
	let claim = |k: &str| unverified.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
	let Some(client_id) = claim("sub").or_else(|| claim("iss")) else {
		return Err(invalid_client("client assertion must contain sub or iss claim identifying the client"));
	};
	if client_id_hint.is_some_and(|hint| hint != client_id) {
		return Err(invalid_client("client_id in body does not match assertion sub/iss"));
	}
	let Some(client) = get_client(ctx, provider, &client_id).await? else { return Err(invalid_client("client not found")) };
	if client.get("disabled").is_some_and(better_auth::db::schema::truthy) {
		return Err(invalid_client("client is disabled"));
	}
	if client.get("tokenEndpointAuthMethod").and_then(Value::as_str) != Some("private_key_jwt") {
		return Err(invalid_client("client is not registered for private_key_jwt authentication"));
	}
	if check.rotating {
		assert_rotatable(provider, &client).await?;
	}
	let endpoint_audience = check.expected_audience.map(String::from).unwrap_or_else(|| auth_endpoint_url(&ctx.auth, "/oauth2/token"));
	let mut audiences = vec![endpoint_audience];
	if !check.endpoint_audience_only {
		let issuer = crate::authorize::issuer(&ctx.auth, provider);
		if !audiences.contains(&issuer) {
			audiences.push(issuer);
		}
	}
	let options = VerifyOptions {
		issuer: vec![client_id.clone()],
		subject: Some(client_id.clone()),
		audience: audiences.clone(),
		algorithms: PRIVATE_KEY_JWT_SIGNING_ALGORITHMS.iter().map(|a| a.to_string()).collect(),
		clock_tolerance: assertion_clock_tolerance(provider),
		..Default::default()
	};
	let jwks = client_jwks(ctx, provider, &client, false).await?;
	let payload = match verify_with_jwks(assertion, &jwks, &options) {
		Ok(verified) => verified.payload,
		// Only a missing key (a rotation) refetches; failed claims don't.
		Err(VerifyError::NoMatchingKey) if client.get("jwksUri").is_some_and(better_auth::db::schema::truthy) => {
			match client_jwks(ctx, provider, &client, true).await {
				Ok(refreshed) => verify_with_jwks(assertion, &refreshed, &options).map_err(|_| signature_failed())?.payload,
				Err(_) => return Err(signature_failed()),
			}
		}
		Err(_) => return Err(signature_failed()),
	};
	let accepted = match payload.get("aud") {
		Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).find(|a| audiences.iter().any(|x| x == a)).map(String::from),
		Some(Value::String(a)) => Some(a.clone()),
		_ => None,
	}
	.unwrap_or_default();
	let namespace = format!("private_key_jwt:{client_id}");
	consume_client_assertion(ctx, provider, AssertionClaims { namespace: &namespace, payload: &payload, expected_audience: &accepted }).await?;
	Ok(VerifiedAssertion { client_id, client })
}

/// `assertRotatable`: only keys stored inline, of a client the server
/// manages, are rotated here; a published key set is rotated where it is
/// published.
async fn assert_rotatable(provider: &OAuthProvider, client: &Record) -> Result<()> {
	crate::utils::assert_not_trusted_client(provider, client.get("clientId").and_then(Value::as_str).unwrap_or_default()).await?;
	let truthy = |k: &str| client.get(k).is_some_and(better_auth::db::schema::truthy);
	if truthy("clientDiscoveryId") || truthy("jwksUri") || !truthy("jwks") {
		return Err(invalid_client("client keys are not stored inline; rotate them where the client publishes them"));
	}
	Ok(())
}

/// `POST /oauth2/client/rotate-keys`: a `private_key_jwt` client replaces
/// its inline keys, proving it holds a current one with an assertion made
/// out to this endpoint. The write is guarded on the key set the assertion
/// was checked against, so a concurrent rotation is not overwritten.
pub async fn rotate_client_keys_endpoint(ctx: &mut better_auth::api::Ctx) -> Result<better_auth::api::Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	if !provider.options().allow_client_key_rotation {
		return Err(oauth_error("FORBIDDEN", "access_denied", "Client key rotation is disabled"));
	}
	let jwks = ctx.body.get("jwks").cloned().unwrap_or(Value::Null);
	crate::client_jwks::assert_valid_client_jwks(&jwks)?;
	let assertion = ctx.body_str("client_assertion").unwrap_or_default().to_string();
	let assertion_type = ctx.body_str("client_assertion_type").unwrap_or_default().to_string();
	// The fixed endpoint path, not the request's: it only drops a trailing
	// slash from the base URL.
	let audience = auth_endpoint_url(&auth, "/oauth2/client/rotate-keys");
	let check = AssertionCheck { expected_audience: Some(&audience), endpoint_audience_only: true, rotating: true };
	let verified = verify_client_assertion(ctx, provider, &assertion, &assertion_type, None, check).await?;
	let mut set = Map::new();
	set.insert("jwks".into(), json!(jwks.to_string()));
	set.insert("updatedAt".into(), json!(better_auth::time::now_iso()));
	let by = [Where::eq("clientId", verified.client_id.as_str()), Where::eq("jwks", verified.client.get("jwks").cloned().unwrap_or(Value::Null))];
	let updated = ctx.scope().adapter().increment_one(crate::schema::CLIENT, &by, Map::new(), set).await?;
	if updated.is_none() {
		return Err(oauth_error("CONFLICT", "invalid_request", "client keys changed while rotating; retry with a fresh client assertion"));
	}
	ctx.json(json!({ "client_id": verified.client_id, "jwks": jwks }))
}
