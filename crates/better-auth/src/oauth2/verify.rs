//! Access-token verification for resource servers, `core/oauth2/verify`
//! upstream: a JWT checked against the issuer's key set, an opaque token
//! through introspection, the scopes an operation needs, and the DPoP
//! binding of the request that carries the token.

use std::sync::Arc;

use http::HeaderMap;
use serde_json::{Map, Value, json};

use super::dpop::{self, DpopError, MemoryReplayStore, ReplayStore, Scheme};
use super::jwks::{self, JwksClient, JwksSource, VerifyError, VerifyOptions};
use crate::callback::Callback;
use crate::db::schema::truthy;
use crate::error::{ApiError, Error, Result};
use crate::http_client::{Body, FetchRequest, SharedHttp};
use crate::logger::Logger;

fn type_error(message: impl Into<String>) -> Error {
	Error::Internal { name: "TypeError".into(), message: message.into(), cause: None }
}

fn unauthorized(message: &str, error: Option<&str>) -> Error {
	let body = match error {
		Some(error) => json!({ "message": message, "error": error, "error_description": message }),
		None => json!({ "message": message }),
	};
	ApiError::new("UNAUTHORIZED", Some(body)).into()
}

/// A presented access token that failed validation. RFC 6750 §3.1 reserves
/// `invalid_token` for this, and resource-server challenges read it to tell
/// a failed token from a request that sent none.
fn invalid_token(message: &str) -> Error {
	unauthorized(message, Some("invalid_token"))
}

/// `scope-token` of RFC 6749 §3.3.
fn is_scope_token(value: &str) -> bool {
	!value.is_empty() && value.bytes().all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}

fn validate_scope_tokens(scopes: &[String], label: &str) -> Result<()> {
	match scopes.iter().find(|scope| !is_scope_token(scope)) {
		Some(scope) => Err(type_error(format!("invalid {label}: {}", Value::String(scope.clone())))),
		None => Ok(()),
	}
}

/// The scopes a token carries, each once and in the order given. A `scope`
/// claim that is not a list of scope tokens makes the token invalid.
fn granted_scopes(scope: Option<&Value>) -> Result<Vec<String>> {
	let Some(scope) = scope else { return Ok(vec![]) };
	let tokens: Vec<&str> = scope.as_str().map(|s| s.split(' ').collect()).unwrap_or_default();
	if tokens.is_empty() || tokens.iter().any(|token| !is_scope_token(token)) {
		return Err(invalid_token("access token scope claim is invalid"));
	}
	let mut granted: Vec<String> = vec![];
	for token in tokens {
		if !granted.iter().any(|g| g == token) {
			granted.push(token.to_string());
		}
	}
	Ok(granted)
}

/// `createInsufficientScopeError`: the RFC 6750 §3.1 failure of a valid
/// token that lacks scopes the operation needs.
///
/// Resource-server challenge builders turn it into a `403` whose
/// `WWW-Authenticate` names `required_scopes`, so the client knows what to
/// ask for when it re-authorizes. Return it from a route handler to
/// challenge for scopes only that operation needs. A plain `FORBIDDEN` stays
/// a plain `403`: a denial the client cannot fix by re-authorizing must not
/// send the user through consent again.
///
/// `description` is the `error_description`; it must use the printable
/// ASCII the specification allows.
pub fn insufficient_scope_error(required_scopes: &[String], description: Option<&str>) -> Result<ApiError> {
	if required_scopes.is_empty() {
		return Err(type_error("requiredScopes must contain at least one scope"));
	}
	validate_scope_tokens(required_scopes, "required scope")?;
	let default = format!("access token is missing required scope: {}", required_scopes.join(" "));
	let description = description.unwrap_or(&default);
	if description.is_empty() || !description.bytes().all(|b| matches!(b, 0x20..=0x21 | 0x23..=0x5b | 0x5d..=0x7e)) {
		return Err(type_error("invalid error_description"));
	}
	let mut scopes: Vec<&str> = vec![];
	for scope in required_scopes {
		if !scopes.contains(&scope.as_str()) {
			scopes.push(scope);
		}
	}
	let body = json!({
		"message": description,
		"error": "insufficient_scope",
		"error_description": description,
		"scope": scopes.join(" "),
	});
	let mut error = ApiError::new("FORBIDDEN", Some(body));
	error.insufficient_scope = true;
	Ok(error)
}

/// `isInsufficientScopeError`: whether `error` was built by
/// [`insufficient_scope_error`] and still reads as one.
pub fn is_insufficient_scope_error(error: &Error) -> bool {
	let Some(api) = error.as_api().filter(|api| api.insufficient_scope && api.status == crate::error::Status::Named("FORBIDDEN")) else {
		return false;
	};
	let body = api.body.as_ref();
	body.and_then(|b| b.get("error")).and_then(Value::as_str) == Some("insufficient_scope")
		&& body.and_then(|b| b.get("scope")).and_then(Value::as_str).is_some_and(|scope| scope.split(' ').all(is_scope_token))
}

/// Introspection at the authorization server: `VerifyAccessTokenRemote`.
#[derive(Debug, Clone, Default)]
pub struct RemoteVerify {
	/// The introspection endpoint; it ends in `/oauth2/introspect`.
	pub introspect_url: String,
	pub client_id: String,
	pub client_secret: String,
	/// Always introspect, which also proves the token's session is still
	/// active. The local JWT check is skipped, so `typ` is not enforced.
	pub force: bool,
	/// Accept a response without `aud` although an audience is required.
	/// `aud` is optional in introspection (RFC 7662 §2.2); turn this on only
	/// when the issuer binds the token to this resource some other way.
	pub allow_missing_audience: bool,
}

/// What a token must satisfy: `VerifyAccessTokenOptions`.
#[derive(Debug, Clone, Default)]
pub struct AccessTokenOptions {
	/// The claims checks; upstream requires `audience` and `issuer`.
	/// Introspection results are checked against them too, except `typ`,
	/// which only the local JWT check can enforce.
	pub verify: VerifyOptions,
	/// Scopes the token must carry.
	pub required_scopes: Option<Vec<String>>,
	/// Decides whether a required scope is satisfied by the granted scopes,
	/// called with `(required_scope, granted_scopes)`. Exact membership
	/// without it.
	pub is_scope_satisfied: Option<Callback>,
	/// The keys a JWT is verified against locally.
	pub jwks: Option<JwksSource>,
	pub remote_verify: Option<RemoteVerify>,
}

/// DPoP proof checks: `VerifyAccessTokenRequestOptions.dpop`.
#[derive(Clone, Copy, Default)]
pub struct DpopOptions<'a> {
	pub proof_max_age: Option<i64>,
	/// Where proof `jti` values are recorded to refuse replays. The default
	/// lives in this process, which is only safe for a single instance: a
	/// captured proof replays against another instance for as long as the
	/// proof is valid. Pass a shared store when there are several.
	pub replay_store: Option<&'a dyn ReplayStore>,
	pub signing_algorithms: Option<&'a [String]>,
}

/// A request to a resource server: `ResourceRequestInput`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceRequest {
	pub authorization_header: Option<String>,
	pub dpop_proof_jwt: Option<String>,
	pub method: String,
	pub url: String,
}

impl ResourceRequest {
	/// `requestToResourceInput`: the `Authorization` and `DPoP` headers with
	/// the method and URL, so every entry point reads the request the same
	/// way.
	pub fn new(method: &str, url: &str, headers: &HeaderMap) -> Self {
		let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(String::from);
		ResourceRequest { authorization_header: header("authorization"), dpop_proof_jwt: header("dpop"), method: method.into(), url: url.into() }
	}
}

/// Verifies access tokens for a resource server. It holds what upstream
/// keeps per process: the key set cache and the default DPoP replay store.
/// Clones share both.
#[derive(Clone)]
pub struct AccessTokenVerifier {
	pub jwks: JwksClient,
	replay: Arc<MemoryReplayStore>,
}

impl AccessTokenVerifier {
	pub fn new(http: SharedHttp, logger: Logger) -> Self {
		AccessTokenVerifier { jwks: JwksClient::new(http, logger), replay: Arc::default() }
	}

	/// `verifyJwsAccessToken`: a JWT access token's claims, in the shape
	/// introspection returns them (RFC 7662 §2.2).
	pub async fn verify_jws_access_token(&self, token: &str, source: &JwksSource, opts: &VerifyOptions) -> Result<Map<String, Value>> {
		let mut payload = self.jwks.verify_jws_token(token, source, opts, true).await?.payload;
		if let Some(azp) = payload.get("azp").filter(|azp| truthy(azp)).cloned() {
			payload.insert("client_id".into(), azp);
		}
		Ok(payload)
	}

	async fn introspect(&self, token: &str, remote: &RemoteVerify, opts: &VerifyOptions) -> Result<Map<String, Value>> {
		let request = FetchRequest::post(
			&remote.introspect_url,
			Body::form(&[
				("client_id", &remote.client_id),
				("client_secret", &remote.client_secret),
				("token", token),
				("token_type_hint", "access_token"),
			]),
		)
		.header("accept", "application/json")
		.header("content-type", "application/x-www-form-urlencoded");
		let response = self.jwks.http.fetch(request).await?;
		if let Some(error) = response.error_json() {
			let message = error.get("message").or_else(|| error.get("statusText")).and_then(Value::as_str).unwrap_or_default();
			self.jwks.logger.error(&format!("Introspection failed: {message}"));
		}
		let Some(introspect) = response.data().filter(truthy) else {
			return Err(ApiError::msg("INTERNAL_SERVER_ERROR", "introspection failed").into());
		};
		if !introspect.get("active").is_some_and(truthy) {
			return Err(invalid_token("token inactive"));
		}
		let Value::Object(claims) = introspect else {
			return Err(Error::internal("TypeError: JWT Claims Set MUST be an object"));
		};
		// The token is valid by introspection; its claims still have to fit
		// this resource. Audience is enforced by default: a response without
		// `aud` is refused, since a token issued for another resource of the
		// same issuer would pass otherwise. `typ` is a JWT header (RFC 9068
		// §4), and an introspection response has none.
		let mut checks = VerifyOptions { typ: None, ..opts.clone() };
		if remote.allow_missing_audience && !claims.get("aud").is_some_and(truthy) {
			checks.audience.clear();
		}
		match jwks::check_claims(&claims, &checks) {
			Ok(()) => Ok(claims),
			Err(VerifyError::Expired { .. }) => Err(invalid_token("token expired")),
			Err(_) => Err(invalid_token("invalid access token")),
		}
	}

	async fn payload(&self, token: &str, opts: &AccessTokenOptions) -> Result<Map<String, Value>> {
		let mut payload = None;
		let force = opts.remote_verify.as_ref().is_some_and(|remote| remote.force);
		if let Some(source) = opts.jwks.as_ref().filter(|_| !force) {
			match self.verify_jws_access_token(token, source, &opts.verify).await {
				Ok(claims) => payload = Some(claims),
				Err(Error::Internal { name, .. }) if name == "TypeError" || name == "JWSInvalid" => {
					// Likely an opaque token: left to introspection.
				}
				Err(Error::Internal { name, .. }) if name == "JWTExpired" => return Err(invalid_token("token expired")),
				// Failing to get or read the keys is not the token's fault.
				Err(e @ Error::Internal { .. })
					if jwks::jose_code(&e)
						.is_some_and(|code| !matches!(code, "ERR_JWKS_TIMEOUT" | "ERR_JWKS_INVALID" | "ERR_JWKS_MULTIPLE_MATCHING_KEYS")) =>
				{
					return Err(invalid_token("invalid access token"));
				}
				Err(e) => return Err(e),
			}
		}
		if let Some(remote) = &opts.remote_verify {
			payload = Some(self.introspect(token, remote, &opts.verify).await?);
		}
		let payload = payload.ok_or_else(|| invalid_token("no token payload"))?;

		let granted = granted_scopes(payload.get("scope"))?;
		if let Some(required) = &opts.required_scopes {
			// RFC 6750 §3.1: report every missing scope at once. One scope
			// per challenge costs the user a browser round trip for each.
			let mut missing = vec![];
			for scope in required {
				let satisfied = match &opts.is_scope_satisfied {
					Some(matcher) => truthy(&matcher.call(vec![json!(scope), json!(granted)]).await?),
					None => granted.contains(scope),
				};
				if !satisfied {
					missing.push(scope.clone());
				}
			}
			if !missing.is_empty() {
				return Err(insufficient_scope_error(&missing, None)?.into());
			}
		}
		Ok(payload)
	}

	fn validate_required_scopes(opts: &AccessTokenOptions) -> Result<()> {
		validate_scope_tokens(opts.required_scopes.as_deref().unwrap_or_default(), "required scope")
	}

	/// `verifyBearerToken`: verifies a bearer access token on its own.
	///
	/// A DPoP-bound token is refused: its binding cannot be checked without
	/// the request, which [`verify_access_token_request`] takes. Use this
	/// only with a bare token string, where bearer tokens are all that is
	/// accepted.
	///
	/// [`verify_access_token_request`]: AccessTokenVerifier::verify_access_token_request
	pub async fn verify_bearer_token(&self, token: &str, opts: &AccessTokenOptions) -> Result<Map<String, Value>> {
		Self::validate_required_scopes(opts)?;
		let payload = self.payload(token, opts).await?;
		if dpop::confirmation_jkt(payload.get("cnf")).is_some() {
			return Err(invalid_token("DPoP-bound access token requires verifyAccessTokenRequest"));
		}
		Ok(payload)
	}

	/// `verifyAccessTokenRequest`: verifies the access token of a request,
	/// bearer or DPoP-bound. The resource server's entry point.
	///
	/// On top of [`verify_bearer_token`]'s checks it makes the RFC 9449
	/// ones that need the request: the authorization scheme, the method and
	/// URL the proof names, the proof's `ath`, and the token's `cnf.jkt`.
	///
	/// [`verify_bearer_token`]: AccessTokenVerifier::verify_bearer_token
	pub async fn verify_access_token_request(
		&self,
		request: &ResourceRequest,
		opts: &AccessTokenOptions,
		dpop_options: DpopOptions<'_>,
	) -> Result<Map<String, Value>> {
		Self::validate_required_scopes(opts)?;
		let Some(authorization) = dpop::parse_authorization(request.authorization_header.as_deref()) else {
			return Err(unauthorized("missing authorization header", None));
		};
		// RFC 6750 §2.1, RFC 9449 §7.1: a token comes with the `Bearer` or
		// the `DPoP` scheme. A bare token is not accepted.
		if authorization.scheme == Scheme::Unknown {
			return Err(invalid_token("authorization scheme must be Bearer or DPoP"));
		}
		let payload = self.payload(&authorization.token, opts).await?;
		let bound = dpop::enforce_binding(dpop::Binding {
			payload: &payload,
			authorization: &authorization,
			proof_jwt: request.dpop_proof_jwt.as_deref(),
			method: &request.method,
			url: &request.url,
			replay_store: Some(dpop_options.replay_store.unwrap_or(self.replay.as_ref())),
			proof_max_age: dpop_options.proof_max_age,
			signing_algorithms: dpop_options.signing_algorithms,
		})
		.await;
		match bound {
			Ok(()) => Ok(payload),
			Err(DpopError::Server(e)) => Err(e),
			Err(e) => Err(unauthorized(&e.message(), Some(e.code()))),
		}
	}
}
