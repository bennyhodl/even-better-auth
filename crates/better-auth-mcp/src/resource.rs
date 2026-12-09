//! The MCP server's side, `handler.ts` and `require-mcp-auth.ts` upstream:
//! a [`ResourceServer`] checks the access token each request carries and
//! answers a failure with the challenge that tells an MCP client how to
//! authorize (RFC 6750, RFC 9728, RFC 9449).
//!
//! A failure is a [`Rejection`]: a [`Challenge`](Rejection::Challenge) the
//! client fixes by authorizing again, or [`Unavailable`](Rejection::Unavailable)
//! when this server could not check the token at all, such as when it
//! cannot read the signing keys. Upstream throws the second kind out of the
//! handler; here it is a value, so a server answers it with a 503 rather
//! than a 401 that would send the client through sign-in for nothing.

use std::ops::Deref;
use std::sync::Arc;

use better_auth::context::AuthContext;
use better_auth::db::Scope;
use better_auth::host::is_loopback_host;
use better_auth::http_client::SharedHttp;
use better_auth::oauth2::challenge::{ChallengeOptions, create_resource_server_challenge};
use better_auth::oauth2::dpop::{AuthReplayStore, ReplayStore};
use better_auth::oauth2::jwks::{JwksCacheKey, JwksSource, VerifyOptions};
use better_auth::oauth2::verify::{AccessTokenOptions, AccessTokenVerifier, DpopOptions, RemoteVerify, ResourceRequest, insufficient_scope_error};
use better_auth::plugins::jwt;
use better_auth::{ApiError, Auth, BetterAuth, Callback, Error, Result};
use http::HeaderMap;
use serde_json::{Map, Value, json};

/// Seconds a client waits before retrying a request this server could not
/// check: the key set may be fetched again after the same 30 seconds.
const RETRY_AFTER_SECONDS: &str = "30";

fn type_error(message: &str) -> Error {
	Error::Internal { name: "TypeError".into(), message: message.into(), cause: None }
}

/// `validateMcpResource`: the canonical protected resource identifier an
/// MCP server may use, an `https` URL without credentials, query or
/// fragment (`http` on a loopback host, for development).
pub fn validate_resource(resource: &str) -> Result<String> {
	let url = url::Url::parse(resource).map_err(|_| type_error("MCP resource must be an absolute URL"))?;
	if !url.username().is_empty() || url.password().is_some() {
		return Err(type_error("MCP resource URL must not contain credentials"));
	}
	if resource.contains('#') {
		return Err(type_error("MCP resource URL must not contain a fragment"));
	}
	if resource.contains('?') {
		return Err(type_error(
			"MCP resource URL must not contain a query; to protect a query-carrying resource, verify tokens with verifyAccessTokenRequest and build challenges with createResourceServerChallenge",
		));
	}
	let loopback_http = url.scheme() == "http" && url.host_str().is_some_and(is_loopback_host);
	if url.scheme() != "https" && !loopback_http {
		return Err(type_error("MCP resource URL must use HTTPS, except for localhost or loopback IP development URLs"));
	}
	Ok(resource.to_string())
}

/// DPoP proof checks for the tokens a resource server accepts.
#[derive(Clone, Default)]
pub struct Dpop {
	pub proof_max_age_seconds: Option<i64>,
	pub signing_algorithms: Option<Vec<String>>,
	/// Where proof `jti`s are recorded so a proof is used once. Without one,
	/// [`ResourceServer::new`] keeps them in this process, which is only safe
	/// for a single instance, and [`ResourceServer::for_server`] keeps them
	/// in the server's database.
	pub replay_store: Option<Arc<dyn ReplayStore>>,
}

/// `McpProtectedRequestHandlerOptions`: a resource server checking tokens of
/// an authorization server it does not run.
#[derive(Clone, Default)]
pub struct Options {
	/// The `iss` tokens must carry.
	pub issuer: String,
	/// The canonical MCP resource URL tokens must name in `aud`.
	pub audience: String,
	/// More JOSE constraints (algorithms, required claims, clock
	/// tolerance). `issuer` and `audience` above replace its own.
	pub verify: VerifyOptions,
	/// The authorization server's keys: its JWKS URL, or a function that
	/// reads them.
	pub keys: Option<JwksSource>,
	/// Introspection, for opaque tokens or tokens checked remotely.
	pub remote_verify: Option<RemoteVerify>,
	/// Scopes every accepted token must carry.
	pub required_scopes: Option<Vec<String>>,
	/// Scopes a challenge names. Defaults to `required_scopes`.
	pub challenge_scopes: Option<Vec<String>>,
	/// Decides whether a required scope is granted, called with
	/// `(required_scope, granted_scopes)`. Exact membership without it.
	pub is_scope_satisfied: Option<Callback>,
	pub dpop: Dpop,
}

/// `RequireMcpAuthOptions`: a resource server in the authorization
/// server's own process. Everything defaults from the server.
#[derive(Clone, Default)]
pub struct ServerOptions {
	/// The resource tokens must be bound to. Defaults to the base URL.
	pub resource: Option<String>,
	/// Defaults to the base URL. Set it when the JWT plugin has its own
	/// `jwt.issuer`.
	pub issuer: Option<String>,
	/// Fetch the keys from this URL. Without it they are read in process,
	/// with no request to the server's own `/jwks`, unless the JWT plugin
	/// publishes them at `jwks.remoteUrl`.
	pub jwks_url: Option<String>,
	pub required_scopes: Option<Vec<String>>,
	pub challenge_scopes: Option<Vec<String>>,
	pub is_scope_satisfied: Option<Callback>,
	pub dpop: Dpop,
}

/// A verified access token's claims, in the shape introspection returns
/// them (RFC 7662 §2.2).
#[derive(Debug, Clone, PartialEq)]
pub struct Claims(pub Map<String, Value>);

impl Claims {
	/// `sub`: the user the token was issued for.
	pub fn subject(&self) -> Option<&str> {
		self.0.get("sub").and_then(Value::as_str)
	}
	/// The client the token was issued to (`azp`, `client_id`).
	pub fn client_id(&self) -> Option<&str> {
		self.0.get("client_id").or_else(|| self.0.get("azp")).and_then(Value::as_str)
	}
	/// The granted scopes.
	pub fn scopes(&self) -> Vec<&str> {
		self.0.get("scope").and_then(Value::as_str).map(|s| s.split(' ').filter(|s| !s.is_empty()).collect()).unwrap_or_default()
	}
}

impl Deref for Claims {
	type Target = Map<String, Value>;
	fn deref(&self) -> &Self::Target {
		&self.0
	}
}

/// Why a request was refused.
#[derive(Debug, Clone)]
pub enum Rejection {
	/// The token is missing, invalid or short of scope: a 401 or 403 whose
	/// `WWW-Authenticate` names the protected resource metadata, and the
	/// scopes to ask for.
	Challenge(Box<ApiError>),
	/// The token could not be checked: the keys could not be read, or
	/// introspection failed. Not the client's fault, so no challenge.
	Unavailable(Error),
}

impl Rejection {
	pub fn status(&self) -> u16 {
		match self {
			Rejection::Challenge(challenge) => challenge.status_code(),
			Rejection::Unavailable(_) => 503,
		}
	}

	/// The response to send, a JSON-RPC error as an MCP client reads it: the
	/// challenge's status and headers, or a 503 with `Retry-After`.
	pub fn into_response(self) -> http::Response<String> {
		let (status, mut headers, message) = match self {
			Rejection::Challenge(challenge) => (challenge.status_code(), challenge.headers.clone(), challenge.message()),
			Rejection::Unavailable(_) => {
				let mut headers = HeaderMap::new();
				headers.insert("retry-after", RETRY_AFTER_SECONDS.parse().unwrap());
				(503, headers, "This server could not check the access token".to_string())
			}
		};
		headers.insert("content-type", "application/json".parse().unwrap());
		headers.insert("cache-control", "no-store".parse().unwrap());
		let body = json!({ "jsonrpc": "2.0", "error": { "code": -32000, "message": message }, "id": null });
		let mut response = http::Response::new(body.to_string());
		*response.status_mut() = http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
		*response.headers_mut() = headers;
		response
	}
}

/// The DPoP replay store of the server's database
/// (`createDpopReplayStore(authContext)`), so a proof is refused across
/// instances.
struct ServerReplayStore(Arc<AuthContext>);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ReplayStore for ServerReplayStore {
	async fn reserve(&self, key: &str, expires_at: i64, now: i64) -> Result<bool> {
		let scope = Scope::new(self.0.adapter.clone());
		AuthReplayStore { auth: &self.0, scope: &scope }.reserve(key, expires_at, now).await
	}
}

/// The server's signing keys, read in process the way its `/jwks` serves
/// them (`getLocalJwksSource`). They are cached for this server, unless a
/// custom `adapter.getJwks` answers per request.
fn local_keys(auth: &Arc<AuthContext>, config: &jwt::Config) -> JwksSource {
	let auth = auth.clone();
	let fetch = Callback::new(move |_| {
		let auth = auth.clone();
		better_auth::runtime::boxed(async move {
			let config = jwt::config(&auth).ok_or_else(|| Error::config("jwt_config"))?;
			let scope = Scope::new(auth.adapter.clone());
			jwt::public_jwks(&jwt::Keys { auth: &auth, scope: &scope, config }).await
		})
	});
	let cache_key = config.options.get_jwks.is_none().then(JwksCacheKey::new);
	JwksSource::Function { fetch, cache_key }
}

/// Checks the access tokens an MCP server receives: `requireMcpAuth` and
/// `createMcpProtectedRequestHandler` upstream, without the handler they
/// wrap. Clones share the key set cache.
#[derive(Clone)]
pub struct ResourceServer {
	resource: String,
	options: AccessTokenOptions,
	challenge_scopes: Option<Vec<String>>,
	proof_max_age: Option<i64>,
	signing_algorithms: Option<Vec<String>>,
	replay_store: Option<Arc<dyn ReplayStore>>,
	verifier: AccessTokenVerifier,
}

impl ResourceServer {
	/// `createMcpProtectedRequestHandler`: checks tokens of an authorization
	/// server elsewhere, its keys fetched with `http`.
	pub fn new(options: Options, http: SharedHttp) -> Result<Self> {
		ResourceServer::with_logger(options, http, better_auth::logger::Logger::default())
	}

	fn with_logger(options: Options, http: SharedHttp, logger: better_auth::logger::Logger) -> Result<Self> {
		let resource = validate_resource(&options.audience)?;
		let verify = VerifyOptions { issuer: vec![options.issuer], audience: vec![options.audience], ..options.verify };
		Ok(ResourceServer {
			resource,
			challenge_scopes: options.challenge_scopes.or_else(|| options.required_scopes.clone()),
			options: AccessTokenOptions {
				verify,
				required_scopes: options.required_scopes,
				is_scope_satisfied: options.is_scope_satisfied,
				jwks: options.keys,
				remote_verify: options.remote_verify,
			},
			proof_max_age: options.dpop.proof_max_age_seconds,
			signing_algorithms: options.dpop.signing_algorithms,
			replay_store: options.dpop.replay_store,
			verifier: AccessTokenVerifier::new(http, logger),
		})
	}

	/// `requireMcpAuth`: checks the tokens `auth` issues, in its own process.
	/// Its keys are read in process, so verifying needs no request to its
	/// own `/jwks`, which may not be reachable from where it runs. Only an
	/// access token passes: one naming its client (`azp`), which a session
	/// JWT signed with the same keys does not.
	pub fn for_server<A: Auth>(auth: &BetterAuth<A>, options: ServerOptions) -> Result<Self> {
		let context = auth.context();
		let base_url = Some(context.base_url.clone()).filter(|b| !b.is_empty()).ok_or_else(|| {
			Error::config(
				"requireMcpAuth requires a resolvable base URL. For dynamic base URLs use `createMcpProtectedRequestHandler` with explicit verification options.",
			)
		})?;
		let jwt = jwt::config(context);
		let keys = match (&options.jwks_url, jwt) {
			(Some(url), _) => JwksSource::Url(url.clone()),
			(None, Some(config)) => match &config.options.jwks.remote_url {
				Some(remote) => JwksSource::Url(remote.clone()),
				None => local_keys(context, config),
			},
			(None, None) => JwksSource::Url(format!("{base_url}/jwks")),
		};
		let replay_store = options.dpop.replay_store.clone().unwrap_or_else(|| Arc::new(ServerReplayStore(context.clone())));
		ResourceServer::with_logger(
			Options {
				issuer: options.issuer.unwrap_or_else(|| base_url.clone()),
				audience: options.resource.unwrap_or(base_url),
				verify: VerifyOptions { required_claims: vec!["azp".into()], ..Default::default() },
				keys: Some(keys),
				remote_verify: None,
				required_scopes: options.required_scopes,
				challenge_scopes: options.challenge_scopes,
				is_scope_satisfied: options.is_scope_satisfied,
				dpop: Dpop { replay_store: Some(replay_store), ..options.dpop },
			},
			context.http.clone(),
			context.logger.clone(),
		)
	}

	/// The resource tokens must be bound to.
	pub fn resource(&self) -> &str {
		&self.resource
	}

	/// Checks the access token of a request to `url`, bearer or DPoP-bound.
	/// `url` is the absolute URL the client called, which a DPoP proof
	/// names.
	pub async fn verify(&self, method: &str, url: &str, headers: &HeaderMap) -> std::result::Result<Claims, Rejection> {
		let request = ResourceRequest::new(method, url, headers);
		let dpop = DpopOptions {
			proof_max_age: self.proof_max_age,
			replay_store: self.replay_store.as_deref(),
			signing_algorithms: self.signing_algorithms.as_deref(),
		};
		match self.verifier.verify_access_token_request(&request, &self.options, dpop).await {
			Ok(claims) => Ok(Claims(claims)),
			Err(error) => Err(self.rejection(&error, headers)),
		}
	}

	/// The 403 challenge for a request whose valid token lacks `scopes` that
	/// only the handler knows it needs, so the client steps up its
	/// authorization (`createInsufficientScopeError`).
	pub fn insufficient_scope(&self, scopes: &[String], headers: &HeaderMap) -> Result<Rejection> {
		Ok(self.rejection(&insufficient_scope_error(scopes, None)?.into(), headers))
	}

	/// A failed check as the client sees it: a challenge when authorizing
	/// again can fix it, else unavailable.
	fn rejection(&self, error: &Error, headers: &HeaderMap) -> Rejection {
		let authorization = headers.get("authorization").and_then(|v| v.to_str().ok());
		let options = ChallengeOptions {
			challenge_scopes: self.challenge_scopes.as_deref(),
			dpop_signing_algorithms: self.signing_algorithms.as_deref(),
			authorization_header: Some(authorization),
			..Default::default()
		};
		match create_resource_server_challenge(error, std::slice::from_ref(&self.resource), options) {
			Ok(Some(challenge)) => Rejection::Challenge(Box::new(challenge)),
			Ok(None) => Rejection::Unavailable(error.clone()),
			Err(e) => Rejection::Unavailable(e),
		}
	}
}
