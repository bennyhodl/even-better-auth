//! Helpers the endpoints share, `utils/index.ts` upstream.

pub mod initial_access_token;

pub use crate::signed_query::Params;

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
use crate::schema::{CLIENT, CONSENT};
use crate::signed_query::{canonicalize, to_base64url};
use crate::types::{StoreClientSecret, StoreTokens};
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

/// What a stored token value is: `StoreTokenType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
	AccessToken,
	RefreshToken,
	AuthorizationCode,
}

impl TokenKind {
	pub fn as_str(self) -> &'static str {
		match self {
			TokenKind::AccessToken => "access_token",
			TokenKind::RefreshToken => "refresh_token",
			TokenKind::AuthorizationCode => "authorization_code",
		}
	}
}

/// `storeToken` / `getStoredToken`: the value a token is stored and looked
/// up by, as `storeTokens` says.
pub async fn store_token(provider: &OAuthProvider, token: &str, kind: TokenKind) -> Result<String> {
	match &provider.options().store_tokens {
		None => Ok(default_hash(token)),
		Some(StoreTokens::Named(n)) if n == "hashed" => Ok(default_hash(token)),
		Some(StoreTokens::Hash { hash }) => {
			let out = hash.call(vec![json!(token), json!(kind.as_str())]).await?;
			out.as_str().map(String::from).ok_or_else(|| Error::internal("storeTokens.hash returned a non-string"))
		}
		Some(StoreTokens::Named(other)) => Err(Error::config(format!("storeToken: unsupported storageMethod type '{other}'"))),
	}
}

/// `decryptStoredClientSecret`: an encrypted secret as issued, for signing.
pub async fn decrypt_stored_client_secret(ctx: &Ctx, provider: &OAuthProvider, stored: &str) -> Result<String> {
	match provider.store_client_secret() {
		StoreClientSecret::Named(n) if n == "encrypted" => better_auth::crypto::symmetric_decrypt(ctx.auth.symmetric_key(), stored),
		StoreClientSecret::Encrypt { decrypt, .. } => {
			decrypt.call(vec![json!(stored)]).await?.as_str().map(String::from).ok_or_else(|| Error::internal("decrypt returned a non-string"))
		}
		other => Err(Error::config(format!("Unsupported decryption storageMethod type '{}'", store_kind(&other)))),
	}
}

fn store_kind(method: &StoreClientSecret) -> String {
	match method {
		StoreClientSecret::Named(n) => n.clone(),
		_ => "[object Object]".into(),
	}
}

/// `verifyStoredClientSecret`: whether `secret` is the one stored.
async fn verify_stored_client_secret(ctx: &Ctx, provider: &OAuthProvider, stored: &str, secret: Option<&str>) -> Result<bool> {
	let mut secret = secret.map(String::from);
	if let (Some(s), Some(prefix)) = (&secret, provider.options().prefix.client_secret.as_deref().filter(|p| !p.is_empty())) {
		let Some(rest) = s.strip_prefix(prefix) else { return Ok(false) };
		secret = Some(rest.to_string());
	}
	let Some(secret) = secret.filter(|s| !s.is_empty()) else { return Ok(false) };
	Ok(match provider.store_client_secret() {
		StoreClientSecret::Named(n) if n == "hashed" => constant_time_eq(&default_hash(&secret), stored),
		StoreClientSecret::Hash { verify: Some(verify), .. } => {
			better_auth::db::schema::truthy(&verify.call(vec![json!(secret), json!(stored)]).await?)
		}
		StoreClientSecret::Hash { hash, .. } => hash.call(vec![json!(secret)]).await?.as_str().is_some_and(|h| constant_time_eq(h, stored)),
		StoreClientSecret::Named(n) if n == "encrypted" => match decrypt_stored_client_secret(ctx, provider, stored).await {
			Ok(decrypted) => constant_time_eq(&decrypted, &secret),
			Err(_) => false,
		},
		StoreClientSecret::Encrypt { .. } => constant_time_eq(&decrypt_stored_client_secret(ctx, provider, stored).await?, &secret),
		other => return Err(Error::config(format!("Unsupported verify storageMethod type '{}'", store_kind(&other)))),
	})
}

const CLIENT_AUTHENTICATION_FIELDS: [&str; 3] = ["client_secret", "client_assertion", "client_assertion_type"];

fn invalid_authentication_request(description: impl Into<String>) -> Error {
	oauth_error("BAD_REQUEST", "invalid_request", description)
}

/// The request's `Authorization` header. Only an HTTP request carries one:
/// a server-side call's headers are not client authentication.
fn request_authorization(ctx: &Ctx) -> Option<String> {
	ctx.request.as_ref()?.headers.get("authorization")?.to_str().ok().map(String::from)
}

/// The form body as sent, for endpoints that read it again
/// (`cloneRequest`).
pub fn raw_form(ctx: &Ctx) -> Option<Params> {
	let request = ctx.request.as_ref()?;
	let content_type = request.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_lowercase();
	if !content_type.contains("application/x-www-form-urlencoded") {
		return None;
	}
	let body = request.body.as_ref()?;
	Some(Params::parse(&String::from_utf8_lossy(body)))
}

/// `normalizeClientAuthenticationParameters`: `client_id` and the
/// authentication fields of `body`, each at most once (RFC 6749 §2.3), and
/// one authentication method per request. Whether the request attempted
/// client authentication at all.
pub fn normalize_client_authentication(ctx: &Ctx, body: &mut Map<String, Value>) -> Result<bool> {
	let mut client_id = match body.get("client_id") {
		None => None,
		Some(Value::String(s)) if s.is_empty() => None,
		Some(Value::String(s)) => Some(s.clone()),
		Some(_) => return Err(invalid_authentication_request("client_id must be a string")),
	};
	let mut fields: Vec<(&str, String)> = vec![];
	let set_field = |fields: &mut Vec<(&str, String)>, field: &'static str, value: &Value| -> Result<()> {
		match value {
			Value::String(s) if s.is_empty() => Ok(()),
			Value::String(s) => {
				fields.retain(|(f, _)| *f != field);
				fields.push((field, s.clone()));
				Ok(())
			}
			_ => Err(invalid_authentication_request(format!("{field} must be a string"))),
		}
	};
	for field in CLIENT_AUTHENTICATION_FIELDS {
		if let Some(value) = body.get(field) {
			set_field(&mut fields, field, value)?;
		}
	}
	let has_authorization = request_authorization(ctx).is_some_and(|a| !a.is_empty());
	if let Some(form) = raw_form(ctx) {
		let ids: Vec<String> = form.get_all("client_id").into_iter().filter(|v| !v.is_empty()).collect();
		if ids.len() > 1 {
			return Err(invalid_authentication_request("client_id must not be repeated"));
		}
		client_id = ids.into_iter().next();
		for field in CLIENT_AUTHENTICATION_FIELDS {
			let values: Vec<String> = form.get_all(field).into_iter().filter(|v| !v.is_empty()).collect();
			if values.len() > 1 {
				return Err(invalid_authentication_request(format!("{field} must not be repeated")));
			}
			if let Some(value) = values.into_iter().next() {
				set_field(&mut fields, field, &Value::String(value))?;
			}
		}
	}
	let has_secret = fields.iter().any(|(f, _)| *f == "client_secret");
	let has_assertion = fields.iter().any(|(f, _)| *f != "client_secret");
	if (has_authorization && (has_secret || has_assertion)) || (has_secret && has_assertion) {
		return Err(invalid_authentication_request("A request must use only one client authentication method"));
	}
	match &client_id {
		Some(id) => {
			body.insert("client_id".into(), json!(id));
		}
		None => {
			better_auth::db::take(body, "client_id");
		}
	}
	for field in CLIENT_AUTHENTICATION_FIELDS {
		match fields.iter().find(|(f, _)| *f == field) {
			Some((_, v)) => {
				body.insert(field.into(), json!(v));
			}
			None => {
				better_auth::db::take(body, field);
			}
		}
	}
	Ok(has_authorization || !fields.is_empty())
}

/// How a request authenticated its client: `ExtractedCredentials`.
#[derive(Debug, Clone)]
pub struct Credentials {
	pub client_id: String,
	/// The `token_endpoint_auth_method` it used.
	pub method: String,
	pub proof: Proof,
}

#[derive(Debug, Clone)]
pub enum Proof {
	/// `client_secret_basic` or `client_secret_post`.
	Secret(String),
	/// An assertion already proved control of the client.
	Assertion {
		/// A sender constraint the assertion proved, for issuance.
		confirmation: Option<Value>,
	},
	/// A public client: `client_id` only.
	Public,
}

impl Credentials {
	pub fn secret(&self) -> Option<&str> {
		match &self.proof {
			Proof::Secret(s) => Some(s),
			_ => None,
		}
	}
	pub fn pre_verified(&self) -> bool {
		matches!(self.proof, Proof::Assertion { .. })
	}
	pub fn confirmation(&self) -> Option<Value> {
		match &self.proof {
			Proof::Assertion { confirmation } => confirmation.clone(),
			_ => None,
		}
	}
}

/// `throwInvalidClient`: `invalid_client`, a 401 with a challenge when the
/// client tried a scheme (Basic, or the one it sent), else a 400.
pub fn invalid_client(description: impl Into<String>, method: Option<&str>, scheme: Option<&str>) -> Error {
	let challenge = scheme.or((method == Some("client_secret_basic")).then_some("Basic"));
	let body = json!({ "error_description": description.into(), "error": "invalid_client" });
	match challenge {
		Some(scheme) => {
			let mut e = ApiError::new("UNAUTHORIZED", Some(body));
			e.headers = challenge_headers(scheme);
			e.into()
		}
		None => ApiError::new("BAD_REQUEST", Some(body)).into(),
	}
}

/// The leading auth-scheme token of an `Authorization` value.
fn authorization_scheme(authorization: &str) -> Option<&str> {
	let tchar = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
	let end = authorization.find(|c: char| !tchar(c)).unwrap_or(authorization.len());
	let rest = &authorization[end..];
	(end > 0 && (rest.is_empty() || rest.starts_with(char::is_whitespace))).then(|| &authorization[..end])
}

fn is_basic(authorization: &str) -> bool {
	authorization.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("basic ")) || {
		// `^Basic +`: one or more spaces after the scheme.
		authorization.len() > 5 && authorization[..5].eq_ignore_ascii_case("basic") && authorization[5..].starts_with(' ')
	}
}

/// `extractClientCredentials`: how the request authenticates its client:
/// an assertion (an extension's, or `private_key_jwt` bound to
/// `expected_audience`), HTTP Basic, the body's secret, or a public
/// `client_id`.
pub async fn extract_client_credentials(ctx: &mut Ctx, provider: &OAuthProvider, expected_audience: Option<&str>) -> Result<Option<Credentials>> {
	let mut body = ctx.body.as_object().cloned().unwrap_or_default();
	normalize_client_authentication(ctx, &mut body)?;
	let authorization = request_authorization(ctx);
	let text = |key: &str| body.get(key).and_then(Value::as_str).map(String::from);
	let (assertion, assertion_type) = (text("client_assertion"), text("client_assertion_type"));
	if assertion.is_some() || assertion_type.is_some() {
		let (Some(assertion), Some(assertion_type)) = (assertion, assertion_type) else {
			return Err(oauth_error("BAD_REQUEST", "invalid_client", "client_assertion and client_assertion_type must both be provided"));
		};
		let client_id = text("client_id");
		if let Some((method, extension)) = crate::extensions::client_authentication_extension(provider, &assertion_type) {
			let input = crate::extensions::ClientAuthenticationInput {
				assertion: &assertion,
				assertion_type: &assertion_type,
				client_id: client_id.as_deref(),
				expected_audience,
			};
			let result = extension.authenticate_client(&method, ctx, input).await?;
			return Ok(Some(Credentials { client_id: result.client_id, method, proof: Proof::Assertion { confirmation: result.confirmation } }));
		}
		let check = crate::client_assertion::AssertionCheck { expected_audience, ..Default::default() };
		let verified =
			crate::client_assertion::verify_client_assertion(ctx, provider, &assertion, &assertion_type, client_id.as_deref(), check).await?;
		return Ok(Some(Credentials {
			client_id: verified.client_id,
			method: "private_key_jwt".into(),
			proof: Proof::Assertion { confirmation: None },
		}));
	}
	if let Some(authorization) = authorization.as_deref().filter(|a| !a.is_empty() && !is_basic(a)) {
		let Some(scheme) = authorization_scheme(authorization) else {
			return Err(invalid_authentication_request("Invalid authorization header format"));
		};
		return Err(invalid_client("unsupported authorization scheme", None, Some(scheme)));
	}
	if let Some(authorization) = authorization.as_deref().filter(|a| is_basic(a)) {
		return match better_auth::oauth2::decode_basic_credentials(authorization) {
			Ok((client_id, secret)) => Ok(Some(Credentials { client_id, method: "client_secret_basic".into(), proof: Proof::Secret(secret) })),
			Err(_) => {
				let mut e = ApiError::new(
					"UNAUTHORIZED",
					Some(json!({ "error_description": "invalid authorization header format", "error": "invalid_client" })),
				);
				e.headers = challenge_headers("Basic");
				Err(e.into())
			}
		};
	}
	match (text("client_id"), text("client_secret")) {
		(Some(client_id), Some(secret)) => Ok(Some(Credentials { client_id, method: "client_secret_post".into(), proof: Proof::Secret(secret) })),
		(Some(client_id), None) => Ok(Some(Credentials { client_id, method: "none".into(), proof: Proof::Public })),
		_ => Ok(None),
	}
}

/// `clientAllowsGrant`: a client without grants has `authorization_code`,
/// which also allows `refresh_token`.
pub fn client_allows_grant(client: &Record, grant_type: &str) -> bool {
	let registered = str_list(client.get("grantTypes"));
	let allowed = if registered.is_empty() { vec!["authorization_code".to_string()] } else { registered };
	(grant_type == "refresh_token" && allowed.iter().any(|g| g == "authorization_code")) || allowed.iter().any(|g| g == grant_type)
}

/// `validateClientScopes`: every scope is one the client may request.
pub fn validate_client_scopes(client: &Record, scopes: Option<&[String]>) -> Result<()> {
	let (Some(scopes), Some(Value::Array(allowed))) = (scopes, client.get("scopes")) else { return Ok(()) };
	for scope in scopes {
		if !allowed.iter().any(|a| a.as_str() == Some(scope)) {
			return Err(oauth_error("BAD_REQUEST", "invalid_scope", format!("client does not allow scope {scope}")));
		}
	}
	Ok(())
}

/// What [`validate_client_credentials`] checks besides the client.
#[derive(Debug, Clone, Default)]
pub struct ClientCheck<'a> {
	pub secret: Option<&'a str>,
	pub scopes: Option<&'a [String]>,
	/// An assertion already proved control of the client.
	pub pre_verified: bool,
	/// The grant the client must be registered for.
	pub grant_type: Option<&'a str>,
	/// The method the request used, which must be the client's.
	pub method: Option<&'a str>,
}

/// `validateClientCredentials`: the client, enabled, authenticated as it
/// registered, and allowed `scopes` and `grant_type`.
pub async fn validate_client_credentials(ctx: &mut Ctx, provider: &OAuthProvider, client_id: &str, check: ClientCheck<'_>) -> Result<Record> {
	let method = check.method;
	let Some(client) = get_client(ctx, provider, client_id).await? else {
		return Err(invalid_client("client not found", method, None));
	};
	if client.get("disabled").is_some_and(better_auth::db::schema::truthy) {
		return Err(invalid_client("client is disabled", method, None));
	}
	let registered = client.get("tokenEndpointAuthMethod").and_then(Value::as_str).filter(|m| !m.is_empty());
	let registered_or_default = registered.unwrap_or("client_secret_basic");
	if let Some(method) = method.filter(|m| *m != registered_or_default) {
		return Err(invalid_client(format!("client registered for {registered_or_default} cannot use {method}"), Some(method), None));
	}
	let assertion_method = registered == Some("private_key_jwt") || crate::extensions::is_extension_auth_method(provider, registered);
	if assertion_method && !check.pre_verified {
		return Err(oauth_error(
			"BAD_REQUEST",
			"invalid_client",
			format!("client registered for {} must use client_assertion", registered.unwrap_or_default()),
		));
	}
	if !check.pre_verified {
		let secret = check.secret.filter(|s| !s.is_empty());
		if registered != Some("none") && secret.is_none() {
			return Err(invalid_client("client secret must be provided", method, None));
		}
		let stored = client.get("clientSecret").and_then(Value::as_str).filter(|s| !s.is_empty());
		if secret.is_some() && stored.is_none() {
			return Err(invalid_client("public client, client secret should not be received", method, None));
		}
		if let (Some(secret), Some(stored)) = (secret, stored)
			&& !verify_stored_client_secret(ctx, provider, stored, Some(secret)).await?
		{
			return Err(invalid_client("invalid client_secret", method, None));
		}
	}
	validate_client_scopes(&client, check.scopes)?;
	if let Some(grant) = check.grant_type.filter(|g| !client_allows_grant(&client, g)) {
		return Err(oauth_error("BAD_REQUEST", "unauthorized_client", format!("client is not authorized to use grant type {grant}")));
	}
	Ok(client)
}

/// Strings of a list column (or a JSON array).
pub fn str_list(value: Option<&Value>) -> Vec<String> {
	match value {
		Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(String::from).collect(),
		_ => vec![],
	}
}

/// `parsePrompt`: the prompt values the provider knows.
pub fn parse_prompt(prompt: &str) -> Vec<&'static str> {
	let mut out = vec![];
	for p in prompt.split(' ').map(str::trim) {
		if let Some(known) = ["login", "consent", "create", "select_account", "none"].into_iter().find(|k| *k == p)
			&& !out.contains(&known)
		{
			out.push(known);
		}
	}
	out
}

/// `resolveSubjectIdentifier`: the user's `sub` for `client`, pairwise
/// (HMAC of the redirect host and the user) when the client asks for it
/// and the server has a secret.
pub fn resolve_subject_identifier(user_id: &str, client: &Record, provider: &OAuthProvider) -> Result<String> {
	let pairwise = client.get("subjectType").and_then(Value::as_str) == Some("pairwise");
	match provider.options().pairwise_secret.as_deref().filter(|_| pairwise) {
		Some(secret) => {
			let uri = str_list(client.get("redirectUris")).into_iter().next();
			let sector = uri
				.and_then(|u| url::Url::parse(&u).ok())
				.map(|u| host_of(&u))
				.ok_or_else(|| Error::config("Client has no redirect URIs for sector identifier"))?;
			Ok(make_signature(&format!("{sector}.{user_id}"), secret))
		}
		None => Ok(user_id.to_string()),
	}
}

/// `getConsentReferenceId`: `postLogin.consentReferenceId`, empty as none.
pub async fn consent_reference_id(provider: &OAuthProvider, session: &better_auth::db::SessionWithUser, scopes: &[String]) -> Result<Option<String>> {
	let Some(post_login) = &provider.options().post_login else { return Ok(None) };
	let mut arg = session_args(session);
	arg.insert("scopes".into(), json!(scopes));
	let out = post_login.consent_reference_id.call(vec![Value::Object(arg)]).await?;
	Ok(Some(better_auth::js::string(&out)).filter(|s| better_auth::db::schema::truthy(&out) && !s.is_empty()))
}

/// `findConsent`: the consent stored for exactly this reference; without
/// one, a consent stored without a reference.
pub async fn find_consent(ctx: &Ctx, client_id: &str, user_id: &str, reference_id: Option<&str>) -> Result<Option<Record>> {
	let db = ctx.scope().adapter();
	let by = |reference: Value| [Where::eq("clientId", client_id), Where::eq("userId", user_id), Where::eq("referenceId", reference)];
	if let Some(reference) = reference_id {
		return db.find_one(CONSENT, &by(json!(reference)), None).await;
	}
	match db.find_one(CONSENT, &by(Value::Null), None).await? {
		Some(found) => Ok(Some(found)),
		None => db.find_one(CONSENT, &by(json!("")), None).await,
	}
}

/// `isSessionFreshForSignedQuery`: whether the session began after the
/// query was signed, so the login it asked for happened.
pub fn is_session_fresh_for_signed_query(session_created_at: Option<&Value>, signed_at_ms: Option<i64>) -> bool {
	let (Some(signed), Some(created)) = (signed_at_ms, session_created_at.and_then(better_auth::time::to_ms)) else { return false };
	created >= signed
}

/// `isPKCERequired`: why PKCE is required for `client` and this request.
pub fn pkce_requirement(client: &Record, scopes: &[String], nonce: Option<&str>) -> Option<&'static str> {
	if client.get("tokenEndpointAuthMethod").and_then(Value::as_str) == Some("none") {
		return Some("pkce is required for public clients");
	}
	let oidc_nonce = scopes.iter().any(|s| s == "openid") && nonce.is_some_and(|n| !n.is_empty());
	if scopes.iter().any(|s| s == "offline_access") && !oidc_nonce {
		return Some("pkce or OIDC nonce is required when requesting offline_access scope");
	}
	if client.get("requirePKCE").and_then(Value::as_bool).unwrap_or(true) {
		return Some("pkce is required for this client");
	}
	None
}

/// `findActiveSessionId`: the session, while it has not expired.
pub async fn find_active_session_id(ctx: &Ctx, session_id: Option<&str>) -> Result<Option<String>> {
	let Some(id) = session_id.filter(|s| !s.is_empty()) else { return Ok(None) };
	let session = ctx.scope().adapter().find_one("session", &[Where::eq("id", id)], None).await?;
	let active = session.and_then(|s| s.get("expiresAt").and_then(better_auth::time::to_ms)).is_some_and(|at| at >= better_auth::runtime::now_ms());
	Ok(active.then(|| id.to_string()))
}

/// `isSessionBoundRefreshToken`: a grant without `offline_access` ends
/// with the session it was issued in (OIDC Back-Channel Logout §2.7).
pub fn is_session_bound_refresh_token(refresh_token: &Record, scopes: &[String]) -> bool {
	let bound = ["sessionId", "authorizationCodeId"].iter().any(|k| refresh_token.get(*k).is_some_and(better_auth::db::schema::truthy));
	!scopes.iter().any(|s| s == "offline_access") && bound
}

/// `resolveRefreshTokenSession`: the refresh token's session while active,
/// and whether the token ended with it.
pub async fn resolve_refresh_token_session(ctx: &Ctx, refresh_token: &Record) -> Result<(Option<String>, bool)> {
	let session_id = find_active_session_id(ctx, refresh_token.get("sessionId").and_then(Value::as_str)).await?;
	let ended = session_id.is_none() && is_session_bound_refresh_token(refresh_token, &str_list(refresh_token.get("scopes")));
	Ok((session_id, ended))
}

/// `toResourceList`: a `resource` parameter as a non-empty list.
pub fn to_resource_list(value: Option<&Value>) -> Option<Vec<String>> {
	match value? {
		Value::String(s) => Some(vec![s.clone()]),
		Value::Array(a) if !a.is_empty() => Some(a.iter().map(better_auth::js::string).collect()),
		_ => None,
	}
}

/// `toAudienceClaim`: one audience as a string, several as a list.
pub fn to_audience_claim(audience: &[String]) -> Option<Value> {
	match audience {
		[] => None,
		[one] => Some(json!(one)),
		many => Some(json!(many)),
	}
}

/// Seconds since the epoch, now.
pub fn now_seconds() -> i64 {
	better_auth::runtime::now_ms().div_euclid(1000)
}

/// The keys this server signs with, as the JWT plugin publishes them: from
/// `jwks.remoteUrl` when it publishes there, else read in process
/// (`getJwksSource`), so verifying needs no request to its own `/jwks`.
///
/// Read in process, the keys are cached for this server (its adapter is its
/// key store), unless a custom `adapter.getJwks` answers per request.
pub async fn own_jwks(ctx: &Ctx, token: &str) -> Result<Value> {
	use better_auth::oauth2::jwks::JwksSource;
	let config = jwt::config(&ctx.auth).ok_or_else(|| Error::config("jwt_config"))?;
	let provider = crate::provider(&ctx.auth)?;
	let source = match &config.options.jwks.remote_url {
		Some(remote) => JwksSource::Url(remote.clone()),
		None => {
			let (auth, scope, keys_config) = (ctx.auth.clone(), ctx.scope().clone(), config.clone());
			let fetch = better_auth::Callback::new(move |_| {
				let (auth, scope, config) = (auth.clone(), scope.clone(), keys_config.clone());
				better_auth::runtime::boxed(async move { jwt::public_jwks(&jwt::Keys { auth: &auth, scope: &scope, config: &config }).await })
			});
			let cache_key = config.options.get_jwks.is_none().then(|| provider.own_jwks_cache_key().clone());
			JwksSource::Function { fetch, cache_key }
		}
	};
	Ok((*provider.jwks_client(&ctx.auth).get_jwks(token, &source).await?).clone())
}

/// `jose`'s error classes, by name: what the server's own verification
/// raises, and what a host's callback built on `jose` throws.
const JOSE_ERRORS: [&str; 15] = [
	"JOSEError",
	"JOSEAlgNotAllowed",
	"JOSENotSupported",
	"JWEDecryptionFailed",
	"JWEInvalid",
	"JWSInvalid",
	"JWTInvalid",
	"JWKInvalid",
	"JWKSInvalid",
	"JWKSNoMatchingKey",
	"JWKSMultipleMatchingKeys",
	"JWKSTimeout",
	"JWSSignatureVerificationFailed",
	"JWTClaimValidationFailed",
	"JWTExpired",
];

/// `isInvalidJwtError`: a `jose` error of the token itself (malformed, bad
/// signature, unknown key, failed claims), as opposed to a key set that
/// could not be had or read.
pub fn is_invalid_jwt_error(e: &Error) -> bool {
	let Error::Internal { name, .. } = e else { return false };
	JOSE_ERRORS.contains(&name.as_str()) && !matches!(name.as_str(), "JWKSTimeout" | "JWKSInvalid" | "JWKSMultipleMatchingKeys")
}
