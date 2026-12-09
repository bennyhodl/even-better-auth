//! The token endpoint, `token.ts` upstream: the authorization code,
//! refresh token (rotated, with reuse detection) and client credentials
//! grants, the extensions' grants, and the one issuance they all share:
//! JWT or opaque access tokens, refresh tokens, ID tokens, resource
//! policy and sender constraint (DPoP).

use better_auth::api::{Ctx, Reply};
use better_auth::db::{Operator, Record, Where};
use better_auth::oauth2::dpop::{self, AuthReplayStore, DpopError, ProofCheck, ReplayStore};
use better_auth::plugins::jwt::{self, KeyOverrides, Keys, SignRequest};
use better_auth::{ApiError, Error, Result};
use serde_json::{Map, Value, json};
use sha2::Digest;

use crate::OAuthProvider;
use crate::claims::{AccessTokenClaimsInput, pick_claims, resolve_access_token_claims, strip_reserved_id_token_claims};
use crate::claims_request;
use crate::extensions::{ClaimInput, ClaimTarget, collect_extension_claims, grant_extension, supported_grant_types};
use crate::metadata::LEVEL_0_ACR;
use crate::oauth_client::client_credentials::is_user_delegated_scope;
use crate::resources::{ResourcePolicy, repeated_form_resources, resolve_resource_policy};
use crate::schema::{ACCESS_TOKEN, REFRESH_TOKEN};
use crate::standard_claims::{STANDARD_CLAIMS, supported_claims};
use crate::utils::{
	ClientCheck, Credentials, TokenKind, auth_endpoint_url, client_allows_grant, decrypt_stored_client_secret, extract_client_credentials,
	get_client, is_invalid_jwt_error, is_session_bound_refresh_token, iso_at, jwt_options, now_seconds, oauth_error, parse_client_metadata,
	pkce_requirement, resolve_refresh_token_session, resolve_subject_identifier, store_token, str_list, to_resource_list,
	validate_client_credentials, validate_client_scopes,
};

const JWT_ACCESS_TOKEN_TYPE: &str = "at+jwt";

/// `confirmationTokenType`: a DPoP key binding (`jkt`) makes a `DPoP`
/// token; any other binding (mTLS) stays `Bearer`.
pub fn confirmation_token_type(confirmation: Option<&Value>) -> &'static str {
	if dpop::confirmation_jkt(confirmation).is_some() { "DPoP" } else { "Bearer" }
}

fn invalid_grant(description: &str) -> Error {
	oauth_error("BAD_REQUEST", "invalid_grant", description)
}

fn invalid_request(description: &str) -> Error {
	oauth_error("BAD_REQUEST", "invalid_request", description)
}

/// `POST /oauth2/token`.
pub async fn token_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	// RFC 8707 §2 lets `resource` repeat; the form parser keeps the last.
	if let Some(repeated) = repeated_form_resources(ctx).filter(|r| r.len() > 1)
		&& let Some(body) = ctx.body.as_object_mut()
	{
		body.insert("resource".into(), json!(repeated));
	}
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let grant_type = ctx.body_str("grant_type").unwrap_or_default().to_string();
	if !supported_grant_types(provider).contains(&grant_type) {
		return Err(oauth_error("BAD_REQUEST", "unsupported_grant_type", format!("unsupported grant_type {grant_type}")));
	}
	let response = match grant_type.as_str() {
		"authorization_code" => authorization_code_grant(ctx, provider).await?,
		"client_credentials" => client_credentials_grant(ctx, provider).await?,
		"refresh_token" => refresh_token_grant(ctx, provider).await?,
		other => match grant_extension(provider, other) {
			Some(extension) => extension.grant(other, ctx).await?,
			None => return Err(oauth_error("BAD_REQUEST", "unsupported_grant_type", format!("unsupported grant_type {other}"))),
		},
	};
	ctx.json(response)
}

/// What a client asks [`ProviderApi::authenticate_client`] to check:
/// `OAuthClientAuthenticationRequest`.
#[derive(Debug, Clone)]
pub struct AuthenticationRequest {
	pub scopes: Option<Vec<String>>,
	/// `false` for a public grant that needs only `client_id`.
	pub require_credentials: bool,
}

impl Default for AuthenticationRequest {
	fn default() -> Self {
		AuthenticationRequest { scopes: None, require_credentials: true }
	}
}

/// `OAuthAuthenticatedClient`.
#[derive(Debug, Clone)]
pub struct AuthenticatedClient {
	pub client_id: String,
	pub client: Record,
	pub method: Option<String>,
	/// A sender constraint the authentication proved, to pass on to
	/// issuance.
	pub confirmation: Option<Value>,
}

/// `OAuthTokenIssueParams`.
#[derive(Debug, Clone, Default)]
pub struct IssueParams {
	pub client: Record,
	pub scopes: Vec<String>,
	pub user: Option<Record>,
	pub reference_id: Option<String>,
	pub session_id: Option<String>,
	pub nonce: Option<String>,
	/// The refresh token being rotated.
	pub refresh_token: Option<Record>,
	/// When the user authenticated, ms.
	pub auth_time: Option<i64>,
	pub verification_value: Option<Value>,
	pub resources: Option<Vec<String>>,
	/// Every resource the grant authorized, which refresh tokens keep.
	pub original_resources: Option<Vec<String>>,
	pub requested_user_info_claims: Option<Vec<String>>,
	/// JWT access token claims for this issuance only.
	pub access_token_claims: Option<Map<String, Value>>,
	pub id_token_claims: Option<Map<String, Value>>,
	/// Fields for the token response.
	pub token_response: Option<Map<String, Value>>,
	/// A sender constraint to bind the tokens to (`cnf`).
	pub confirmation: Option<Value>,
	pub authorization_code_id: Option<String>,
}

/// `OAuthProviderApi`: the provider's capabilities, bound to a request and
/// a grant: what an extension's grant handler, or a companion plugin's
/// endpoint, issues tokens through (`getOAuthProviderApi`).
pub struct ProviderApi<'a> {
	ctx: &'a mut Ctx,
	grant_type: Option<String>,
}

impl<'a> ProviderApi<'a> {
	/// The capabilities for `ctx`. Without a grant type, tokens cannot be
	/// issued.
	pub fn new(ctx: &'a mut Ctx, grant_type: Option<&str>) -> Self {
		ProviderApi { ctx, grant_type: grant_type.map(String::from) }
	}

	/// `getClient`, through the extensions' client discovery.
	pub async fn get_client(&mut self, client_id: &str) -> Result<Option<Record>> {
		let auth = self.ctx.auth.clone();
		get_client(self.ctx, crate::provider(&auth)?, client_id).await
	}

	/// `authenticateClient`: the calling client, authenticated by its secret
	/// or an assertion bound to the endpoint serving the request.
	pub async fn authenticate_client(&mut self, request: AuthenticationRequest) -> Result<AuthenticatedClient> {
		let auth = self.ctx.auth.clone();
		let provider = crate::provider(&auth)?;
		let audience = auth_endpoint_url(&auth, &self.ctx.path);
		let credentials = extract_client_credentials(self.ctx, provider, Some(&audience)).await?;
		let Some(credentials) = credentials else {
			return Err(invalid_request("Missing required client_id"));
		};
		if request.require_credentials && credentials.secret().is_none() && !credentials.pre_verified() {
			return Err(oauth_error("BAD_REQUEST", "invalid_client", "Missing required client credentials"));
		}
		let check = ClientCheck {
			secret: credentials.secret(),
			scopes: request.scopes.as_deref(),
			pre_verified: credentials.pre_verified(),
			grant_type: self.grant_type.as_deref(),
			method: Some(&credentials.method),
		};
		let client = validate_client_credentials(self.ctx, provider, &credentials.client_id, check).await?;
		Ok(AuthenticatedClient {
			client_id: credentials.client_id.clone(),
			client,
			method: Some(credentials.method.clone()),
			confirmation: credentials.confirmation(),
		})
	}

	/// `issueTokens`: the token set for this grant. Authorizing the scopes,
	/// user and resources is the caller's.
	pub async fn issue_tokens(&mut self, params: IssueParams) -> Result<Value> {
		let Some(grant_type) = self.grant_type.clone() else {
			return Err(ApiError::new(
				"INTERNAL_SERVER_ERROR",
				Some(json!({
					"error_description": "issueTokens requires a grant type; pass it to getOAuthProviderApi(ctx, opts, grantType).",
					"error": "server_error",
				})),
			)
			.into());
		};
		let auth = self.ctx.auth.clone();
		create_user_tokens(self.ctx, crate::provider(&auth)?, &grant_type, params).await
	}

	/// `hashToken`: the value a token is stored by.
	pub async fn hash_token(&self, token: &str, kind: TokenKind) -> Result<String> {
		store_token(crate::provider(&self.ctx.auth)?, token, kind).await
	}

	/// `validateAccessToken`: the token's introspection payload, which may be
	/// inactive.
	pub async fn validate_access_token(&mut self, token: &str, client_id: Option<&str>) -> Result<Map<String, Value>> {
		let auth = self.ctx.auth.clone();
		crate::introspect::validate_access_token(self.ctx, crate::provider(&auth)?, token, client_id).await.map(|v| v.payload)
	}

	/// `requireActiveAccessToken`: the payload of an active token, else the
	/// bearer challenge.
	pub async fn require_active_access_token(&mut self, token: &str, client_id: Option<&str>) -> Result<Map<String, Value>> {
		let auth = self.ctx.auth.clone();
		crate::introspect::require_active_access_token(self.ctx, crate::provider(&auth)?, token, client_id).await.map(|v| v.payload)
	}
}

/// The provider's capabilities as a host's grant handler receives them:
/// functions lent to it while the handler runs, each on its own copy of
/// the request.
pub fn lend_provider_api(ctx: &Ctx, grant_type: &str) -> (Value, Vec<better_auth::callback::Lent>) {
	use better_auth::callback::{Callback, Lent};
	use better_auth::runtime::boxed;
	let base = std::sync::Arc::new(ctx.fork());
	let grant = grant_type.to_string();
	let lend = |method: &'static str| {
		let (base, grant) = (base.clone(), grant.clone());
		Lent::new(Callback::new(move |args| {
			let (mut ctx, grant) = (base.fork(), grant.clone());
			boxed(async move { call_provider_api(&mut ctx, &grant, method, args).await })
		}))
	};
	let methods = ["getClient", "authenticateClient", "issueTokens", "hashToken", "validateAccessToken", "requireActiveAccessToken"];
	let lent: Vec<Lent> = methods.iter().map(|m| lend(m)).collect();
	let api: Map<String, Value> = methods.iter().zip(&lent).map(|(m, l)| (m.to_string(), l.handle())).collect();
	(Value::Object(api), lent)
}

async fn call_provider_api(ctx: &mut Ctx, grant_type: &str, method: &str, args: Vec<Value>) -> Result<Value> {
	let arg = args.into_iter().next().unwrap_or(Value::Null);
	let text = |v: &Value| v.as_str().map(String::from).unwrap_or_default();
	let mut api = ProviderApi::new(ctx, Some(grant_type));
	match method {
		"getClient" => Ok(api.get_client(&text(&arg)).await?.map(Value::Object).unwrap_or(Value::Null)),
		"authenticateClient" => {
			let request = AuthenticationRequest {
				scopes: arg.get("scopes").and_then(Value::as_array).map(|a| a.iter().map(better_auth::js::string).collect()),
				require_credentials: arg.get("requireCredentials") != Some(&Value::Bool(false)),
			};
			let authenticated = api.authenticate_client(request).await?;
			Ok(json!({
				"clientId": authenticated.client_id,
				"client": authenticated.client,
				"method": authenticated.method,
				"confirmation": authenticated.confirmation,
			}))
		}
		"issueTokens" => api.issue_tokens(issue_params_from_json(&arg)).await,
		"hashToken" => {
			let kind = match arg.as_str() {
				Some("refresh_token") => TokenKind::RefreshToken,
				Some("authorization_code") => TokenKind::AuthorizationCode,
				_ => TokenKind::AccessToken,
			};
			Ok(json!(api.hash_token(&text(&arg), kind).await?))
		}
		"validateAccessToken" => Ok(Value::Object(api.validate_access_token(&text(&arg), None).await?)),
		_ => Ok(Value::Object(api.require_active_access_token(&text(&arg), None).await?)),
	}
}

/// `OAuthTokenIssueParams` as a host passes them.
fn issue_params_from_json(v: &Value) -> IssueParams {
	let text = |k: &str| v.get(k).and_then(Value::as_str).map(String::from);
	let list = |k: &str| v.get(k).and_then(Value::as_array).map(|a| a.iter().map(better_auth::js::string).collect::<Vec<_>>());
	let object = |k: &str| v.get(k).and_then(Value::as_object).cloned();
	IssueParams {
		client: object("client").unwrap_or_default(),
		scopes: list("scopes").unwrap_or_default(),
		user: object("user"),
		reference_id: text("referenceId"),
		session_id: text("sessionId"),
		nonce: text("nonce"),
		refresh_token: object("refreshToken"),
		auth_time: v.get("authTime").and_then(better_auth::time::to_ms),
		verification_value: v.get("verificationValue").filter(|x| !x.is_null()).cloned(),
		resources: list("resources"),
		original_resources: list("originalResources"),
		requested_user_info_claims: list("requestedUserInfoClaims"),
		access_token_claims: object("accessTokenClaims"),
		id_token_claims: object("idTokenClaims"),
		token_response: object("tokenResponse"),
		confirmation: v.get("confirmation").filter(|x| x.is_object()).cloned(),
		authorization_code_id: None,
	}
}

/// The JWT plugin's configuration, when the provider signs with it.
fn jwt_config(ctx: &Ctx) -> Result<&jwt::Config> {
	jwt::config(&ctx.auth).ok_or_else(|| Error::config("jwt_config"))
}

/// The issuer tokens carry: the JWT plugin's, else the base URL.
fn token_issuer(ctx: &Ctx, provider: &OAuthProvider) -> String {
	let configured = if provider.options().disable_jwt_plugin { None } else { jwt_options(&ctx.auth).ok().and_then(|j| j.jwt.issuer.clone()) };
	configured.unwrap_or_else(|| ctx.auth.base_url.clone())
}

/// What a JWT access token is signed with and carries besides its own
/// claims.
struct JwtAccessToken<'a> {
	audience: Value,
	scopes: &'a [String],
	iat: i64,
	exp: i64,
	sid: Option<&'a str>,
	signing_algorithm: Option<String>,
	signing_key_id: Option<String>,
	claims: Map<String, Value>,
	confirmation: Option<&'a Value>,
}

/// `createJwtAccessToken` (RFC 9068): the enriched claims, then the
/// server's own, which always win.
async fn create_jwt_access_token(
	ctx: &Ctx,
	provider: &OAuthProvider,
	user: Option<&Record>,
	client: &Record,
	t: JwtAccessToken<'_>,
) -> Result<String> {
	let config = jwt_config(ctx)?;
	let client_id = client.get("clientId").cloned().unwrap_or(Value::Null);
	// For client credentials the client is the subject (RFC 9068 §2.2).
	let subject = user.and_then(|u| u.get("id").cloned()).unwrap_or_else(|| client_id.clone());
	let mut payload = t.claims;
	payload.insert("sub".into(), subject);
	payload.insert("aud".into(), t.audience);
	payload.insert("client_id".into(), client_id.clone());
	payload.insert("azp".into(), client_id);
	payload.insert("scope".into(), json!(t.scopes.join(" ")));
	if let Some(sid) = t.sid {
		payload.insert("sid".into(), json!(sid));
	} else {
		better_auth::db::take(&mut payload, "sid");
	}
	payload.insert("iss".into(), json!(token_issuer(ctx, provider)));
	payload.insert("iat".into(), json!(t.iat));
	payload.insert("exp".into(), json!(t.exp));
	payload.insert("jti".into(), json!(better_auth::id::generate_id(32)));
	if let Some(cnf) = t.confirmation {
		payload.insert("cnf".into(), cnf.clone());
	}
	let mut header = Map::new();
	header.insert("typ".into(), json!(JWT_ACCESS_TOKEN_TYPE));
	let request = SignRequest {
		payload,
		header,
		key: None,
		overrides: KeyOverrides { signing_key_id: t.signing_key_id, signing_algorithm: t.signing_algorithm },
	};
	jwt::sign_jwt(&Keys::new(ctx, config), request).await
}

/// `computeOidcHash` (OIDC Core §3.1.3.6): the left half of the token's
/// hash under the signature's hash, base64url.
fn oidc_hash(token: &str, signing_alg: &str) -> String {
	let digest: Vec<u8> = if signing_alg == "EdDSA" || signing_alg.ends_with("512") {
		sha2::Sha512::digest(token.as_bytes()).to_vec()
	} else if signing_alg.ends_with("384") {
		sha2::Sha384::digest(token.as_bytes()).to_vec()
	} else {
		sha2::Sha256::digest(token.as_bytes()).to_vec()
	};
	better_auth::crypto::b64url_encode(&digest[..digest.len() / 2])
}

/// What an ID token is issued for.
struct IdToken<'a> {
	user: &'a Record,
	client: &'a Record,
	scopes: &'a [String],
	nonce: Option<&'a str>,
	session_id: Option<&'a str>,
	auth_time: Option<i64>,
	access_token: Option<&'a str>,
	extra_claims: Map<String, Value>,
}

/// `createIdToken`: signed with the JWT plugin's keys, or with the client
/// secret (HS256) when the plugin is off; a client without a secret gets
/// none then, having nothing to verify it with.
async fn create_id_token(ctx: &mut Ctx, provider: &OAuthProvider, t: IdToken<'_>) -> Result<Option<String>> {
	let options = provider.options();
	let iat = now_seconds();
	let exp = iat + options.id_token_expires_in.unwrap_or(36000);
	let user_id = t.user.get("id").map(better_auth::js::string).unwrap_or_default();
	let sub = resolve_subject_identifier(&user_id, t.client, provider)?;
	let custom = match &options.custom_id_token_claims {
		Some(f) => {
			let metadata = parse_client_metadata(t.client.get("metadata"))?;
			f.call(vec![json!({ "user": t.user, "scopes": t.scopes, "metadata": metadata })]).await?.as_object().cloned()
		}
		None => None,
	};
	let custom = strip_reserved_id_token_claims(custom);
	let key = if options.disable_jwt_plugin || jwt_config(ctx)?.options.sign.is_some() {
		None
	} else {
		let config = jwt_config(ctx)?;
		jwt::resolve_signing_key(&Keys::new(ctx, config), &KeyOverrides::default()).await?
	};
	let signing_alg = if options.disable_jwt_plugin {
		"HS256".to_string()
	} else {
		key.as_ref()
			.map(|k| k.alg.clone())
			.or_else(|| jwt_config(ctx).ok()?.options.jwks.key_pair_config.as_ref().map(|c| c.alg.clone()))
			.unwrap_or_default()
	};
	let at_hash = t.access_token.map(|token| oidc_hash(token, &signing_alg));
	let emits_sid = t.client.get("enableEndSession").is_some_and(better_auth::db::schema::truthy)
		|| t.client.get("backchannelLogoutUri").is_some_and(better_auth::db::schema::truthy);
	let mut payload = Map::new();
	if let Some(auth_time) = t.auth_time {
		payload.insert("auth_time".into(), json!(auth_time.div_euclid(1000)));
	}
	payload.insert("acr".into(), json!(LEVEL_0_ACR));
	payload.extend(custom);
	let mut put = |key: &str, value: Option<Value>| match value {
		Some(v) => {
			payload.insert(key.into(), v);
		}
		None => {
			better_auth::db::take(&mut payload, key);
		}
	};
	put("at_hash", at_hash.map(Value::String));
	put("iss", Some(json!(token_issuer(ctx, provider))));
	put("sub", Some(json!(sub)));
	put("aud", t.client.get("clientId").cloned());
	put("nonce", t.nonce.map(|n| json!(n)));
	put("iat", Some(json!(iat)));
	put("exp", Some(json!(exp)));
	put("sid", t.session_id.filter(|_| emits_sid).map(|s| json!(s)));
	// Extension and grant claims add keys the provider does not own.
	let mut owned = payload.clone();
	for name in ["auth_time", "at_hash", "nonce", "sid"].into_iter().chain(STANDARD_CLAIMS.iter().map(|(n, _)| *n)) {
		owned.entry(name.to_string()).or_insert(Value::Null);
	}
	payload.extend(pick_claims(&strip_reserved_id_token_claims(Some(t.extra_claims)), Some(&owned)));

	if options.disable_jwt_plugin {
		let Some(stored) = t.client.get("clientSecret").and_then(Value::as_str).filter(|s| !s.is_empty()) else { return Ok(None) };
		let secret = decrypt_stored_client_secret(ctx, provider, stored).await?;
		let key = json!({ "kty": "oct", "k": better_auth::crypto::b64url_encode(secret.as_bytes()) });
		return better_auth::jose::sign_compact(Map::new(), &Value::Object(payload), "HS256", &key).map(Some);
	}
	let config = jwt_config(ctx)?;
	let custom_signer = config.options.sign.is_some();
	let token = jwt::sign_jwt(&Keys::new(ctx, config), SignRequest { payload, key, ..Default::default() }).await?;
	// A custom signer must sign with the algorithm `at_hash` was computed
	// for (OIDC Core §3.1.3.6).
	if custom_signer && t.access_token.is_some() {
		let alg = better_auth::jose::decode_header(&token).and_then(|h| h.get("alg").and_then(Value::as_str).map(String::from)).unwrap_or_default();
		if alg != signing_alg {
			return Err(ApiError::new(
				"INTERNAL_SERVER_ERROR",
				Some(json!({
					"error_description": format!("ID token signed with \"{alg}\" but at_hash was computed for \"{signing_alg}\". Ensure jwt.sign uses the algorithm declared in keyPairConfig.alg."),
					"error": "server_error",
				})),
			)
			.into());
		}
	}
	Ok(Some(token))
}

/// `encodeRefreshToken`: the prefix, and `formatRefreshToken.encrypt`.
async fn encode_refresh_token(provider: &OAuthProvider, token: &str, session_id: Option<&str>) -> Result<String> {
	let options = provider.options();
	let encoded = match &options.format_refresh_token {
		Some(format) => better_auth::js::string(&format.encrypt.call(vec![json!(token), json!(session_id)]).await?),
		None => token.to_string(),
	};
	Ok(format!("{}{encoded}", options.prefix.refresh_token.clone().unwrap_or_default()))
}

/// `decodeRefreshToken`: the stored token a presented refresh token names.
async fn decode_refresh_token(provider: &OAuthProvider, token: &str) -> Result<String> {
	let options = provider.options();
	let mut token = token.to_string();
	if let Some(prefix) = options.prefix.refresh_token.as_deref().filter(|p| !p.is_empty()) {
		let Some(rest) = token.strip_prefix(prefix) else {
			return Err(oauth_error("BAD_REQUEST", "invalid_token", "refresh token not found"));
		};
		token = rest.to_string();
	}
	match &options.format_refresh_token {
		Some(format) => {
			let decoded = format.decrypt.call(vec![json!(token)]).await?;
			Ok(decoded.get("token").map(better_auth::js::string).unwrap_or_default())
		}
		None => Ok(token),
	}
}

/// `decodeRefreshTokenForLookup`: introspection and revocation try every
/// token type, so a value the decoder rejects as malformed is just not a
/// refresh token; any other failure stays a server error.
pub async fn decode_refresh_token_for_lookup(provider: &OAuthProvider, token: &str) -> Result<String> {
	match decode_refresh_token(provider, token).await {
		Err(e) if is_invalid_jwt_error(&e) => Err(oauth_error("BAD_REQUEST", "invalid_token", "refresh token not found")),
		other => other,
	}
}

async fn refresh_token_exists(ctx: &Ctx, refresh_id: &str) -> Result<bool> {
	Ok(ctx.scope().adapter().find_one(REFRESH_TOKEN, &[Where::eq("id", refresh_id)], None).await?.is_some())
}

fn grant_revoked_during_issuance() -> Error {
	invalid_grant("grant revoked during token issuance")
}

/// What an opaque access token is stored with.
struct OpaqueAccessToken<'a> {
	scopes: &'a [String],
	iat: i64,
	exp: i64,
	sid: Option<&'a str>,
	resources: Option<&'a [String]>,
	reference_id: Option<&'a str>,
	authorization_code_id: Option<&'a str>,
	refresh_id: Option<&'a str>,
	confirmation: Option<&'a Value>,
	requested_user_info_claims: &'a [String],
}

/// `createOpaqueAccessToken`: a random token, stored hashed. A refresh
/// token revoked while this one was stored (reuse detection, a replayed
/// code) takes it along.
async fn create_opaque_access_token(
	ctx: &Ctx,
	provider: &OAuthProvider,
	user: Option<&Record>,
	client: &Record,
	t: OpaqueAccessToken<'_>,
) -> Result<String> {
	let options = provider.options();
	let token = match &options.generate_opaque_access_token {
		Some(generate) => better_auth::js::string(&generate.call(vec![]).await?),
		None => better_auth::id::random_string(32, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
	};
	let stored = store_token(provider, &token, TokenKind::AccessToken).await?;
	let mut row = Map::new();
	let mut put = |k: &str, v: Option<Value>| {
		if let Some(v) = v {
			row.insert(k.into(), v);
		}
	};
	put("token", Some(json!(stored)));
	put("clientId", client.get("clientId").cloned());
	put("sessionId", t.sid.map(|s| json!(s)));
	put("userId", user.and_then(|u| u.get("id").cloned()));
	put("referenceId", t.reference_id.map(|r| json!(r)));
	put("authorizationCodeId", t.authorization_code_id.map(|r| json!(r)));
	put("resources", t.resources.map(|r| json!(r)));
	put("refreshId", t.refresh_id.map(|r| json!(r)));
	put("confirmation", t.confirmation.cloned());
	put("requestedUserInfoClaims", (!t.requested_user_info_claims.is_empty()).then(|| json!(t.requested_user_info_claims)));
	put("scopes", Some(json!(t.scopes)));
	put("createdAt", Some(json!(iso_at(t.iat))));
	put("expiresAt", Some(json!(iso_at(t.exp))));
	let db = ctx.scope().adapter().clone();
	let created = match db.create(ACCESS_TOKEN, row, false).await {
		Ok(created) => created,
		Err(e) => {
			if let Some(refresh_id) = t.refresh_id
				&& !refresh_token_exists(ctx, refresh_id).await?
			{
				ctx.auth.logger.warn("access token not stored: its refresh token was revoked during issuance");
				return Err(grant_revoked_during_issuance());
			}
			return Err(e);
		}
	};
	// Adapters without the `refreshId` foreign key take the insert after the
	// revocation; the revocation deletes linked tokens again afterwards, so
	// one it missed sees the refresh token gone here.
	if let Some(refresh_id) = t.refresh_id
		&& !refresh_token_exists(ctx, refresh_id).await?
	{
		if let Some(id) = created.get("id") {
			db.delete(ACCESS_TOKEN, &[Where::eq("id", id.clone())]).await?;
		}
		return Err(grant_revoked_during_issuance());
	}
	Ok(format!("{}{token}", options.prefix.opaque_access_token.clone().unwrap_or_default()))
}

/// `invalidateRefreshFamily`: every refresh token of the client and user,
/// and the access tokens issued with them (RFC 9700 §4.14).
pub async fn invalidate_refresh_family(ctx: &Ctx, client_id: &str, user_id: &str) -> Result<()> {
	let db = ctx.scope().adapter().clone();
	let linked = || [Where::eq("clientId", client_id), Where::eq("userId", user_id), Where::op("refreshId", Operator::Ne, Value::Null)];
	db.delete_many(ACCESS_TOKEN, &linked()).await?;
	db.delete_many(REFRESH_TOKEN, &[Where::eq("clientId", client_id), Where::eq("userId", user_id)]).await?;
	// An issuance in flight may have stored an access token in between.
	db.delete_many(ACCESS_TOKEN, &linked()).await?;
	Ok(())
}

/// The tokens a code issued, revoked when the code is presented again
/// (RFC 6749 §4.1.2). A failure is logged: the code is refused anyway.
async fn revoke_tokens_issued_for_code(ctx: &Ctx, authorization_code_id: &str) {
	let db = ctx.scope().adapter().clone();
	for model in [ACCESS_TOKEN, REFRESH_TOKEN, ACCESS_TOKEN] {
		if let Err(e) = db.delete_many(model, &[Where::eq("authorizationCodeId", authorization_code_id)]).await {
			ctx.auth.logger.error_with("authorization code replay cleanup failed", e);
		}
	}
}

/// What a refresh token is stored with.
struct RefreshToken<'a> {
	user: &'a Record,
	reference_id: Option<&'a str>,
	authorization_code_id: Option<&'a str>,
	scopes: &'a [String],
	iat: i64,
	exp: i64,
	sid: Option<&'a str>,
	/// The token it replaces.
	rotates: Option<&'a Record>,
	auth_time: Option<i64>,
	resources: Option<&'a [String]>,
	confirmation: Option<&'a Value>,
	requested_user_info_claims: &'a [String],
}

/// `createRefreshToken`: a new refresh token. Rotating one is a
/// compare-and-swap on the old row, so of two concurrent rotations one
/// fails with `invalid_grant`.
async fn create_refresh_token(ctx: &Ctx, provider: &OAuthProvider, client: &Record, t: RefreshToken<'_>) -> Result<(String, String)> {
	let options = provider.options();
	let token = match &options.generate_refresh_token {
		Some(generate) => better_auth::js::string(&generate.call(vec![]).await?),
		None => better_auth::id::random_string(32, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
	};
	// A rotated token stays bound to its parent's session, so deleting it
	// still revokes the token; only the `sid` claim drops.
	let session_id = t.rotates.and_then(|r| r.get("sessionId").and_then(Value::as_str).map(String::from)).or(t.sid.map(String::from));
	let stored = store_token(provider, &token, TokenKind::RefreshToken).await?;
	let mut row = Map::new();
	let mut put = |k: &str, v: Option<Value>| {
		if let Some(v) = v {
			row.insert(k.into(), v);
		}
	};
	put("token", Some(json!(stored)));
	put("clientId", client.get("clientId").cloned());
	put("sessionId", session_id.as_ref().map(|s| json!(s)));
	put("userId", t.user.get("id").cloned());
	put("referenceId", t.reference_id.map(|r| json!(r)));
	put("authorizationCodeId", t.authorization_code_id.map(|r| json!(r)));
	put("authTime", t.auth_time.map(|ms| json!(better_auth::time::iso(better_auth::runtime::from_ms(ms)))));
	put("confirmation", t.confirmation.cloned());
	put("requestedUserInfoClaims", (!t.requested_user_info_claims.is_empty()).then(|| json!(t.requested_user_info_claims)));
	put("scopes", Some(json!(t.scopes)));
	put("resources", t.resources.map(|r| json!(r)));
	put("createdAt", Some(json!(iso_at(t.iat))));
	put("expiresAt", Some(json!(iso_at(t.exp))));
	let db = ctx.scope().adapter().clone();
	if let Some(parent) = t.rotates.and_then(|r| r.get("id")).filter(|id| better_auth::db::schema::truthy(id)) {
		let rotated_at = iso_at(t.iat);
		let mut set = Map::new();
		set.insert("revoked".into(), json!(rotated_at));
		set.insert("rotatedAt".into(), json!(rotated_at));
		let reuse_interval = options.refresh_token_reuse_interval.unwrap_or(0);
		if reuse_interval > 0 {
			set.insert("rotationReplayExpiresAt".into(), json!(iso_at(t.iat + reuse_interval)));
		}
		let won = db.increment_one(REFRESH_TOKEN, &[Where::eq("id", parent.clone()), Where::eq("revoked", Value::Null)], Map::new(), set).await?;
		if won.is_none() {
			return Err(invalid_grant("invalid refresh token"));
		}
	}
	let created = db.create(REFRESH_TOKEN, row, false).await?;
	let id = created.get("id").map(better_auth::js::string).unwrap_or_default();
	Ok((id, encode_refresh_token(provider, &token, session_id.as_deref()).await?))
}

/// `resolveResourceGrantIssuance`: the resource policy, and the lifetimes
/// it leaves the tokens.
struct GrantIssuance {
	policy: ResourcePolicy,
	access_token_expires_at: i64,
	refresh_token_expires_at: i64,
	refresh_resources: Option<Vec<String>>,
}

/// What an issuance's resource policy and lifetimes are resolved for.
struct GrantRequest<'a> {
	client_id: &'a str,
	scopes: &'a [String],
	resources: Option<&'a [String]>,
	original_resources: Option<&'a [String]>,
	refresh_token: Option<&'a Record>,
	iat: i64,
	/// When the scopes' own lifetimes end, seconds.
	scope_expires_at: i64,
}

async fn resolve_grant_issuance(ctx: &Ctx, provider: &OAuthProvider, request: GrantRequest<'_>) -> Result<GrantIssuance> {
	let GrantRequest { client_id, scopes, resources, original_resources, refresh_token, iat, scope_expires_at } = request;
	let resource = resources.map(|r| json!(r));
	let policy = resolve_resource_policy(ctx, provider, resource.as_ref(), client_id, scopes).await?;
	let resource_expires_at = policy.access_token_ttl.map_or(scope_expires_at, |ttl| iat + ttl);
	let default_refresh_ttl = provider.options().refresh_token_expires_in.unwrap_or(2_592_000);
	let refresh_ttl = policy.refresh_token_ttl.map_or(default_refresh_ttl, |ttl| ttl.min(default_refresh_ttl));
	let stored_resources = refresh_token.and_then(|r| r.get("resources")).filter(|r| r.is_array()).map(|r| str_list(Some(r)));
	Ok(GrantIssuance {
		access_token_expires_at: scope_expires_at.min(resource_expires_at),
		refresh_token_expires_at: iat + refresh_ttl,
		refresh_resources: stored_resources.or(original_resources.map(<[String]>::to_vec)).or(resources.map(<[String]>::to_vec)),
		policy,
	})
}

fn invalid_dpop_proof(description: impl Into<String>) -> Error {
	oauth_error("BAD_REQUEST", "invalid_dpop_proof", description)
}

/// `getEndpointUrl`: the endpoint's public URL, as clients name it in a
/// DPoP proof's `htu`: the base URL's origin and path, and the request's
/// own path below it.
pub fn endpoint_url(ctx: &Ctx, path: &str) -> String {
	let base = auth_endpoint_url(&ctx.auth, "");
	let Some(request) = ctx.request.as_ref().filter(|_| !base.is_empty()) else { return format!("{base}{path}") };
	let base_path = url::Url::parse(&base).map(|u| u.path().trim_end_matches('/').to_string()).unwrap_or_default();
	let request_path = url::Url::parse(&request.url).map(|u| u.path().to_string()).unwrap_or_default();
	let endpoint_path =
		request_path.strip_prefix(&base_path).filter(|rest| rest.starts_with('/')).map(String::from).unwrap_or_else(|| path.to_string());
	format!("{base}{endpoint_path}")
}

/// Whether the client asked for DPoP-bound tokens.
fn client_requires_dpop(client: &Record) -> Result<bool> {
	let metadata = parse_client_metadata(client.get("metadata"))?.unwrap_or_default();
	Ok(client.get("dpopBoundAccessTokens") == Some(&Value::Bool(true)) || metadata.get("dpop_bound_access_tokens") == Some(&Value::Bool(true)))
}

/// A DPoP proof the request carried, checked: its key thumbprint and the
/// replay record to keep.
struct CheckedProof {
	confirmation: Option<Value>,
	replay: Option<(String, i64)>,
}

/// `resolveDpopTokenBinding`: the request's DPoP proof, required when the
/// client, a resource, the code (`dpop_jkt`) or the refresh token asks
/// for a binding. With `record`, the proof's `jti` is recorded now.
async fn check_dpop_binding(
	ctx: &Ctx,
	provider: &OAuthProvider,
	client: &Record,
	required_by_resource: bool,
	verification_value: Option<&Value>,
	refresh_token: Option<&Record>,
	record: bool,
) -> Result<CheckedProof> {
	let code_jkt = verification_value.and_then(|v| v.get("query")).and_then(|q| q.get("dpop_jkt")).and_then(Value::as_str).map(String::from);
	let refresh_jkt = dpop::confirmation_jkt(refresh_token.and_then(|r| r.get("confirmation")));
	let expected = refresh_jkt.clone().or(code_jkt.clone());
	let proof = ctx.header("dpop").filter(|p| !p.is_empty()).map(String::from);
	let required = client_requires_dpop(client)? || required_by_resource || code_jkt.is_some() || refresh_jkt.is_some();
	let Some(proof) = proof else {
		if required {
			return Err(invalid_dpop_proof("DPoP proof header is required"));
		}
		return Ok(CheckedProof { confirmation: None, replay: None });
	};
	let options = provider.options();
	let algorithms = options.dpop.as_ref().and_then(|d| d.signing_algorithms.clone());
	let url = endpoint_url(ctx, &ctx.path);
	let store = AuthReplayStore { auth: &ctx.auth, scope: ctx.scope() };
	let verified = dpop::verify_proof(ProofCheck {
		proof_jwt: &proof,
		method: "POST",
		url: &url,
		expected_jkt: expected.as_deref(),
		proof_max_age: options.dpop.as_ref().and_then(|d| d.proof_max_age_seconds),
		signing_algorithms: algorithms.as_deref(),
		replay_store: if record { Some(&store as &dyn ReplayStore) } else { None },
		..Default::default()
	})
	.await;
	match verified {
		Ok(proof) => Ok(CheckedProof { confirmation: Some(json!({ "jkt": proof.jkt })), replay: Some((proof.replay_key, proof.expires_at)) }),
		Err(DpopError::Server(e)) => Err(e),
		Err(e) => Err(invalid_dpop_proof(e.message())),
	}
}

/// `checkDpopProofBeforeConsume`: the proof, checked before a one-time
/// code is spent so a bad proof leaves it for a retry. Its `jti` is
/// recorded only once the code is claimed, with [`record_replay`], so the
/// loser of a concurrent redemption sees a spent code rather than a
/// replayed proof.
pub async fn check_dpop_before_consume(
	ctx: &Ctx,
	provider: &OAuthProvider,
	client: &Record,
	policy: &ResourcePolicy,
	verification_value: Option<&Value>,
) -> Result<(Option<Value>, Option<(String, i64)>)> {
	let checked = check_dpop_binding(ctx, provider, client, policy.dpop_bound_access_tokens_required, verification_value, None, false).await?;
	Ok((checked.confirmation, checked.replay))
}

/// Records a checked proof's `jti`, refusing one already used.
pub async fn record_replay(ctx: &Ctx, replay: Option<(String, i64)>) -> Result<()> {
	let Some((key, expires_at)) = replay else { return Ok(()) };
	let store = AuthReplayStore { auth: &ctx.auth, scope: ctx.scope() };
	if !store.reserve(&key, expires_at, better_auth::runtime::now_ms()).await? {
		return Err(invalid_dpop_proof("DPoP proof jti has already been used"));
	}
	Ok(())
}

/// What a rotation answered, kept for a retry within
/// `refreshTokenReuseInterval`: the request it answered and the response.
fn replay_request(effective_scopes: &[String], requested_resources: Option<&[String]>, confirmation: Option<&Value>) -> Value {
	let normalize = |values: &[String]| {
		let mut v = values.to_vec();
		v.sort();
		v.dedup();
		v
	};
	let mut request = json!({ "effectiveScopes": normalize(effective_scopes) });
	if let Some(resources) = requested_resources {
		request["requestedResources"] = json!(normalize(resources));
	}
	if let Some(cnf) = confirmation {
		request["confirmation"] = cnf.clone();
	}
	request
}

fn same_replay_request(left: &Value, right: &Value) -> bool {
	let key = |cnf: Option<&Value>| {
		let cnf = cnf?;
		match cnf.get("jkt").and_then(Value::as_str) {
			Some(jkt) => Some(format!("jkt:{jkt}")),
			None => cnf.get("x5t#S256").and_then(Value::as_str).map(|x| format!("x5t#S256:{x}")),
		}
	};
	left.get("effectiveScopes") == right.get("effectiveScopes")
		&& left.get("requestedResources") == right.get("requestedResources")
		&& key(left.get("confirmation")) == key(right.get("confirmation"))
}

fn within_reuse_interval(refresh_token: &Record) -> bool {
	refresh_token.get("rotatedAt").is_some_and(better_auth::db::schema::truthy)
		&& refresh_token.get("rotationReplayExpiresAt").and_then(better_auth::time::to_ms).is_some_and(|at| at >= better_auth::runtime::now_ms())
}

/// A well-formed stored replay: `isRefreshTokenRotationReplay`.
fn is_rotation_replay(replay: &Value) -> bool {
	let strings = |v: Option<&Value>| v.and_then(Value::as_array).is_some_and(|a| a.iter().all(Value::is_string));
	let Some(request) = replay.get("request") else { return false };
	let Some(response) = replay.get("response") else { return false };
	strings(request.get("effectiveScopes"))
		&& request.get("requestedResources").is_none_or(|r| strings(Some(r)))
		&& response.get("access_token").is_some_and(Value::is_string)
		&& response.get("expires_in").is_some_and(Value::is_number)
		&& response.get("expires_at").is_some_and(Value::is_number)
		&& matches!(response.get("token_type").and_then(Value::as_str), Some("Bearer" | "DPoP"))
		&& response.get("scope").is_some_and(Value::is_string)
}

/// `createUserTokens`: issues the token set for a grant.
pub async fn create_user_tokens(ctx: &mut Ctx, provider: &OAuthProvider, grant_type: &str, params: IssueParams) -> Result<Value> {
	let options = provider.options();
	let client = &params.client;
	let client_id = client.get("clientId").map(better_auth::js::string).unwrap_or_default();
	let user = params.user.as_ref();
	let iat = now_seconds();
	let base_expiry =
		if user.is_some() { options.access_token_expires_in.unwrap_or(3600) } else { options.m2m_access_token_expires_in.unwrap_or(3600) };
	let default_exp = iat + base_expiry;
	let mut scope_exp = default_exp;
	for scope in &params.scopes {
		if let Some(expiration) = options.scope_expirations.get(scope) {
			scope_exp = scope_exp.min(jwt::to_exp_jwt(expiration, iat)?);
		}
	}
	let request = GrantRequest {
		client_id: &client_id,
		scopes: &params.scopes,
		resources: params.resources.as_deref(),
		original_resources: params.original_resources.as_deref(),
		refresh_token: params.refresh_token.as_ref(),
		iat,
		scope_expires_at: scope_exp,
	};
	let issuance = resolve_grant_issuance(ctx, provider, request).await?;
	let audience = issuance.policy.audience_claim();
	let effective_scopes = issuance.policy.effective_scopes.clone();
	let exp = issuance.access_token_expires_at;
	let existing = params.refresh_token.as_ref();
	// A refresh token only for a client that may refresh: `offline_access`
	// alone must not hand one to a machine client.
	let issues_refresh = user.is_some()
		&& client_allows_grant(client, "refresh_token")
		&& (existing.is_some_and(|r| str_list(r.get("scopes")).iter().any(|s| s == "offline_access"))
			|| params.scopes.iter().any(|s| s == "offline_access"));
	// A refresh that drops `offline_access` asks for a session-bound grant,
	// which cannot start once the session ended.
	if issues_refresh
		&& let Some(existing) = existing
		&& params.session_id.is_none()
		&& is_session_bound_refresh_token(existing, &effective_scopes)
	{
		return Err(invalid_grant("invalid refresh token"));
	}
	let is_jwt = audience.is_some() && !options.disable_jwt_plugin;
	let issues_id_token = user.is_some() && effective_scopes.iter().any(|s| s == "openid");
	let metadata = parse_client_metadata(client.get("metadata"))?;
	let id_token_claims = if issues_id_token {
		let input = ClaimInput {
			user,
			client,
			scopes: &effective_scopes,
			grant_type: Some(grant_type),
			reference_id: params.reference_id.as_deref(),
			session_id: params.session_id.as_deref(),
			resources: params.resources.as_deref(),
			metadata: metadata.as_ref(),
		};
		let mut claims = collect_extension_claims(ctx, provider, ClaimTarget::IdToken(&input)).await?;
		claims.extend(params.id_token_claims.clone().unwrap_or_default());
		claims
	} else {
		Map::new()
	};
	// Custom fields first: nothing is written yet if they fail.
	let custom_fields = match &options.custom_token_response_fields {
		Some(f) => f
			.call(vec![json!({
				"grantType": grant_type,
				"user": user,
				"scopes": effective_scopes,
				"metadata": metadata,
				"verificationValue": params.verification_value,
			})])
			.await?
			.as_object()
			.cloned()
			.unwrap_or_default(),
		None => Map::new(),
	};
	// A binding the caller proved (an extension's client authentication)
	// wins; a DPoP proof on the request is the fallback.
	let confirmation = match &params.confirmation {
		Some(cnf) => Some(cnf.clone()),
		None => {
			let required = issuance.policy.dpop_bound_access_tokens_required;
			check_dpop_binding(ctx, provider, client, required, params.verification_value.as_ref(), existing, true).await?.confirmation
		}
	};
	let requested_user_info_claims =
		params.requested_user_info_claims.clone().or_else(|| existing.map(|r| str_list(r.get("requestedUserInfoClaims")))).unwrap_or_default();
	let mut refresh_spec = user.filter(|_| issues_refresh).map(|user| RefreshToken {
		user,
		reference_id: params.reference_id.as_deref(),
		authorization_code_id: params.authorization_code_id.as_deref(),
		scopes: &effective_scopes,
		iat,
		exp: issuance.refresh_token_expires_at,
		sid: params.session_id.as_deref(),
		rotates: existing,
		auth_time: params.auth_time,
		resources: issuance.refresh_resources.as_deref(),
		confirmation: confirmation.as_ref(),
		requested_user_info_claims: &requested_user_info_claims,
	});
	// An opaque access token names its refresh token, so that one first.
	let mut refresh_token = match refresh_spec.take_if(|_| !is_jwt) {
		Some(spec) => Some(create_refresh_token(ctx, provider, client, spec).await?),
		None => None,
	};
	let access_token = if is_jwt {
		let input = AccessTokenClaimsInput {
			user,
			client,
			scopes: &effective_scopes,
			resources: params.resources.as_deref(),
			reference_id: params.reference_id.as_deref(),
			metadata: metadata.as_ref(),
			grant_type: Some(grant_type),
			session_id: params.session_id.as_deref(),
			per_request: params.access_token_claims.as_ref(),
			resource_claims: &issuance.policy.raw_custom_claims,
		};
		let claims = resolve_access_token_claims(ctx, provider, input).await?;
		let jwt = JwtAccessToken {
			audience: audience.clone().unwrap_or(Value::Null),
			scopes: &effective_scopes,
			iat,
			exp,
			sid: params.session_id.as_deref(),
			signing_algorithm: issuance.policy.signing_algorithm.clone(),
			signing_key_id: issuance.policy.signing_key_id.clone(),
			claims,
			confirmation: confirmation.as_ref(),
		};
		create_jwt_access_token(ctx, provider, user, client, jwt).await?
	} else {
		let opaque = OpaqueAccessToken {
			scopes: &effective_scopes,
			iat,
			exp,
			sid: params.session_id.as_deref(),
			resources: params.resources.as_deref(),
			reference_id: params.reference_id.as_deref(),
			authorization_code_id: params.authorization_code_id.as_deref(),
			refresh_id: refresh_token.as_ref().map(|(id, _)| id.as_str()),
			confirmation: confirmation.as_ref(),
			requested_user_info_claims: &requested_user_info_claims,
		};
		create_opaque_access_token(ctx, provider, user, client, opaque).await?
	};
	if let Some(spec) = refresh_spec.take() {
		refresh_token = Some(create_refresh_token(ctx, provider, client, spec).await?);
	}
	let id_token = match user.filter(|_| issues_id_token) {
		Some(user) => {
			let id = IdToken {
				user,
				client,
				scopes: &effective_scopes,
				nonce: params.nonce.as_deref(),
				session_id: params.session_id.as_deref(),
				auth_time: params.auth_time,
				access_token: Some(&access_token),
				extra_claims: id_token_claims,
			};
			create_id_token(ctx, provider, id).await?
		}
		None => None,
	};
	let mut response = custom_fields;
	response.extend(params.token_response.clone().unwrap_or_default());
	response.insert("access_token".into(), json!(access_token));
	response.insert("expires_in".into(), json!(exp - iat));
	response.insert("expires_at".into(), json!(exp));
	response.insert("token_type".into(), json!(confirmation_token_type(confirmation.as_ref())));
	match &refresh_token {
		Some((_, token)) => response.insert("refresh_token".into(), json!(token)),
		None => better_auth::db::take(&mut response, "refresh_token"),
	};
	response.insert("scope".into(), json!(effective_scopes.join(" ")));
	match &id_token {
		Some(token) => response.insert("id_token".into(), json!(token)),
		None => better_auth::db::take(&mut response, "id_token"),
	};
	if let (Some(existing), Some(_)) = (existing, &refresh_token)
		&& options.refresh_token_reuse_interval.unwrap_or(0) > 0
	{
		let replay = json!({
			"request": replay_request(&effective_scopes, params.resources.as_deref(), confirmation.as_ref()),
			"response": response,
		});
		let stored = better_auth::crypto::symmetric_encrypt(ctx.auth.symmetric_key(), &replay.to_string());
		let written = match (stored, existing.get("id")) {
			(Ok(stored), Some(id)) => {
				let mut update = Map::new();
				update.insert("rotationReplayResponse".into(), json!(stored));
				ctx.scope().adapter().update(REFRESH_TOKEN, &[Where::eq("id", id.clone())], update).await.map(|_| ())
			}
			(Err(e), _) => Err(e),
			(Ok(_), None) => Ok(()),
		};
		if let Err(e) = written {
			ctx.auth.logger.error_with("failed to store refresh token rotation replay", e);
		}
	}
	Ok(Value::Object(response))
}

/// `rejectAuthorizationCode`: an unknown, expired or spent code; one
/// presented again revokes what it issued.
async fn reject_authorization_code(ctx: &Ctx, authorization_code_id: &str) -> Error {
	revoke_tokens_issued_for_code(ctx, authorization_code_id).await;
	invalid_grant("invalid code")
}

/// The request's client credentials, as the grants read them.
async fn grant_credentials(ctx: &mut Ctx, provider: &OAuthProvider) -> Result<Option<Credentials>> {
	let audience = auth_endpoint_url(&ctx.auth, "/oauth2/token");
	extract_client_credentials(ctx, provider, Some(&audience)).await
}

/// `verificationValueSchema`: a stored code's value, well formed.
fn is_verification_value(value: &Value) -> bool {
	let text = |v: Option<&Value>| v.is_some_and(Value::is_string);
	let optional_text = |v: Option<&Value>| v.is_none_or(Value::is_string);
	let Some(query) = value.get("query").and_then(Value::as_object) else { return false };
	value.get("type").and_then(Value::as_str) == Some("authorization_code")
		&& text(value.get("sessionId"))
		&& text(value.get("userId"))
		&& optional_text(value.get("referenceId"))
		&& value.get("authTime").is_none_or(Value::is_number)
		&& value.get("resource").is_none_or(|r| r.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
		&& query.get("client_id").and_then(Value::as_str).is_some_and(|c| !c.is_empty())
		&& ["scope", "state", "nonce", "code_challenge", "redirect_uri"].iter().all(|k| optional_text(query.get(*k)))
		&& query.get("code_challenge_method").is_none_or(|m| m.as_str() == Some("S256"))
		&& claims_request::is_valid(query.get("claims"))
}

/// `handleAuthorizationCodeGrant` (RFC 6749 §4.1.3, PKCE).
async fn authorization_code_grant(ctx: &mut Ctx, provider: &OAuthProvider) -> Result<Value> {
	let credentials = grant_credentials(ctx, provider).await?;
	let body = ctx.body.clone();
	let text = |k: &str| body.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
	let (code, verifier, redirect_uri) = (text("code"), text("code_verifier"), body.get("redirect_uri").and_then(Value::as_str).map(String::from));
	let resources = to_resource_list(body.get("resource"));
	let Some(credentials) = credentials else { return Err(invalid_request("client_id is required")) };
	let Some(code) = code else { return Err(invalid_request("code is required")) };
	let with_secret = credentials.secret().is_some();
	let with_pkce = verifier.is_some();
	if !with_secret && !with_pkce && !credentials.pre_verified() {
		return Err(invalid_request("Either code_verifier or client_secret is required"));
	}
	// An unknown or unauthenticated client is `invalid_client`, before the
	// code is looked up or spent (RFC 6749 §5.2).
	let check = ClientCheck {
		secret: credentials.secret(),
		pre_verified: credentials.pre_verified(),
		grant_type: Some("authorization_code"),
		method: Some(&credentials.method),
		..Default::default()
	};
	let client = validate_client_credentials(ctx, provider, &credentials.client_id, check).await?;

	let code_id = store_token(provider, &code, TokenKind::AuthorizationCode).await?;
	let scope = ctx.scope().clone();
	let verification = ctx.internal().find_verification_value(&scope, &code_id).await?;
	let expired = |v: &Record| v.get("expiresAt").and_then(better_auth::time::to_ms).is_none_or(|at| at < better_auth::runtime::now_ms());
	let Some(verification) = verification.filter(|v| !expired(v)) else {
		return Err(reject_authorization_code(ctx, &code_id).await);
	};
	let raw = verification.get("value").and_then(Value::as_str).unwrap_or_default();
	let malformed = || invalid_grant("malformed verification value");
	let value: Value = serde_json::from_str(raw).map_err(|_| malformed())?;
	if !is_verification_value(&value) {
		return Err(malformed());
	}
	let query = value["query"].as_object().cloned().unwrap_or_default();
	if query.get("client_id").and_then(Value::as_str) != Some(credentials.client_id.as_str()) {
		return Err(invalid_grant("invalid client_id"));
	}
	// RFC 6749 §4.1.3: a code minted with a redirect URI is redeemed with the
	// same one, and one minted without is redeemed without.
	match query.get("redirect_uri").and_then(Value::as_str).filter(|u| !u.is_empty()) {
		Some(bound) => match redirect_uri.as_deref().filter(|u| !u.is_empty()) {
			None => return Err(invalid_request("redirect_uri is required")),
			Some(given) if given != bound => return Err(invalid_grant("redirect_uri mismatch")),
			Some(_) => {}
		},
		None if redirect_uri.as_deref().is_some_and(|u| !u.is_empty()) => return Err(invalid_grant("redirect_uri mismatch")),
		None => {}
	}
	let stored_resources = to_resource_list(value.get("resource")).or_else(|| to_resource_list(query.get("resource")));
	if let (Some(requested), Some(authorized)) = (&resources, &stored_resources)
		&& requested.iter().any(|r| !authorized.contains(r))
	{
		return Err(oauth_error("BAD_REQUEST", "invalid_target", "requested resource not authorized"));
	}
	let effective_resources = resources.clone().or(stored_resources.clone());
	let Some(scope_text) = query.get("scope").and_then(Value::as_str) else {
		return Err(ApiError::new(
			"INTERNAL_SERVER_ERROR",
			Some(json!({ "error_description": "verification scope unset", "error": "invalid_scope" })),
		)
		.into());
	};
	let scopes: Vec<String> = scope_text.split(' ').map(String::from).collect();
	validate_client_scopes(&client, Some(&scopes))?;
	let nonce = query.get("nonce").and_then(Value::as_str);
	if pkce_requirement(&client, &scopes, nonce).is_some() {
		if !with_pkce {
			return Err(invalid_request("PKCE is required for this client"));
		}
	} else if !(with_pkce || with_secret || credentials.pre_verified()) {
		return Err(invalid_request("Either PKCE (code_verifier) or client authentication (client_secret or client_assertion) is required"));
	}
	let challenge = query.get("code_challenge").and_then(Value::as_str).filter(|c| !c.is_empty());
	if challenge.is_some() || with_pkce {
		let Some(challenge) = challenge else {
			return Err(invalid_request("code_verifier provided but PKCE was not used in authorization"));
		};
		let Some(verifier) = verifier.as_deref() else {
			return Err(invalid_request("code_verifier required because PKCE was used in authorization"));
		};
		let computed =
			(query.get("code_challenge_method").and_then(Value::as_str) == Some("S256")).then(|| better_auth::oauth2::code_challenge(verifier));
		if computed.as_deref() != Some(challenge) {
			return Err(invalid_grant("code verification failed"));
		}
	}
	let invalid_user = || oauth_error("BAD_REQUEST", "invalid_user", "missing user, user may have been deleted");
	let user_id = value.get("userId").and_then(Value::as_str).filter(|u| !u.is_empty()).ok_or_else(invalid_user)?;
	let user = ctx.internal().find_user_by_id(&scope, user_id).await?.ok_or_else(invalid_user)?;
	let session_id = value.get("sessionId").and_then(Value::as_str).unwrap_or_default();
	let session = ctx.scope().adapter().find_one("session", &[Where::eq("id", session_id)], None).await?;
	let active =
		session.as_ref().and_then(|s| s.get("expiresAt").and_then(better_auth::time::to_ms)).is_some_and(|at| at >= better_auth::runtime::now_ms());
	let Some(session) = session.filter(|_| active) else {
		return Err(invalid_request("session no longer exists"));
	};
	let auth_time =
		value.get("authTime").and_then(Value::as_f64).map(|t| t as i64).or_else(|| session.get("createdAt").and_then(better_auth::time::to_ms));
	let supported = supported_claims(provider.options());
	let requested_user_info_claims = claims_request::requested_user_info_claims(query.get("claims"), Some(&supported));
	let policy =
		resolve_resource_policy(ctx, provider, effective_resources.as_ref().map(|r| json!(r)).as_ref(), &credentials.client_id, &scopes).await?;
	let (confirmation, replay) = check_dpop_before_consume(ctx, provider, &client, &policy, Some(&value)).await?;
	// RFC 6749 §4.1.2: spent once, after every check passed; of concurrent
	// redemptions only the one that consumed this very row issues.
	let consumed = ctx.internal().consume_verification_value(&scope, &code_id).await?;
	if consumed.as_ref().and_then(|c| c.get("id")) != verification.get("id") || consumed.is_none() {
		return Err(reject_authorization_code(ctx, &code_id).await);
	}
	record_replay(ctx, replay).await?;
	let params = IssueParams {
		client,
		scopes,
		user: Some(user),
		reference_id: value.get("referenceId").and_then(Value::as_str).map(String::from),
		session_id: session.get("id").map(better_auth::js::string),
		nonce: nonce.map(String::from),
		auth_time,
		verification_value: Some(value.clone()),
		authorization_code_id: Some(code_id),
		requested_user_info_claims: Some(requested_user_info_claims),
		resources: effective_resources,
		original_resources: stored_resources,
		confirmation,
		..Default::default()
	};
	create_user_tokens(ctx, provider, "authorization_code", params).await
}

/// `handleClientCredentialsGrant` (RFC 6749 §4.4): machine access within
/// the client's server-owned scope ceiling, never a user's scopes.
async fn client_credentials_grant(ctx: &mut Ctx, provider: &OAuthProvider) -> Result<Value> {
	let credentials = grant_credentials(ctx, provider).await?;
	let scope = ctx.body_str("scope").map(String::from);
	let resources = to_resource_list(ctx.body.get("resource"));
	let Some(credentials) = credentials else { return Err(invalid_request("Missing required client_id")) };
	let check = ClientCheck {
		secret: credentials.secret(),
		pre_verified: credentials.pre_verified(),
		grant_type: Some("client_credentials"),
		method: Some(&credentials.method),
		..Default::default()
	};
	let client = validate_client_credentials(ctx, provider, &credentials.client_id, check).await?;
	if client.get("tokenEndpointAuthMethod").and_then(Value::as_str) == Some("none") {
		return Err(oauth_error("BAD_REQUEST", "unauthorized_client", "public clients cannot use the client_credentials grant"));
	}
	let ceiling = str_list(client.get("clientCredentialsScopes"));
	if ceiling.is_empty() {
		return Err(oauth_error("BAD_REQUEST", "unauthorized_client", "client has no authorized client_credentials scopes"));
	}
	let scopes = match scope {
		Some(scope) => {
			let requested: Vec<String> = scope.split(' ').map(String::from).collect();
			let invalid: Vec<&str> = requested.iter().filter(|s| !ceiling.contains(s) || is_user_delegated_scope(s)).map(String::as_str).collect();
			if !invalid.is_empty() {
				return Err(oauth_error("BAD_REQUEST", "invalid_scope", format!("The following scopes are invalid: {}", invalid.join(", "))));
			}
			requested
		}
		None => ceiling,
	};
	let params = IssueParams { client, scopes, resources, ..Default::default() };
	create_user_tokens(ctx, provider, "client_credentials", params).await
}

/// `handleRefreshTokenGrant`: the same or fewer scopes than the grant, a
/// rotated refresh token, and reuse of a rotated one ends the family.
async fn refresh_token_grant(ctx: &mut Ctx, provider: &OAuthProvider) -> Result<Value> {
	let credentials = grant_credentials(ctx, provider).await?;
	let presented = ctx.body_str("refresh_token").filter(|s| !s.is_empty()).map(String::from);
	let scope = ctx.body_str("scope").map(String::from);
	let resources = to_resource_list(ctx.body.get("resource"));
	let Some(credentials) = credentials else { return Err(invalid_request("Missing required client_id")) };
	let Some(presented) = presented else { return Err(invalid_request("Missing a required refresh_token for refresh_token grant")) };
	let check = ClientCheck {
		secret: credentials.secret(),
		pre_verified: credentials.pre_verified(),
		grant_type: Some("refresh_token"),
		method: Some(&credentials.method),
		..Default::default()
	};
	let client = validate_client_credentials(ctx, provider, &credentials.client_id, check).await?;
	let decoded = decode_refresh_token(provider, &presented).await?;
	let stored = store_token(provider, &decoded, TokenKind::RefreshToken).await?;
	let refresh_token = ctx.scope().adapter().find_one(REFRESH_TOKEN, &[Where::eq("token", stored)], None).await?;
	let Some(refresh_token) = refresh_token else { return Err(invalid_grant("session not found")) };
	if refresh_token.get("clientId").and_then(Value::as_str) != Some(credentials.client_id.as_str()) {
		return Err(invalid_grant("invalid refresh token"));
	}
	if refresh_token.get("expiresAt").and_then(better_auth::time::to_ms).is_none_or(|at| at < better_auth::runtime::now_ms()) {
		return Err(invalid_grant("invalid refresh token"));
	}
	let stored_resources = refresh_token.get("resources").filter(|r| r.is_array()).map(|r| str_list(Some(r)));
	if let (Some(requested), Some(authorized)) = (&resources, &stored_resources)
		&& !requested.iter().all(|r| authorized.contains(r))
	{
		return Err(oauth_error("BAD_REQUEST", "invalid_target", "requested resource invalid"));
	}
	let granted = str_list(refresh_token.get("scopes"));
	let requested: Option<Vec<String>> = scope.map(|s| s.split(' ').map(String::from).collect());
	if let Some(requested) = &requested
		&& let Some(missing) = requested.iter().find(|s| !granted.contains(s))
	{
		return Err(oauth_error("BAD_REQUEST", "invalid_scope", format!("unable to issue scope {missing}")));
	}
	let scopes = requested.unwrap_or(granted);
	validate_client_scopes(&client, Some(&scopes))?;
	// A session-bound token is never rotated, so one revoked at sign-out is
	// not a replay and must not end the client's other grants.
	let (session_id, ended) = resolve_refresh_token_session(ctx, &refresh_token).await?;
	if ended {
		return Err(invalid_grant("invalid refresh token"));
	}
	let user_id = refresh_token.get("userId").map(better_auth::js::string).unwrap_or_default();
	let effective_resources = resources.clone().or(stored_resources.clone());
	if refresh_token.get("revoked").is_some_and(better_auth::db::schema::truthy) {
		if within_reuse_interval(&refresh_token) {
			if let Some(replay) = rotation_replay(ctx, provider, &client, &refresh_token, &scopes, effective_resources.as_deref()).await? {
				return Ok(replay);
			}
			return Err(invalid_grant("invalid refresh token"));
		}
		invalidate_refresh_family(ctx, &credentials.client_id, &user_id).await?;
		return Err(invalid_grant("invalid refresh token"));
	}
	let scope_ref = ctx.scope().clone();
	let Some(user) = ctx.internal().find_user_by_id(&scope_ref, &user_id).await? else {
		return Err(invalid_request("user not found"));
	};
	let params = IssueParams {
		client,
		scopes,
		user: Some(user),
		reference_id: refresh_token.get("referenceId").and_then(Value::as_str).map(String::from),
		authorization_code_id: refresh_token.get("authorizationCodeId").and_then(Value::as_str).map(String::from),
		session_id,
		resources: effective_resources,
		auth_time: refresh_token.get("authTime").and_then(better_auth::time::to_ms),
		requested_user_info_claims: refresh_token.get("requestedUserInfoClaims").filter(|c| c.is_array()).map(|c| str_list(Some(c))),
		refresh_token: Some(refresh_token),
		..Default::default()
	};
	create_user_tokens(ctx, provider, "refresh_token", params).await
}

/// The response a rotation already gave this same request, within the
/// reuse interval, with `expires_in` brought up to date.
async fn rotation_replay(
	ctx: &mut Ctx,
	provider: &OAuthProvider,
	client: &Record,
	refresh_token: &Record,
	scopes: &[String],
	resources: Option<&[String]>,
) -> Result<Option<Value>> {
	let iat = now_seconds();
	let client_id = client.get("clientId").map(better_auth::js::string).unwrap_or_default();
	let scope_exp = iat + provider.options().access_token_expires_in.unwrap_or(3600);
	let request = GrantRequest {
		client_id: &client_id,
		scopes,
		resources,
		original_resources: None,
		refresh_token: Some(refresh_token),
		iat,
		scope_expires_at: scope_exp,
	};
	let issuance = resolve_grant_issuance(ctx, provider, request).await?;
	let required = issuance.policy.dpop_bound_access_tokens_required;
	let confirmation = check_dpop_binding(ctx, provider, client, required, None, Some(refresh_token), true).await?.confirmation;
	let request = replay_request(&issuance.policy.effective_scopes, resources, confirmation.as_ref());
	let Some(stored) = refresh_token.get("rotationReplayResponse").and_then(Value::as_str).filter(|s| !s.is_empty()) else { return Ok(None) };
	let replay = better_auth::crypto::symmetric_decrypt(ctx.auth.symmetric_key(), stored)
		.map_err(|e| e.to_string())
		.and_then(|text| serde_json::from_str::<Value>(&text).map_err(|e| e.to_string()));
	let replay = match replay {
		Ok(replay) => replay,
		Err(e) => {
			ctx.auth.logger.error(&format!("refresh token rotation replay failed: {e}"));
			return Ok(None);
		}
	};
	if !is_rotation_replay(&replay) || !same_replay_request(&replay["request"], &request) {
		return Ok(None);
	}
	let mut response = replay["response"].clone();
	let expires_at = response["expires_at"].as_i64().unwrap_or_default();
	response["expires_in"] = json!((expires_at - now_seconds()).max(0));
	Ok(Some(response))
}
