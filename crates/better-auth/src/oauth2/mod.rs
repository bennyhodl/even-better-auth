//! OAuth 2.0 / OpenID Connect helpers, `core/oauth2` upstream. For clients:
//! authorization URLs, the code, refresh and client-credentials grants,
//! token endpoint authentication and ID token verification. For resource
//! servers: access-token verification, in [`verify`].

pub mod challenge;
pub mod client_assertion;
pub mod dpop;
pub mod jwks;
pub mod verify;

use base64::Engine;
use serde_json::{Map, Value, json};

use crate::callback::Callback;
use crate::error::{Error, Result};
use crate::http_client::{Body, FetchRequest, FetchResult, HttpClient};
use crate::runtime;
use crate::time;

/// `OAuth2Tokens`. Dates are ISO strings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Tokens {
	pub token_type: Option<String>,
	pub access_token: Option<String>,
	pub refresh_token: Option<String>,
	pub access_token_expires_at: Option<String>,
	pub refresh_token_expires_at: Option<String>,
	pub scopes: Vec<String>,
	pub id_token: Option<String>,
	pub raw: Option<Value>,
	/// Provider-specific top-level fields (WeChat's `openid`, ...).
	pub extra: Map<String, Value>,
}

const TOKEN_FIELDS: [&str; 8] =
	["tokenType", "accessToken", "refreshToken", "accessTokenExpiresAt", "refreshTokenExpiresAt", "scopes", "idToken", "raw"];

impl Tokens {
	/// The JS object shape (`undefined` fields omitted).
	pub fn to_json(&self) -> Value {
		let s = |v: &Option<String>| v.as_ref().map(|x| json!(x));
		let fields = [
			("tokenType", s(&self.token_type)),
			("accessToken", s(&self.access_token)),
			("refreshToken", s(&self.refresh_token)),
			("accessTokenExpiresAt", s(&self.access_token_expires_at)),
			("refreshTokenExpiresAt", s(&self.refresh_token_expires_at)),
			("scopes", Some(json!(self.scopes))),
			("idToken", s(&self.id_token)),
			("raw", self.raw.clone()),
		];
		let mut out: Map<String, Value> = fields.into_iter().filter_map(|(k, v)| v.map(|v| (k.to_string(), v))).collect();
		out.extend(self.extra.clone());
		Value::Object(out)
	}

	/// Reads tokens back from their JS shape (user callbacks return these).
	pub fn from_json(v: &Value) -> Tokens {
		let s = |k: &str| v.get(k).and_then(Value::as_str).map(String::from);
		let date = |k: &str| v.get(k).and_then(time::normalize);
		Tokens {
			token_type: s("tokenType"),
			access_token: s("accessToken"),
			refresh_token: s("refreshToken"),
			access_token_expires_at: date("accessTokenExpiresAt"),
			refresh_token_expires_at: date("refreshTokenExpiresAt"),
			scopes: v.get("scopes").map(parse_scope_field).unwrap_or_default(),
			id_token: s("idToken"),
			raw: v.get("raw").cloned(),
			extra: v
				.as_object()
				.map(|m| m.iter().filter(|(k, _)| !TOKEN_FIELDS.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect())
				.unwrap_or_default(),
		}
	}
}

/// `parseScopeField`: scopes from a space-separated string or an array.
pub fn parse_scope_field(scope: &Value) -> Vec<String> {
	match scope {
		Value::Array(a) => a.iter().filter_map(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect(),
		Value::String(s) => s.split_whitespace().map(String::from).collect(),
		_ => vec![],
	}
}

fn in_seconds(v: &Value) -> Option<String> {
	let secs = v.as_f64().filter(|f| *f != 0.0)?;
	Some(time::iso(runtime::from_ms(runtime::now_ms() + (secs * 1000.0) as i64)))
}

/// `getOAuth2Tokens`: tokens from a token endpoint response.
pub fn get_oauth2_tokens(data: &Value) -> Tokens {
	let s = |k: &str| data.get(k).and_then(Value::as_str).map(String::from);
	Tokens {
		token_type: s("token_type"),
		access_token: s("access_token"),
		refresh_token: s("refresh_token"),
		access_token_expires_at: data.get("expires_in").and_then(in_seconds),
		refresh_token_expires_at: data.get("refresh_token_expires_in").and_then(in_seconds),
		scopes: data.get("scope").map(parse_scope_field).unwrap_or_default(),
		id_token: s("id_token"),
		raw: Some(data.clone()),
		extra: Map::new(),
	}
}

/// `applyDefaultAccessTokenExpiry`: the access token expires `expires_in`
/// seconds from now when the token response did not say. Without an expiry
/// the token is never refreshed.
pub fn apply_default_access_token_expiry(mut tokens: Tokens, expires_in: Option<f64>) -> Tokens {
	if tokens.access_token_expires_at.is_none() {
		tokens.access_token_expires_at = expires_in.and_then(|secs| in_seconds(&json!(secs)));
	}
	tokens
}

/// `mergeScopes`: stored comma-separated scopes plus new ones, deduplicated.
pub fn merge_scopes(stored: Option<&str>, incoming: &[String]) -> String {
	let mut out: Vec<String> = vec![];
	for s in stored.unwrap_or_default().split(',').map(str::trim).chain(incoming.iter().map(|s| s.trim())) {
		if !s.is_empty() && !out.iter().any(|o| o == s) {
			out.push(s.to_string());
		}
	}
	out.join(",")
}

/// `parseStringBoolean`: `true`/`"true"` and `false`/`"false"`.
pub fn parse_string_boolean(v: &Value) -> Option<bool> {
	match v {
		Value::Bool(b) => Some(*b),
		Value::String(s) if s == "true" => Some(true),
		Value::String(s) if s == "false" => Some(false),
		_ => None,
	}
}

/// `getPrimaryClientId`: the first client id of a string or list.
pub fn primary_client_id(client_id: &Value) -> Option<String> {
	let v = match client_id {
		Value::Array(a) => a.first(),
		other => Some(other),
	}?;
	v.as_str().filter(|s| !s.is_empty()).map(String::from)
}

/// `generateCodeChallenge`: the PKCE S256 challenge.
pub fn code_challenge(verifier: &str) -> String {
	base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(crate::crypto::sha256(verifier.as_bytes()))
}

pub const RESERVED_AUTHORIZATION_PARAMS: [&str; 8] =
	["state", "client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "nonce", "scope"];

/// Inputs to [`create_authorization_url`].
#[derive(Debug, Clone, Default)]
pub struct AuthorizationUrl<'a> {
	pub client_id: Option<String>,
	/// `options.redirectURI` overrides `redirect_uri`.
	pub configured_redirect_uri: Option<&'a str>,
	/// `options.authorizationEndpoint` overrides `authorization_endpoint`.
	pub configured_authorization_endpoint: Option<&'a str>,
	pub redirect_uri: &'a str,
	pub authorization_endpoint: &'a str,
	pub state: &'a str,
	pub code_verifier: Option<&'a str>,
	pub scopes: Vec<String>,
	pub claims: Option<Vec<String>>,
	pub duration: Option<&'a str>,
	pub prompt: Option<&'a str>,
	pub access_type: Option<&'a str>,
	pub response_type: Option<&'a str>,
	pub display: Option<&'a str>,
	pub login_hint: Option<&'a str>,
	pub nonce: Option<&'a str>,
	pub hd: Option<&'a str>,
	pub response_mode: Option<&'a str>,
	pub additional_params: Vec<(String, String)>,
	pub scope_joiner: Option<&'a str>,
}

/// `createAuthorizationURL`.
pub fn create_authorization_url(p: AuthorizationUrl<'_>) -> Result<url::Url> {
	let mut params: Vec<(String, String)> = vec![];
	let set = |params: &mut Vec<(String, String)>, k: &str, v: &str| match params.iter_mut().find(|(n, _)| n == k) {
		Some(e) => e.1 = v.to_string(),
		None => params.push((k.into(), v.into())),
	};
	set(&mut params, "response_type", p.response_type.filter(|s| !s.is_empty()).unwrap_or("code"));
	let client_id = p.client_id.clone().ok_or_else(|| Error::internal("OAuth provider requires clientId"))?;
	set(&mut params, "client_id", &client_id);
	set(&mut params, "state", p.state);
	if !p.scopes.is_empty() {
		set(&mut params, "scope", &p.scopes.join(p.scope_joiner.unwrap_or(" ")));
	}
	set(&mut params, "redirect_uri", p.configured_redirect_uri.filter(|s| !s.is_empty()).unwrap_or(p.redirect_uri));
	for (k, v) in [
		("duration", p.duration),
		("display", p.display),
		("login_hint", p.login_hint),
		("nonce", p.nonce),
		("prompt", p.prompt),
		("hd", p.hd),
		("access_type", p.access_type),
		("response_mode", p.response_mode),
	] {
		if let Some(v) = v.filter(|s| !s.is_empty()) {
			set(&mut params, k, v);
		}
	}
	if let Some(verifier) = p.code_verifier.filter(|s| !s.is_empty()) {
		set(&mut params, "code_challenge_method", "S256");
		set(&mut params, "code_challenge", &code_challenge(verifier));
	}
	if let Some(claims) = &p.claims {
		let mut id_token = Map::new();
		id_token.insert("email".into(), Value::Null);
		id_token.insert("email_verified".into(), Value::Null);
		for c in claims {
			id_token.insert(c.clone(), Value::Null);
		}
		set(&mut params, "claims", &json!({ "id_token": id_token }).to_string());
	}
	for (k, v) in &p.additional_params {
		if RESERVED_AUTHORIZATION_PARAMS.contains(&k.as_str()) {
			continue;
		}
		set(&mut params, k, v);
	}
	let endpoint = p.configured_authorization_endpoint.filter(|s| !s.is_empty()).unwrap_or(p.authorization_endpoint);
	let mut url = url::Url::parse(endpoint).map_err(|e| Error::internal(format!("Invalid URL: {e}")))?;
	let names: Vec<&str> = params.iter().map(|(k, _)| k.as_str()).collect();
	let kept: Vec<String> = url
		.query()
		.unwrap_or_default()
		.split('&')
		.filter(|pair| {
			// Empty segments (`a=1&&b=2`) are kept as written.
			if pair.is_empty() {
				return true;
			}
			let name = url::form_urlencoded::parse(pair.as_bytes()).next().map(|(k, _)| k.into_owned()).unwrap_or_default();
			!names.contains(&name.as_str())
		})
		.map(String::from)
		.collect();
	let added = crate::url::form_urlencode(&params.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect::<Vec<_>>());
	let mut parts = kept;
	if !added.is_empty() {
		parts.push(added);
	}
	let search = parts.join("&");
	url.set_query(if search.is_empty() { None } else { Some(&search) });
	Ok(url)
}

/// Client credentials for the token endpoint.
#[derive(Debug, Clone, Default)]
pub struct Client {
	pub client_id: Value,
	pub client_secret: Option<String>,
	pub client_key: Option<String>,
	pub redirect_uri: Option<String>,
}

/// How the client authenticates to the token endpoint.
#[derive(Debug, Clone, Default)]
pub enum TokenEndpointAuth {
	/// `client_secret_post` when there is a secret, else `none`.
	#[default]
	Default,
	Basic,
	Post,
	None,
	/// `private_key_jwt`: a function returning the client assertion.
	PrivateKeyJwt(Callback),
	/// `custom`: a function that edits `{ body, headers }`.
	Custom(Callback),
}

/// `encodeBasicCredentials`.
pub fn encode_basic_credentials(client_id: &str, client_secret: &str) -> String {
	let enc = |s: &str| crate::url::form_urlencode(&[("v", s)])["v=".len()..].to_string();
	format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", enc(client_id), enc(client_secret))))
}

/// `decodeBasicCredentials`.
pub fn decode_basic_credentials(authorization: &str) -> Result<(String, String)> {
	let lower = authorization.to_lowercase();
	if !lower.starts_with("basic ") {
		return Err(Error::internal("Authorization header is not a Basic credential"));
	}
	let encoded = authorization[5..].trim_start_matches(' ');
	let decoded = crate::crypto::b64_decode_lenient(encoded).unwrap_or_default();
	let decoded = String::from_utf8_lossy(&decoded).into_owned();
	let Some((id, secret)) = decoded.split_once(':') else {
		return Err(Error::internal("Basic credential is missing the client id/secret separator"));
	};
	if id.is_empty() || secret.is_empty() {
		return Err(Error::internal("Basic credential client id and secret must both be non-empty"));
	}
	let dec = |s: &str| url::form_urlencoded::parse(format!("v={s}").as_bytes()).next().map(|(_, v)| v.into_owned()).unwrap_or_default();
	Ok((dec(id), dec(secret)))
}

fn body_set(body: &mut Vec<(String, String)>, k: &str, v: &str) {
	match body.iter_mut().find(|(n, _)| n == k) {
		Some(e) => e.1 = v.to_string(),
		None => body.push((k.into(), v.into())),
	}
}

/// `applyTokenEndpointAuth`.
pub async fn apply_token_endpoint_auth(
	body: &mut Vec<(String, String)>,
	headers: &mut Vec<(String, String)>,
	client: &Client,
	token_endpoint: &str,
	grant_type: &str,
	auth: &TokenEndpointAuth,
) -> Result<()> {
	let has = |body: &Vec<(String, String)>, k: &str| body.iter().any(|(n, _)| n == k);
	if has(body, "client_assertion") != has(body, "client_assertion_type") {
		return Err(Error::internal("client_assertion and client_assertion_type must both be provided"));
	}
	let client_id = primary_client_id(&client.client_id);
	let no_secret = |method: &str, body: &Vec<(String, String)>| -> Result<()> {
		if client.client_secret.as_deref().is_some_and(|s| !s.is_empty()) || has(body, "client_secret") {
			return Err(Error::internal(format!("{method} token endpoint authentication cannot be combined with clientSecret")));
		}
		Ok(())
	};
	let need_id = |method: &str| -> Result<String> {
		client_id.clone().ok_or_else(|| Error::internal(format!("{method} token endpoint authentication requires clientId")))
	};
	if has(body, "client_assertion") {
		if !matches!(auth, TokenEndpointAuth::Default) {
			return Err(Error::internal("client_assertion body parameters cannot be combined with tokenEndpointAuth"));
		}
		no_secret("private_key_jwt", body)?;
		if let Some(id) = &client_id {
			body_set(body, "client_id", id);
		}
		return Ok(());
	}
	let secret = client.client_secret.clone().filter(|s| !s.is_empty());
	let method = match auth {
		TokenEndpointAuth::Default => {
			if secret.is_some() {
				"client_secret_post"
			} else {
				"none"
			}
		}
		TokenEndpointAuth::Basic => "client_secret_basic",
		TokenEndpointAuth::Post => "client_secret_post",
		TokenEndpointAuth::None => "none",
		TokenEndpointAuth::PrivateKeyJwt(_) => "private_key_jwt",
		TokenEndpointAuth::Custom(_) => "custom",
	};
	match (method, auth) {
		("custom", TokenEndpointAuth::Custom(f)) => {
			let ctx = json!({
				"body": body.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
				"headers": headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
				"options": { "clientId": client.client_id, "clientSecret": client.client_secret },
				"tokenEndpoint": token_endpoint,
				"grantType": grant_type,
			});
			let out = f.call(vec![json!({ "$tokenRequest": ctx })]).await?;
			if let Some(b) = out.get("body").and_then(Value::as_array) {
				*body = b.iter().filter_map(|p| Some((p.get(0)?.as_str()?.to_string(), p.get(1)?.as_str()?.to_string()))).collect();
			}
			if let Some(h) = out.get("headers").and_then(Value::as_array) {
				*headers = h.iter().filter_map(|p| Some((p.get(0)?.as_str()?.to_lowercase(), p.get(1)?.as_str()?.to_string()))).collect();
			}
			if has(body, "client_assertion") != has(body, "client_assertion_type") {
				return Err(Error::internal("client_assertion and client_assertion_type must both be provided"));
			}
		}
		("private_key_jwt", TokenEndpointAuth::PrivateKeyJwt(f)) => {
			no_secret("private_key_jwt", body)?;
			let id = need_id("private_key_jwt")?;
			if token_endpoint.is_empty() {
				return Err(Error::internal("private_key_jwt token endpoint authentication requires tokenEndpoint"));
			}
			let assertion = f.call(vec![json!({ "clientId": id, "tokenEndpoint": token_endpoint, "grantType": grant_type })]).await?;
			body_set(body, "client_id", &id);
			let assertion = match assertion {
				Value::String(s) => s,
				other => other.get("assertion").and_then(Value::as_str).unwrap_or_default().to_string(),
			};
			body_set(body, "client_assertion", &assertion);
			body_set(body, "client_assertion_type", client_assertion::CLIENT_ASSERTION_TYPE);
		}
		("none", _) => {
			no_secret("none", body)?;
			if grant_type == "client_credentials" {
				return Err(Error::internal("none token endpoint authentication cannot be used with client_credentials grant"));
			}
			let id = need_id("none")?;
			body_set(body, "client_id", &id);
		}
		("client_secret_basic", _) => {
			if has(body, "client_secret") {
				return Err(Error::internal(
					"client_secret_basic token endpoint authentication cannot be combined with client_secret body parameters",
				));
			}
			let s = secret.ok_or_else(|| Error::internal("client_secret_basic token endpoint authentication requires clientSecret"))?;
			let id = need_id("client_secret_basic")?;
			headers.retain(|(k, _)| k != "authorization");
			headers.push(("authorization".into(), encode_basic_credentials(&id, &s)));
		}
		_ => {
			if matches!(auth, TokenEndpointAuth::Post) && secret.is_none() {
				return Err(Error::internal("client_secret_post token endpoint authentication requires clientSecret"));
			}
			if let Some(s) = secret {
				let id = need_id("client_secret_post")?;
				body_set(body, "client_id", &id);
				body_set(body, "client_secret", &s);
			}
		}
	}
	Ok(())
}

/// A prepared token endpoint request.
#[derive(Debug, Clone)]
pub struct TokenRequest {
	pub body: Vec<(String, String)>,
	pub headers: Vec<(String, String)>,
}

/// Inputs shared by the token endpoint grants.
#[derive(Debug, Clone, Default)]
pub struct TokenCall<'a> {
	pub client: Client,
	pub token_endpoint: &'a str,
	pub auth: TokenEndpointAuth,
	pub headers: Vec<(String, String)>,
	pub additional_params: Vec<(String, String)>,
	pub resource: Vec<String>,
}

/// `authorizationCodeRequest`.
pub async fn authorization_code_request(
	call: &TokenCall<'_>,
	code: &str,
	code_verifier: Option<&str>,
	redirect_uri: &str,
	device_id: Option<&str>,
) -> Result<TokenRequest> {
	let mut headers: Vec<(String, String)> =
		vec![("content-type".into(), "application/x-www-form-urlencoded".into()), ("accept".into(), "application/json".into())];
	for (k, v) in &call.headers {
		let k = k.to_lowercase();
		headers.retain(|(n, _)| *n != k);
		headers.push((k, v.clone()));
	}
	let mut body: Vec<(String, String)> = vec![];
	body_set(&mut body, "grant_type", "authorization_code");
	body_set(&mut body, "code", code);
	if let Some(v) = code_verifier.filter(|s| !s.is_empty()) {
		body_set(&mut body, "code_verifier", v);
	}
	if let Some(k) = call.client.client_key.as_deref().filter(|s| !s.is_empty()) {
		body_set(&mut body, "client_key", k);
	}
	if let Some(d) = device_id.filter(|s| !s.is_empty()) {
		body_set(&mut body, "device_id", d);
	}
	body_set(&mut body, "redirect_uri", call.client.redirect_uri.as_deref().filter(|s| !s.is_empty()).unwrap_or(redirect_uri));
	for r in &call.resource {
		body.push(("resource".into(), r.clone()));
	}
	for (k, v) in &call.additional_params {
		if !body.iter().any(|(n, _)| n == k) {
			body.push((k.clone(), v.clone()));
		}
	}
	apply_token_endpoint_auth(&mut body, &mut headers, &call.client, call.token_endpoint, "authorization_code", &call.auth).await?;
	Ok(TokenRequest { body, headers })
}

/// POSTs a token request, refusing redirects.
pub async fn post_token(http: &dyn HttpClient, endpoint: &str, req: TokenRequest) -> Result<FetchResult> {
	http.fetch(FetchRequest { headers: req.headers, ..FetchRequest::post(endpoint, Body::Form(req.body)) }).await
}

/// The error a failed better-fetch call throws: its error object.
pub fn fetch_error(r: &FetchResult) -> Error {
	let e = r.error_json().unwrap_or(Value::Null);
	let message = e.get("message").and_then(Value::as_str).or_else(|| e.get("statusText").and_then(Value::as_str)).unwrap_or("").to_string();
	Error::Internal { name: "Error".into(), message, cause: Some(Box::new(e)) }
}

/// `validateAuthorizationCode`: exchanges a code for tokens.
pub async fn validate_authorization_code(
	http: &dyn HttpClient,
	call: &TokenCall<'_>,
	code: &str,
	code_verifier: Option<&str>,
	redirect_uri: &str,
	device_id: Option<&str>,
) -> Result<Tokens> {
	let req = authorization_code_request(call, code, code_verifier, redirect_uri, device_id).await?;
	match post_token(http, call.token_endpoint, req).await? {
		FetchResult::Data(d) => Ok(get_oauth2_tokens(&d)),
		e => Err(fetch_error(&e)),
	}
}

const BLOCKED_REFRESH_PARAMS: [&str; 5] = ["grant_type", "refresh_token", "__proto__", "constructor", "prototype"];

/// `refreshAccessTokenRequest`.
pub async fn refresh_access_token_request(call: &TokenCall<'_>, refresh_token: &str) -> Result<TokenRequest> {
	let mut headers: Vec<(String, String)> =
		vec![("content-type".into(), "application/x-www-form-urlencoded".into()), ("accept".into(), "application/json".into())];
	for (k, v) in &call.headers {
		let k = k.to_lowercase();
		headers.retain(|(n, _)| *n != k);
		headers.push((k, v.clone()));
	}
	let mut body: Vec<(String, String)> = vec![];
	body_set(&mut body, "grant_type", "refresh_token");
	body_set(&mut body, "refresh_token", refresh_token);
	for r in &call.resource {
		body.push(("resource".into(), r.clone()));
	}
	for (k, v) in &call.additional_params {
		if !BLOCKED_REFRESH_PARAMS.contains(&k.as_str()) {
			body_set(&mut body, k, v);
		}
	}
	apply_token_endpoint_auth(&mut body, &mut headers, &call.client, call.token_endpoint, "refresh_token", &call.auth).await?;
	Ok(TokenRequest { body, headers })
}

/// `refreshAccessToken`.
pub async fn refresh_access_token(http: &dyn HttpClient, call: &TokenCall<'_>, refresh_token: &str) -> Result<Tokens> {
	let req = refresh_access_token_request(call, refresh_token).await?;
	let data = match post_token(http, call.token_endpoint, req).await? {
		FetchResult::Data(d) => d,
		e => return Err(fetch_error(&e)),
	};
	let access = data.get("access_token").and_then(Value::as_str).filter(|s| !s.is_empty());
	let Some(access) = access else {
		return Err(Error::thrown(data));
	};
	let s = |k: &str| data.get(k).and_then(Value::as_str).map(String::from);
	Ok(Tokens {
		access_token: Some(access.into()),
		refresh_token: s("refresh_token"),
		token_type: s("token_type"),
		scopes: data.get("scope").map(parse_scope_field).unwrap_or_default(),
		id_token: s("id_token"),
		access_token_expires_at: data.get("expires_in").and_then(in_seconds),
		refresh_token_expires_at: data.get("refresh_token_expires_in").and_then(in_seconds),
		raw: None,
		extra: Map::new(),
	})
}

/// `clientCredentialsTokenRequest`. Of `call`, the grant takes the client,
/// its authentication and `resource`: upstream sends no extra headers or
/// parameters with it.
pub async fn client_credentials_token_request(call: &TokenCall<'_>, scope: Option<&str>) -> Result<TokenRequest> {
	let mut headers: Vec<(String, String)> =
		vec![("content-type".into(), "application/x-www-form-urlencoded".into()), ("accept".into(), "application/json".into())];
	let mut body: Vec<(String, String)> = vec![];
	body_set(&mut body, "grant_type", "client_credentials");
	if let Some(scope) = scope.filter(|s| !s.is_empty()) {
		body_set(&mut body, "scope", scope);
	}
	for r in &call.resource {
		body.push(("resource".into(), r.clone()));
	}
	apply_token_endpoint_auth(&mut body, &mut headers, &call.client, call.token_endpoint, "client_credentials", &call.auth).await?;
	Ok(TokenRequest { body, headers })
}

/// `clientCredentialsToken`: the client's own access token.
pub async fn client_credentials_token(http: &dyn HttpClient, call: &TokenCall<'_>, scope: &str) -> Result<Tokens> {
	let req = client_credentials_token_request(call, Some(scope)).await?;
	let data = match post_token(http, call.token_endpoint, req).await? {
		FetchResult::Data(d) => d,
		e => return Err(fetch_error(&e)),
	};
	let s = |k: &str| data.get(k).and_then(Value::as_str).map(String::from);
	Ok(Tokens {
		access_token: s("access_token"),
		token_type: s("token_type"),
		scopes: data.get("scope").and_then(Value::as_str).map(|scope| scope.split(' ').map(String::from).collect()).unwrap_or_default(),
		access_token_expires_at: data.get("expires_in").and_then(in_seconds),
		..Default::default()
	})
}

/// Decodes a JWT's payload without verifying it (`decodeJwt`).
pub fn decode_jwt(token: &str) -> Option<Map<String, Value>> {
	let part = token.split('.').nth(1)?;
	let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).ok()?;
	serde_json::from_slice::<Value>(&bytes).ok()?.as_object().cloned()
}

/// Decodes a JWT's protected header (`decodeProtectedHeader`).
pub fn decode_header(token: &str) -> Option<Map<String, Value>> {
	let part = token.split('.').next()?;
	let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part.trim_end_matches('=')).ok()?;
	serde_json::from_slice::<Value>(&bytes).ok()?.as_object().cloned()
}
