//! The authorization endpoint, `authorize.ts` upstream: checks an
//! authorization request (OAuth 2.1, OIDC Core §3.1.2), sends the user to
//! login, account selection, sign-up, post-login or consent as needed, and
//! answers with an authorization code.

use better_auth::api::{Ctx, Endpoint, Reply};
use better_auth::context::AuthContext;
use better_auth::host::is_loopback_ip;
use better_auth::runtime::boxed;
use better_auth::validation::{self as v, Issue, IssueCode, Schema};
use better_auth::{ApiError, Error, Result};
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::claims_request;
use crate::metadata::{LEVEL_0_ACR, validate_issuer_url};
use crate::oauth_endpoint::{FieldCode, map_issues};
use crate::resources::resolve_resource_policy;
use crate::signed_query::{ISSUED_AT_PARAM, POST_LOGIN_CLEARED_PARAM, Params, canonicalize};
use crate::standard_claims::supported_claims;
use crate::state::{AuthorizeSettings, OAuthRequestState};
use crate::utils::{
	TokenKind, client_allows_grant, consent_reference_id, find_consent, get_client, headers_arg, is_redirect_uri_transport_allowed, jwt_options,
	now_seconds, parse_prompt, pkce_requirement, session_args, store_token, str_list, to_resource_list,
};
use crate::zod::{INSECURE_REDIRECT_URI_MESSAGE, redirect_uri_syntax};

/// Where an error goes on the client's redirect URI: the query (the code
/// flow), or the fragment (implicit and hybrid flows, OIDC Core §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseMode {
	Query,
	Fragment,
}

/// `formatErrorURL`: `url` with the error, its description, `state` and
/// `iss`.
pub fn format_error_url(url: &str, error: &str, description: &str, state: Option<&str>, iss: Option<&str>, mode: ResponseMode) -> String {
	let mut params = Params::default();
	params.append("error", error);
	params.append("error_description", description);
	if let Some(state) = state.filter(|s| !s.is_empty()) {
		params.append("state", state);
	}
	if let Some(iss) = iss.filter(|s| !s.is_empty()) {
		params.append("iss", iss);
	}
	if mode == ResponseMode::Fragment {
		return format!("{url}#{}", params.to_query());
	}
	let pairs: Vec<(&str, &str)> = params.0.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
	better_auth::url::append_query_params(url, &pairs).unwrap_or_else(|_| format!("{url}?{}", params.to_query()))
}

/// `deriveResponseMode`: `response_mode` when given, else the fragment for
/// response types that return tokens, else the query.
fn derive_response_mode(raw: &Map<String, Value>) -> ResponseMode {
	match raw.get("response_mode").and_then(Value::as_str) {
		Some("fragment") => return ResponseMode::Fragment,
		Some("query") => return ResponseMode::Query,
		_ => {}
	}
	let returns_token = raw
		.get("response_type")
		.and_then(Value::as_str)
		.is_some_and(|t| t.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|w| w == "token" || w == "id_token"));
	if returns_token { ResponseMode::Fragment } else { ResponseMode::Query }
}

/// `handleRedirect`: a browser `fetch` or a JSON caller gets `{ redirect,
/// url }` to follow; a navigation gets the 302.
pub fn handle_redirect(ctx: &mut Ctx, uri: &str) -> Result<Reply> {
	let from_fetch = ctx.request_header("sec-fetch-mode") == Some("cors");
	let accepts_json = ctx.header("accept").is_some_and(|a| a.contains("application/json"));
	if from_fetch || accepts_json {
		return ctx.json(json!({ "redirect": true, "url": uri }));
	}
	Err(ctx.redirect(uri).into())
}

/// The issuer as configured: the JWT plugin's, else the base URL.
fn configured_issuer(auth: &AuthContext, provider: &OAuthProvider) -> String {
	if provider.options().disable_jwt_plugin {
		return auth.base_url.clone();
	}
	jwt_options(auth).ok().and_then(|j| j.jwt.issuer.clone()).unwrap_or_else(|| auth.base_url.clone())
}

/// `getIssuer`: the issuer identifier, without query, fragment or trailing
/// slash (RFC 8414 §2).
pub fn issuer(auth: &AuthContext, provider: &OAuthProvider) -> String {
	validate_issuer_url(&configured_issuer(auth, provider))
}

/// `getAcceptedIssuers`: every `iss` this server's tokens carry: the
/// published issuer, and the configured one when it differs.
pub fn accepted_issuers(ctx: &Ctx, provider: &OAuthProvider) -> Vec<String> {
	let configured = configured_issuer(&ctx.auth, provider);
	let issuer = validate_issuer_url(&configured);
	if configured == issuer { vec![issuer] } else { vec![issuer, configured] }
}

/// `getErrorURL`: the server's error page, for errors that must not reach
/// an unverified redirect URI.
pub fn error_url(ctx: &Ctx, error: &str, description: &str) -> String {
	let base = ctx.auth.options.on_api_error.error_url.clone().filter(|u| !u.is_empty()).unwrap_or_else(|| format!("{}/error", ctx.auth.base_url));
	format_error_url(&base, error, description, None, None, ResponseMode::Query)
}

/// `stripLoopbackRedirectPort`: an `http:` loopback URI without its port,
/// the rest as written; `None` when it is not one.
fn strip_loopback_redirect_port(uri: &str) -> Option<String> {
	let parsed = url::Url::parse(uri).ok()?;
	let hostname = parsed.host_str().unwrap_or_default();
	if parsed.scheme() != "http" || !(is_loopback_ip(hostname) || hostname == "localhost") {
		return None;
	}
	let authority_start = uri.find("://")? + 3;
	let authority_end = uri[authority_start..].find(['/', '?', '#']).map_or(uri.len(), |i| authority_start + i);
	let authority = &uri[authority_start..authority_end];
	let port_start = if authority.starts_with('[') {
		let closing = authority.find(']')?;
		if authority.as_bytes().get(closing + 1) != Some(&b':') {
			return Some(uri.to_string());
		}
		closing + 1
	} else {
		match authority.rfind(':') {
			Some(i) => i,
			None => return Some(uri.to_string()),
		}
	};
	if !authority[port_start + 1..].bytes().all(|b| b.is_ascii_digit()) {
		return None;
	}
	let in_uri = authority_start + port_start;
	Some(format!("{}{}", &uri[..in_uri], &uri[authority_end..]))
}

/// `findRegisteredRedirectUri`: the registered URI `requested` matches,
/// exactly, or for a client that is not `web` on a loopback host whatever
/// its port (RFC 8252 §7.3).
fn find_registered_redirect_uri(registered: &[String], requested: &str, is_web_client: bool) -> Option<String> {
	let url = url::Url::parse(requested).ok()?;
	// A bare trailing `#` parses to no fragment but still is one.
	if requested.contains('#') || !url.username().is_empty() || url.password().is_some() {
		return None;
	}
	let without_port = if is_web_client { None } else { strip_loopback_redirect_port(requested) };
	registered
		.iter()
		.find(|uri| *uri == requested || without_port.as_ref().is_some_and(|w| strip_loopback_redirect_port(uri).as_ref() == Some(w)))
		.cloned()
}

/// `isSafeCustomRedirectUri`: URI syntax and no credentials, checked before
/// `validateRedirectUri` decides.
fn is_safe_custom_redirect_uri(uri: &str) -> bool {
	if v::validate(&redirect_uri_syntax(), Some(&json!(uri))).is_err() {
		return false;
	}
	url::Url::parse(uri).is_ok_and(|u| u.username().is_empty() && u.password().is_none())
}

/// Whether the redirect URI is the client's: the default match, or
/// `validateRedirectUri`'s verdict on it, which fails closed.
async fn is_valid_redirect_uri(provider: &OAuthProvider, registered: &[String], requested: &str, is_web_client: bool) -> bool {
	let matched = find_registered_redirect_uri(registered, requested, is_web_client).is_some();
	match &provider.options().validate_redirect_uri {
		None => matched,
		Some(_) if !is_safe_custom_redirect_uri(requested) => false,
		Some(validate) => {
			matches!(validate.call(vec![json!(requested), json!(registered), json!(matched)]).await, Ok(v) if better_auth::db::schema::truthy(&v))
		}
	}
}

/// `resolveTrustedRedirectUri`: `redirect_uri` when it is safely the
/// client's, so an error may go there; `None` sends it to the error page.
pub async fn resolve_trusted_redirect_uri(
	ctx: &mut Ctx,
	provider: &OAuthProvider,
	client_id: Option<&str>,
	redirect_uri: Option<&str>,
) -> Option<String> {
	let (client_id, redirect_uri) = (client_id?, redirect_uri?);
	let client = get_client(ctx, provider, client_id).await.ok()??;
	if client.get("disabled").is_some_and(better_auth::db::schema::truthy) {
		return None;
	}
	let is_web_client = client.get("applicationType").and_then(Value::as_str) == Some("web");
	if !is_redirect_uri_transport_allowed(provider, redirect_uri, is_web_client).await {
		return None;
	}
	let registered = str_list(client.get("redirectUris"));
	is_valid_redirect_uri(provider, &registered, redirect_uri, is_web_client).await.then(|| redirect_uri.to_string())
}

/// `authorizeRedirectOnError`: an error of the request goes to the
/// client's redirect URI (RFC 6749 §4.1.2.1) when that is safely the
/// client's, else to the error page.
pub async fn redirect_on_error(ctx: &mut Ctx, provider: &OAuthProvider, error: &str, description: &str) -> Result<Reply> {
	let raw = ctx.query.as_object().cloned().unwrap_or_default();
	let text = |key: &str| raw.get(key).and_then(Value::as_str).map(String::from);
	let trusted = resolve_trusted_redirect_uri(ctx, provider, text("client_id").as_deref(), text("redirect_uri").as_deref()).await;
	let url = match trusted {
		Some(uri) => {
			format_error_url(&uri, error, description, text("state").as_deref(), Some(&issuer(&ctx.auth, provider)), derive_response_mode(&raw))
		}
		None => error_url(ctx, error, description),
	};
	handle_redirect(ctx, &url)
}

/// An error for the client's redirect URI, once it is verified.
fn client_error(ctx: &mut Ctx, provider: &OAuthProvider, query: &Map<String, Value>, error: &str, description: &str) -> Result<Reply> {
	let text = |key: &str| query.get(key).and_then(Value::as_str);
	let url = format_error_url(
		text("redirect_uri").unwrap_or_default(),
		error,
		description,
		text("state"),
		Some(&issuer(&ctx.auth, provider)),
		ResponseMode::Query,
	);
	handle_redirect(ctx, &url)
}

/// Field codes of the authorization query: an unsupported `response_type`
/// is `unsupported_response_type`, a bad `resource` `invalid_target`.
const QUERY_CODES: [(&str, FieldCode); 2] = [
	("response_type", FieldCode::Map { missing: None, invalid: Some("unsupported_response_type") }),
	("resource", FieldCode::Map { missing: None, invalid: Some("invalid_target") }),
];

fn issue(field: &str, message: impl Into<String>, code: IssueCode) -> Issue {
	Issue { path: vec![field.to_string()], message: message.into(), code }
}

/// A field checked against a schema, its issues under the field's name.
fn check(field: &str, schema: Schema, value: Option<&Value>) -> std::result::Result<Option<Value>, Issue> {
	v::validate(&schema, value).map_err(|issues| {
		let mut first = issues.into_iter().next().unwrap_or_else(|| Issue::new(vec![], "Invalid input"));
		first.path.insert(0, field.to_string());
		first
	})
}

fn client_id_not_empty(value: &Value) -> Option<&'static str> {
	value.as_str().is_some_and(str::is_empty).then_some("client_id is required")
}

fn dpop_jkt_format(value: &Value) -> Option<&'static str> {
	let jkt = value.as_str()?;
	let ok = jkt.len() == 43 && jkt.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
	(!ok).then_some("dpop_jkt must be a base64url-encoded SHA-256 JWK thumbprint")
}

/// `z.string().pipe(z.enum(values))`.
fn piped_enum(field: &str, values: &'static [&'static str], value: Option<&Value>) -> std::result::Result<(), Issue> {
	let Some(value) = value else { return Ok(()) };
	check(field, v::string(), Some(value))?;
	if !values.iter().any(|v| value.as_str() == Some(v)) {
		let quoted: Vec<String> = values.iter().map(|v| format!("\"{v}\"")).collect();
		return Err(issue(
			field,
			format!("Invalid option: expected one of {}", quoted.join("|")),
			IssueCode::InvalidValue { values: values.iter().map(|v| json!(v)).collect() },
		));
	}
	Ok(())
}

/// `authorizationPromptSchema`.
fn check_prompt(value: &Value) -> std::result::Result<(), Issue> {
	check("prompt", v::string(), Some(value))?;
	let tokens: Vec<&str> = value.as_str().unwrap_or_default().split(' ').map(str::trim).filter(|t| !t.is_empty()).collect();
	if tokens.is_empty() {
		return Err(issue("prompt", "prompt must include at least one value", IssueCode::Other));
	}
	let known = ["none", "consent", "login", "create", "select_account"];
	if let Some(unknown) = tokens.iter().find(|t| !known.contains(t)) {
		return Err(issue("prompt", format!("unsupported prompt value: {unknown}"), IssueCode::Other));
	}
	if tokens.contains(&"none") && tokens.iter().any(|t| *t != "none") {
		return Err(issue("prompt", "prompt=none cannot be combined with other prompt values", IssueCode::Other));
	}
	Ok(())
}

/// `maxAgeSchema`: a non-negative integer, given as a number or text.
fn check_max_age(value: &Value) -> std::result::Result<Value, Issue> {
	let max_age = match value {
		Value::Number(n) => n.as_f64(),
		Value::String(s) if !better_auth::js::trim(s).is_empty() => Some(better_auth::js::trim(s).parse::<f64>().unwrap_or(f64::NAN)),
		_ => return Err(issue("max_age", "Invalid input", IssueCode::Other)),
	};
	match max_age {
		Some(n) if n.is_finite() && n.fract() == 0.0 && n >= 0.0 => Ok(json!(n as i64)),
		_ => Err(issue("max_age", "max_age must be a non-negative integer", IssueCode::Other)),
	}
}

/// `authorizationQuerySchema`: the query, checked field by field in its
/// declared order, `max_age` as a number. Unknown fields pass through.
fn parse_authorization_query(mut query: Map<String, Value>) -> std::result::Result<Map<String, Value>, Issue> {
	let text = || v::optional(v::string());
	piped_enum("response_type", &["code"], query.get("response_type"))?;
	for field in ["request", "request_uri"] {
		check(field, text(), query.get(field))?;
	}
	check("redirect_uri", v::optional(redirect_uri_syntax()), query.get("redirect_uri"))?;
	for field in ["scope", "state"] {
		check(field, text(), query.get(field))?;
	}
	check("client_id", Schema::Refine(Box::new(v::string()), client_id_not_empty), query.get("client_id"))?;
	if let Some(prompt) = query.get("prompt") {
		check_prompt(prompt)?;
	}
	for field in ["display", "ui_locales"] {
		check(field, text(), query.get(field))?;
	}
	if let Some(max_age) = query.get("max_age").cloned() {
		query.insert("max_age".into(), check_max_age(&max_age)?);
	}
	for field in ["acr_values", "login_hint", "id_token_hint", "code_challenge"] {
		check(field, text(), query.get(field))?;
	}
	piped_enum("code_challenge_method", &["S256"], query.get("code_challenge_method"))?;
	check("nonce", text(), query.get("nonce"))?;
	if query.get("claims").is_some_and(|c| !c.is_string() && !c.is_object()) {
		return Err(issue("claims", "Invalid input", IssueCode::Other));
	}
	check("dpop_jkt", v::optional(Schema::Refine(Box::new(v::string()), dpop_jkt_format)), query.get("dpop_jkt"))?;
	if let Some(resource) = query.get("resource") {
		let single = check("resource", crate::zod::resource_uri(), Some(resource));
		let many = check("resource", crate::zod::nonempty_array(crate::zod::resource_uri()), Some(resource));
		match (single, many, resource) {
			(Ok(_), _, _) | (_, Ok(_), _) => {}
			(Err(e), _, Value::String(_)) | (_, Err(e), Value::Array(_)) => return Err(e),
			_ => return Err(issue("resource", "Invalid input", IssueCode::Other)),
		}
	}
	Ok(query)
}

fn text<'a>(query: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
	query.get(key).and_then(Value::as_str)
}

fn non_empty<'a>(query: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
	text(query, key).filter(|s| !s.is_empty())
}

/// Where a prompt sends the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptPage {
	Login,
	Create,
	Consent,
	SelectAccount,
	PostLogin,
}

/// `/oauth2/authorize`.
pub async fn authorize_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let settings = AuthorizeSettings::get(ctx);
	authorize(ctx, provider, settings).await
}

async fn authorize(ctx: &mut Ctx, provider: &OAuthProvider, settings: AuthorizeSettings) -> Result<Reply> {
	let options = provider.options();
	if options.grant_types.as_ref().is_some_and(|g| !g.iter().any(|g| g == "authorization_code")) {
		return Err(ApiError::new("NOT_FOUND", None).into());
	}
	if ctx.request.is_none() && ctx.headers.is_none() {
		return Err(ApiError::new("UNAUTHORIZED", Some(json!({ "error_description": "request not found", "error": "invalid_request" }))).into());
	}
	// The body schema is an object that passes everything through.
	if ctx.method == "POST" && !ctx.body.is_null() && !ctx.body.is_object() {
		return redirect_on_error(ctx, provider, "invalid_request", "Invalid input: expected object").await;
	}
	// One request path for GET's query and POST's form (OIDC Core §3.1.2.1).
	let source = if ctx.method == "POST" && settings.is_authorize { &ctx.body } else { &ctx.query };
	let mut query = source.as_object().cloned().unwrap_or_default();
	ctx.query = Value::Object(query.clone());
	let request_object = text(&query, "request").map(String::from);
	let request_uri = text(&query, "request_uri").map(String::from);
	if request_object.is_some() && request_uri.is_some() {
		return redirect_on_error(ctx, provider, "invalid_request", "request and request_uri cannot be used together").await;
	}
	if request_object.is_some() {
		return redirect_on_error(ctx, provider, "request_not_supported", "request object not supported").await;
	}
	if let Some(request_uri) = request_uri {
		let Some(client_id) = text(&query, "client_id").map(String::from) else {
			return redirect_on_error(ctx, provider, "invalid_request", "client_id is required").await;
		};
		let Some(resolver) = &options.request_uri_resolver else {
			return redirect_on_error(ctx, provider, "request_uri_not_supported", "request_uri not supported").await;
		};
		let resolved = resolver.call(vec![json!({ "requestUri": request_uri, "clientId": client_id, "ctx": ctx.view() })]).await?;
		let Some(mut resolved) = resolved.as_object().cloned() else {
			return redirect_on_error(ctx, provider, "invalid_request_uri", "request_uri is invalid or expired").await;
		};
		// RFC 9126 §4: every parameter comes from the stored request; only
		// `client_id` is the URL's.
		if let Some(url_client_id) = query.get("client_id").filter(|v| better_auth::db::schema::truthy(v)) {
			resolved.insert("client_id".into(), url_client_id.clone());
		}
		query = resolved;
	}
	ctx.query = Value::Object(query.clone());
	query = match parse_authorization_query(query) {
		Ok(parsed) => parsed,
		Err(issue) => {
			let (error, description) = map_issues(&[issue], &QUERY_CODES, "invalid_request");
			return redirect_on_error(ctx, provider, error, &description).await;
		}
	};
	ctx.query = Value::Object(query.clone());
	OAuthRequestState { query: Some(Params::from_map(&query).to_query()), ..Default::default() }.set(ctx);

	if text(&query, "response_type").is_none() {
		return redirect_on_error(ctx, provider, "invalid_request", "response_type is required").await;
	}
	let prompts = text(&query, "prompt").map(parse_prompt).unwrap_or_default();
	let has_prompt = |p: &str| prompts.contains(&p);
	let prompt_none = has_prompt("none");
	if has_prompt("select_account") && options.select_account.as_ref().and_then(|s| s.page.as_ref()).is_none() {
		let url = error_url(ctx, "unsupported_prompt_select_account", "unsupported prompt type");
		return handle_redirect(ctx, &url);
	}
	if text(&query, "response_type") != Some("code") {
		let url = error_url(ctx, "unsupported_response_type", "unsupported response type");
		return handle_redirect(ctx, &url);
	}
	let client_id = text(&query, "client_id").unwrap_or_default().to_string();
	let Some(client) = get_client(ctx, provider, &client_id).await? else {
		let url = error_url(ctx, "invalid_client", "client not found");
		return handle_redirect(ctx, &url);
	};
	if client.get("disabled").is_some_and(better_auth::db::schema::truthy) {
		let url = error_url(ctx, "client_disabled", "client is disabled");
		return handle_redirect(ctx, &url);
	}
	if !client_allows_grant(&client, "authorization_code") {
		let url = error_url(ctx, "unauthorized_client", "client is not authorized to use the authorization_code grant");
		return handle_redirect(ctx, &url);
	}
	let registered = str_list(client.get("redirectUris"));
	let is_web_client = client.get("applicationType").and_then(Value::as_str) == Some("web");
	let mut valid_redirect = false;
	if let Some(redirect_uri) = non_empty(&query, "redirect_uri") {
		if !is_redirect_uri_transport_allowed(provider, redirect_uri, is_web_client).await {
			let url = error_url(ctx, "invalid_request", INSECURE_REDIRECT_URI_MESSAGE);
			return handle_redirect(ctx, &url);
		}
		valid_redirect = is_valid_redirect_uri(provider, &registered, redirect_uri, is_web_client).await;
	}
	if !valid_redirect {
		let url = error_url(ctx, "invalid_redirect", "invalid redirect uri");
		return handle_redirect(ctx, &url);
	}

	let client_scopes = client.get("scopes").filter(|s| s.is_array()).map(|s| str_list(Some(s)));
	let allowed_scopes = client_scopes.or_else(|| options.scopes.clone()).unwrap_or_default();
	let requested = text(&query, "scope").map(|s| s.split(' ').filter(|s| !s.is_empty()).map(String::from).collect::<Vec<_>>());
	if let Some(requested) = &requested {
		let invalid: Vec<&str> = requested.iter().filter(|s| !allowed_scopes.contains(s)).map(String::as_str).collect();
		if !invalid.is_empty() {
			let description = format!("The following scopes are invalid: {}", invalid.join(", "));
			return client_error(ctx, provider, &query, "invalid_scope", &description);
		}
	}
	if options.require_open_id && !requested.as_ref().is_some_and(|s| s.iter().any(|s| s == "openid")) {
		return client_error(ctx, provider, &query, "invalid_scope", "the openid scope is required");
	}
	let requested_scopes = match requested {
		Some(scopes) => scopes,
		None => {
			query.insert("scope".into(), json!(allowed_scopes.join(" ")));
			ctx.query = Value::Object(query.clone());
			allowed_scopes.clone()
		}
	};
	let openid = requested_scopes.iter().any(|s| s == "openid");
	let claims = query.get("claims").cloned();
	if claims.is_some() && !openid {
		return client_error(ctx, provider, &query, "invalid_request", "openid scope must be requested when using the claims parameter");
	}
	if openid && !claims_request::is_valid(claims.as_ref()) {
		return client_error(ctx, provider, &query, "invalid_request", "claims must be a valid Claims request object");
	}
	if openid && !claims_request::can_satisfy_essential_acr(claims.as_ref(), LEVEL_0_ACR) {
		return client_error(ctx, provider, &query, "access_denied", "essential acr requirement cannot be met");
	}
	let supported = supported_claims(options);
	let requested_user_info_claims = claims_request::requested_user_info_claims(claims.as_ref(), Some(&supported));

	// RFC 8707: a misconfigured resource fails here, before consent, and
	// again at the token endpoint, where clients send it too.
	if let Some(resource) = query.get("resource").cloned()
		&& let Err(e) = resolve_resource_policy(ctx, provider, Some(&resource), &client_id, &requested_scopes).await
	{
		let Error::Api(api) = &e else { return Err(e) };
		let body = api.body.clone().unwrap_or(Value::Null);
		let error = body.get("error").and_then(Value::as_str).unwrap_or("invalid_target").to_string();
		let description = body.get("error_description").and_then(Value::as_str).unwrap_or("requested resource invalid").to_string();
		return client_error(ctx, provider, &query, &error, &description);
	}

	let challenge = non_empty(&query, "code_challenge");
	let method = non_empty(&query, "code_challenge_method");
	if let Some(reason) = pkce_requirement(&client, &requested_scopes, text(&query, "nonce"))
		&& (challenge.is_none() || method.is_none())
	{
		return client_error(ctx, provider, &query, "invalid_request", reason);
	}
	if challenge.is_some() || method.is_some() {
		let Some(method) = method.filter(|_| challenge.is_some()) else {
			return client_error(ctx, provider, &query, "invalid_request", "code_challenge and code_challenge_method must both be provided");
		};
		if method != "S256" {
			return client_error(ctx, provider, &query, "invalid_request", "invalid code_challenge method, only S256 is supported");
		}
	}
	let requested_resources = to_resource_list(query.get("resource")).unwrap_or_default();

	// A session older than `max_age` must log in again, which the login
	// page does with the prompt=login redirect: deleting the session would
	// log other relying parties out.
	let session = ctx.session_from_ctx(false, false).await?;
	let max_age = query.get("max_age").and_then(Value::as_i64);
	let created_at = session.as_ref().and_then(|s| s.session.get("createdAt")).and_then(better_auth::time::to_ms).unwrap_or_default();
	let within_max_age = max_age.is_some_and(|m| m != 0 && better_auth::runtime::now_ms() - created_at <= m * 1000);
	let satisfied_max_age = session.is_some() && within_max_age;
	let stale_for_max_age = session.is_some() && max_age.is_some() && !within_max_age;
	let Some(session) = session.filter(|_| !stale_for_max_age && !has_prompt("login") && !has_prompt("create")) else {
		if prompt_none {
			return client_error(ctx, provider, &query, "login_required", "authentication required");
		}
		let page = if has_prompt("create") { PromptPage::Create } else { PromptPage::Login };
		return redirect_with_prompt(ctx, provider, page, None, None).await;
	};
	if satisfied_max_age {
		better_auth::db::take(&mut query, "max_age");
		ctx.query = Value::Object(query.clone());
	}
	if settings.is_authorize && has_prompt("select_account") {
		return redirect_with_prompt(ctx, provider, PromptPage::SelectAccount, None, None).await;
	}
	let headers = headers_arg(&ctx.request.as_ref().map(|r| r.headers.clone()).or_else(|| ctx.headers.clone()).unwrap_or_default());
	let gate_arg = |continuation: Option<bool>| {
		let mut arg = session_args(&session);
		arg.insert("headers".into(), headers.clone());
		arg.insert("scopes".into(), json!(requested_scopes));
		if let Some(continuation) = continuation {
			arg.insert("isContinuation".into(), json!(continuation));
		}
		Value::Object(arg)
	};
	if settings.is_authorize
		&& let Some(select) = &options.select_account
		&& better_auth::db::schema::truthy(&select.should_redirect.call(vec![gate_arg(None)]).await?)
	{
		if prompt_none {
			return client_error(ctx, provider, &query, "account_selection_required", "End-User account selection is required");
		}
		return redirect_with_prompt(ctx, provider, PromptPage::SelectAccount, None, None).await;
	}
	if let Some(should_redirect) = options.signup.as_ref().and_then(|s| s.should_redirect.as_ref()) {
		let signup = should_redirect.call(vec![gate_arg(None)]).await?;
		if better_auth::db::schema::truthy(&signup) {
			if prompt_none {
				return client_error(ctx, provider, &query, "interaction_required", "End-User interaction is required");
			}
			let page = signup.as_str().map(String::from);
			return redirect_with_prompt(ctx, provider, PromptPage::Create, page, None).await;
		}
	}
	if !settings.post_login
		&& let Some(post_login) = &options.post_login
		&& better_auth::db::schema::truthy(&post_login.should_redirect.call(vec![gate_arg(Some(settings.is_post_login_continuation))]).await?)
	{
		if prompt_none {
			return client_error(ctx, provider, &query, "interaction_required", "End-User interaction is required");
		}
		return redirect_with_prompt(ctx, provider, PromptPage::PostLogin, None, None).await;
	}
	let session_id = session.session.get("id").map(better_auth::js::string).unwrap_or_default();
	if has_prompt("consent") {
		return redirect_with_prompt(ctx, provider, PromptPage::Consent, None, Some(&session_id)).await;
	}
	let user_id = session.user.get("id").map(better_auth::js::string).unwrap_or_default();
	let reference_id = consent_reference_id(provider, &session, &requested_scopes).await?;
	let grant = CodeGrant {
		query: query.clone(),
		user_id: user_id.clone(),
		session_id: session_id.clone(),
		auth_time: created_at,
		reference_id: reference_id.clone(),
		resource: requested_resources.clone(),
	};
	if client.get("skipConsent").is_some_and(better_auth::db::schema::truthy) {
		return redirect_with_authorization_code(ctx, provider, grant).await;
	}
	let consent = find_consent(ctx, &client_id, &user_id, reference_id.as_deref()).await?;
	let covered = consent.as_ref().is_some_and(|c| {
		let (scopes, claims, resources) = (str_list(c.get("scopes")), str_list(c.get("requestedUserInfoClaims")), str_list(c.get("resources")));
		requested_scopes.iter().all(|s| scopes.contains(s))
			&& requested_user_info_claims.iter().all(|c| claims.contains(c))
			&& requested_resources.iter().all(|r| resources.contains(r))
	});
	if !covered {
		if prompt_none {
			return client_error(ctx, provider, &query, "consent_required", "End-User consent is required");
		}
		return redirect_with_prompt(ctx, provider, PromptPage::Consent, None, Some(&session_id)).await;
	}
	redirect_with_authorization_code(ctx, provider, grant).await
}

/// What an authorization code stands for: `VerificationValue`.
struct CodeGrant {
	query: Map<String, Value>,
	user_id: String,
	session_id: String,
	/// The session's start, ms.
	auth_time: i64,
	reference_id: Option<String>,
	resource: Vec<String>,
}

/// `redirectWithAuthorizationCode`: stores a code for the grant and sends
/// the user back to the client with it.
async fn redirect_with_authorization_code(ctx: &mut Ctx, provider: &OAuthProvider, grant: CodeGrant) -> Result<Reply> {
	let code = better_auth::id::random_string(32, b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
	let iat = now_seconds();
	let exp = iat + provider.options().code_expires_in.unwrap_or(600);
	let mut value = json!({
		"type": "authorization_code",
		"query": grant.query,
		"userId": grant.user_id,
		"sessionId": grant.session_id,
		"authTime": grant.auth_time,
		"resource": grant.resource,
	});
	if let Some(reference) = &grant.reference_id {
		value["referenceId"] = json!(reference);
	}
	let identifier = store_token(provider, &code, TokenKind::AuthorizationCode).await?;
	let at = crate::utils::iso_at;
	let data = json!({
		"identifier": identifier,
		"updatedAt": at(iat),
		"expiresAt": at(exp),
		"value": value.to_string(),
		"createdAt": at(iat),
	});
	let scope = ctx.scope().clone();
	ctx.internal().create_verification_value(&scope, data.as_object().cloned().unwrap_or_default()).await?;
	let redirect_uri = grant.query.get("redirect_uri").and_then(Value::as_str).unwrap_or_default();
	let mut url = url::Url::parse(redirect_uri).map_err(|e| Error::internal(e.to_string()))?;
	better_auth::url::set_query_param(&mut url, "code", &code);
	if let Some(state) = grant.query.get("state").and_then(Value::as_str).filter(|s| !s.is_empty()) {
		better_auth::url::set_query_param(&mut url, "state", state);
	}
	better_auth::url::set_query_param(&mut url, "iss", &issuer(&ctx.auth, provider));
	handle_redirect(ctx, url.as_str())
}

/// `redirectWithPromptCode`: sends the user to the page for `page`, with
/// the signed authorization query.
async fn redirect_with_prompt(
	ctx: &mut Ctx,
	provider: &OAuthProvider,
	page: PromptPage,
	custom_page: Option<String>,
	session_id: Option<&str>,
) -> Result<Reply> {
	let options = provider.options();
	// Only a consent redirect is past the post-login gate, so only it attests
	// that the gate was cleared, for this session.
	let cleared = if page == PromptPage::Consent && options.post_login.is_some() { session_id } else { None };
	let signed = sign_params(ctx, provider, cleared);
	let path = match page {
		PromptPage::SelectAccount => options.select_account.as_ref().and_then(|s| s.page.clone()).unwrap_or_else(|| options.login_page.clone()),
		PromptPage::PostLogin => match &options.post_login {
			Some(post_login) => post_login.page.clone(),
			None => {
				return Err(ApiError::new("INTERNAL_SERVER_ERROR", Some(json!({ "error_description": "postLogin should have been defined" }))).into());
			}
		},
		PromptPage::Consent => options.consent_page.clone(),
		PromptPage::Create => options.signup.as_ref().and_then(|s| s.page.clone()).unwrap_or_else(|| options.login_page.clone()),
		PromptPage::Login => options.login_page.clone(),
	};
	let url = format!("{}?{signed}", custom_page.unwrap_or(path));
	handle_redirect(ctx, &url)
}

/// `signParams`: the authorization query, expiring with the code lifetime,
/// stamped with when it was signed and the parameters signed, and signed
/// with the server's secret.
fn sign_params(ctx: &Ctx, provider: &OAuthProvider, post_login_cleared_for_session: Option<&str>) -> String {
	let issued_at = better_auth::runtime::now_ms();
	let exp = issued_at.div_euclid(1000) + provider.options().code_expires_in.unwrap_or(600);
	let mut params = Params::from_map(&ctx.query.as_object().cloned().unwrap_or_default());
	params.set("exp", &exp.to_string());
	params.set(ISSUED_AT_PARAM, &issued_at.to_string());
	params.delete("sig");
	params.delete(POST_LOGIN_CLEARED_PARAM);
	if let Some(session) = post_login_cleared_for_session {
		params.set(POST_LOGIN_CLEARED_PARAM, session);
	}
	params.name_signed_parameters();
	let signature = better_auth::crypto::make_signature(&canonicalize(&params.0), &ctx.auth.secret);
	params.set("sig", &signature);
	params.to_query()
}

/// Runs `/oauth2/authorize` for the query in `ctx.query`, through the
/// plugins' hooks, from a step that resumed the flow (`runOAuth2Authorize`).
/// `accept_json` answers with `{ redirect, url }` instead of a 302.
pub async fn run_authorize(ctx: &mut Ctx, settings: AuthorizeSettings, accept_json: bool) -> Result<Reply> {
	let endpoint = endpoint();
	let mut sub = ctx.sub(&endpoint, &ctx.method, Some(ctx.query.clone()));
	sub.session = ctx.session.clone();
	if accept_json {
		let mut headers = sub.headers.clone().unwrap_or_default();
		headers.insert("accept", http::HeaderValue::from_static("application/json"));
		sub.set_headers(headers);
	}
	settings.set(&mut sub);
	let output = better_auth::api::dispatch_ctx(sub).await?;
	better_auth::api::merge_response_headers(&mut ctx.response_headers, &output.headers);
	output.result.map_err(Error::from)
}

/// `/oauth2/authorize`, GET or a form POST.
pub fn endpoint() -> Endpoint {
	Endpoint {
		allowed_media_types: Some(&["application/x-www-form-urlencoded"]),
		openapi: Some(crate::openapi("oauth2Authorize")),
		..Endpoint::new("oauth2Authorize", "/oauth2/authorize", &["GET", "POST"], |ctx| boxed(authorize_endpoint(ctx)))
	}
}
