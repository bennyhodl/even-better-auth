//! The UserInfo endpoint (OIDC Core §5.3), `userinfo.ts` upstream.

use better_auth::api::{Ctx, Reply};
use better_auth::oauth2::dpop::{self, AuthReplayStore, Authorization, DpopError, SIGNING_ALGORITHMS as DPOP_SIGNING_ALGORITHMS, Scheme};
use better_auth::{ApiError, Error, Result};
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::claims::pick_claims;
use crate::extensions::{ClaimTarget, UserInfoClaimInput, collect_extension_claims, has_user_info_claim_extension};
use crate::introspect::require_active_access_token;
use crate::standard_claims::{STANDARD_CLAIMS, resolve};
use crate::token::endpoint_url;
use crate::utils::{get_client, oauth_error, resolve_subject_identifier};
use better_auth::oauth2::challenge::dpop_challenge;

/// `userNormalClaims`: `sub`, and each standard claim whose scope was
/// granted or that `claims.userinfo` named.
fn standard_claims(user: &Map<String, Value>, scopes: &[String], requested: &[String]) -> Map<String, Value> {
	let mut claims = Map::new();
	if let Some(id) = user.get("id").filter(|v| !v.is_null()) {
		claims.insert("sub".into(), id.clone());
	}
	for (name, scope) in STANDARD_CLAIMS {
		if (scopes.iter().any(|s| s == scope) || requested.iter().any(|r| r == name))
			&& let Some(value) = resolve(name, user)
		{
			claims.insert(name.into(), value);
		}
	}
	claims
}

/// The exposed headers with `WWW-Authenticate` added, keeping those the
/// response already exposes.
fn expose_challenge_header(ctx: &Ctx) -> String {
	let mut names: Vec<String> = ctx
		.response_headers
		.get_all("access-control-expose-headers")
		.iter()
		.filter_map(|v| v.to_str().ok())
		.flat_map(|v| v.split(','))
		.map(|n| n.trim().to_string())
		.filter(|n| !n.is_empty())
		.collect();
	if !names.iter().any(|n| n.eq_ignore_ascii_case("WWW-Authenticate")) {
		names.push("WWW-Authenticate".into());
	}
	names.join(", ")
}

/// A 401 carrying `challenge`, exposed to cross-origin callers.
fn unauthorized(ctx: &Ctx, error: &str, description: &str, challenge: &str) -> Error {
	let mut e = ApiError::new("UNAUTHORIZED", Some(json!({ "error": error, "error_description": description })));
	if let Ok(v) = challenge.parse() {
		e.headers.insert("www-authenticate", v);
	}
	if let Ok(v) = expose_challenge_header(ctx).parse() {
		e.headers.insert("access-control-expose-headers", v);
	}
	e.into()
}

fn dpop_unauthorized(ctx: &Ctx, provider: &OAuthProvider, error: &str, description: &str) -> Result<Error> {
	let algorithms = provider.options().dpop.as_ref().and_then(|d| d.signing_algorithms.clone());
	Ok(unauthorized(ctx, error, description, &dpop_challenge(error, Some(description), algorithms.as_deref(), None)?))
}

/// `getUserInfoAccessToken`: the token of the `Authorization` header, or of
/// a POST's `access_token`, not both.
fn access_token_authorization(ctx: &Ctx) -> Result<Option<Authorization>> {
	let header = dpop::parse_authorization(ctx.header("authorization"));
	let posted = ctx.request.as_ref().filter(|r| r.method == "POST").and_then(|_| ctx.body_str("access_token")).filter(|t| !t.is_empty());
	if header.is_some() && posted.is_some() {
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "Multiple access token transport methods are not allowed"));
	}
	Ok(header.or_else(|| posted.map(|token| Authorization { scheme: Scheme::Bearer, token: token.to_string() })))
}

/// `GET|POST /oauth2/userinfo`. Every 401 carries a challenge: `DPoP` for
/// a DPoP-bound token or presentation, else `Bearer`; a request without a
/// token is offered both.
pub async fn user_info_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let options = provider.options();
	let authorization = access_token_authorization(ctx)?;
	let Some(authorization) = authorization.filter(|a| !a.token.is_empty()) else {
		let algorithms = options
			.dpop
			.as_ref()
			.and_then(|d| d.signing_algorithms.clone())
			.unwrap_or_else(|| DPOP_SIGNING_ALGORITHMS.iter().map(|a| a.to_string()).collect());
		return Err(unauthorized(ctx, "invalid_request", "access token not found", &format!("Bearer, DPoP algs=\"{}\"", algorithms.join(" "))));
	};
	let uses_dpop = authorization.scheme == Scheme::DPoP;
	let validated = match require_active_access_token(ctx, provider, &authorization.token, None).await {
		Ok(validated) => validated,
		Err(Error::Api(e)) if e.status.code() == 401 => {
			let body = e.body.clone().unwrap_or(Value::Null);
			let code = body.get("error").and_then(Value::as_str).unwrap_or("invalid_token").to_string();
			let description = body.get("error_description").and_then(Value::as_str).map(String::from).unwrap_or_else(|| e.message());
			if uses_dpop {
				return Err(dpop_unauthorized(ctx, provider, &code, &description)?);
			}
			let challenge = e.headers.get("www-authenticate").and_then(|v| v.to_str().ok()).unwrap_or("Bearer error=\"invalid_token\"").to_string();
			return Err(unauthorized(ctx, &code, &description, &challenge));
		}
		Err(e) => return Err(e),
	};
	let jwt = validated.payload;
	// The proof names the method; without an HTTP request a bound token's
	// binding cannot be checked, so it fails closed.
	if dpop::confirmation_jkt(jwt.get("cnf")).is_some() && ctx.request.is_none() {
		return Err(dpop_unauthorized(ctx, provider, "invalid_token", "DPoP-bound access token requires an HTTP request context")?);
	}
	let method = ctx.request.as_ref().map(|r| r.method.clone()).unwrap_or_else(|| "GET".into());
	let url = endpoint_url(ctx, "/oauth2/userinfo");
	let algorithms = options.dpop.as_ref().and_then(|d| d.signing_algorithms.clone());
	let store = AuthReplayStore { auth: &ctx.auth, scope: ctx.scope() };
	let bound = dpop::enforce_binding(dpop::Binding {
		payload: &jwt,
		authorization: &authorization,
		proof_jwt: ctx.header("dpop"),
		method: &method,
		url: &url,
		replay_store: Some(&store),
		proof_max_age: options.dpop.as_ref().and_then(|d| d.proof_max_age_seconds),
		signing_algorithms: algorithms.as_deref(),
	})
	.await;
	match bound {
		Ok(()) => {}
		Err(DpopError::Server(e)) => return Err(e),
		Err(e) => return Err(dpop_unauthorized(ctx, provider, e.code(), &e.message())?),
	}
	let scopes: Vec<String> = jwt.get("scope").and_then(Value::as_str).map(|s| s.split(' ').map(String::from).collect()).unwrap_or_default();
	if !scopes.iter().any(|s| s == "openid") {
		return Err(oauth_error("BAD_REQUEST", "invalid_scope", "Missing required scope"));
	}
	let Some(sub) = jwt.get("sub").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from) else {
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "user not found"));
	};
	let scope = ctx.scope().clone();
	let Some(user) = ctx.internal().find_user_by_id(&scope, &sub).await? else {
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "user not found"));
	};
	let requested = validated.requested_user_info_claims;
	let mut base = standard_claims(&user, &scopes, &requested);
	let client_id = jwt.get("client_id").or_else(|| jwt.get("azp")).and_then(Value::as_str).map(String::from);
	// The client is loaded only when something needs it: pairwise subjects
	// or a UserInfo claim extension.
	let client = match client_id.filter(|_| options.pairwise_secret.is_some() || has_user_info_claim_extension(provider)) {
		Some(client_id) => get_client(ctx, provider, &client_id).await?,
		None => None,
	};
	if options.pairwise_secret.is_some()
		&& let Some(client) = &client
	{
		base.insert("sub".into(), json!(resolve_subject_identifier(&sub, client, provider)?));
	}
	let extension_claims = if scopes.is_empty() {
		Map::new()
	} else {
		let input = UserInfoClaimInput { user: &user, scopes: &scopes, jwt: &jwt, client: client.as_ref(), requested_claims: &requested };
		collect_extension_claims(ctx, provider, ClaimTarget::UserInfo(&input)).await?
	};
	let custom = match &options.custom_user_info_claims {
		Some(f) if !scopes.is_empty() => f
			.call(vec![json!({ "user": user, "scopes": scopes, "jwt": jwt, "requestedClaims": requested })])
			.await?
			.as_object()
			.cloned()
			.unwrap_or_default(),
		_ => Map::new(),
	};
	let sub = base.get("sub").cloned();
	let mut response = base.clone();
	response.extend(pick_claims(&extension_claims, Some(&base)));
	response.extend(pick_claims(&custom, None));
	match sub {
		Some(sub) => response.insert("sub".into(), sub),
		None => better_auth::db::take(&mut response, "sub"),
	};
	ctx.json(Value::Object(response))
}
