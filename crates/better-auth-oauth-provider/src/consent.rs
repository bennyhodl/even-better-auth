//! The consent and continuation steps of an authorization, `consent.ts`
//! and `continue.ts` upstream: the pages the provider sent the user to
//! post the signed query back, and the authorization resumes.

use better_auth::api::{Ctx, Reply};
use better_auth::db::Where;
use better_auth::{ApiError, Result};
use serde_json::{Value, json};

use crate::authorize::{ResponseMode, error_url, format_error_url, issuer, resolve_trusted_redirect_uri, run_authorize};
use crate::claims_request;
use crate::schema::CONSENT;
use crate::signed_query::Params;
use crate::standard_claims::supported_claims;
use crate::state::{AuthorizeSettings, OAuthRequestState};
use crate::utils::{consent_reference_id, find_consent, is_session_fresh_for_signed_query, iso_at, now_seconds, oauth_error, parse_prompt};

fn missing_query() -> better_auth::Error {
	oauth_error("BAD_REQUEST", "invalid_request", "missing oauth query")
}

/// The authorization query the signed `oauth_query` carried.
fn signed_query(ctx: &Ctx) -> Result<(OAuthRequestState, Params)> {
	let state = OAuthRequestState::get(ctx).unwrap_or_default();
	let query = state.query.clone().filter(|q| !q.is_empty()).ok_or_else(missing_query)?;
	Ok((state, Params::parse(&query)))
}

/// `POST /oauth2/consent`: records the user's decision. A denial goes to
/// the client as `access_denied`; an approval stores the consent (for the
/// scopes and claims accepted, which may be fewer than requested) and
/// resumes the authorization for its code.
pub async fn consent_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let (state, mut query) = signed_query(ctx)?;
	let original_scopes: Vec<String> = query.get("scope").map(|s| s.split(' ').map(String::from).collect()).unwrap_or_default();
	let supported = supported_claims(provider.options());
	let original_claims = query.get("claims").map(|c| json!(c));
	let original_user_info_claims = claims_request::requested_user_info_claims(original_claims.as_ref(), Some(&supported));
	let Some(client_id) = query.get("client_id").filter(|c| !c.is_empty()).map(String::from) else {
		return Err(oauth_error("BAD_REQUEST", "invalid_client", "client_id is required"));
	};
	let requested_scopes: Option<Vec<String>> = ctx.body_str("scope").map(|s| s.split(' ').map(String::from).collect());
	if let Some(requested) = &requested_scopes
		&& !requested.iter().all(|s| original_scopes.contains(s))
	{
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "Scope not originally requested"));
	}
	let accepted_claims = ctx.body.get("claims").filter(|c| !c.is_null()).cloned();
	let accepted_user_info_claims = match &accepted_claims {
		Some(claims) => claims_request::requested_user_info_claims(Some(claims), Some(&supported)),
		None => original_user_info_claims.clone(),
	};
	if accepted_claims.is_some() && !accepted_user_info_claims.iter().all(|c| original_user_info_claims.contains(c)) {
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "Claim not originally requested"));
	}

	if ctx.body.get("accept") != Some(&Value::Bool(true)) {
		let redirect_uri = query.get("redirect_uri").map(String::from);
		let trusted = resolve_trusted_redirect_uri(ctx, provider, Some(&client_id), redirect_uri.as_deref()).await;
		let url = match trusted {
			Some(uri) => format_error_url(
				&uri,
				"access_denied",
				"User denied access",
				query.get("state"),
				Some(&issuer(&ctx.auth, provider)),
				ResponseMode::Query,
			),
			None => error_url(ctx, "access_denied", "User denied access"),
		};
		return ctx.json(json!({ "redirect": true, "url": url }));
	}

	let session = ctx.session_from_ctx(false, false).await?.ok_or_else(|| ApiError::new("UNAUTHORIZED", None))?;
	let prompts = parse_prompt(query.get("prompt").unwrap_or_default());
	let login_prompt = prompts.contains(&"login");
	let satisfied_login = login_prompt && is_session_fresh_for_signed_query(session.session.get("createdAt"), state.signed_query_issued_at);
	if login_prompt && !satisfied_login {
		ctx.query = Value::Object(query.to_map());
		return run_authorize(ctx, AuthorizeSettings::default(), true).await;
	}

	let scopes = requested_scopes.unwrap_or(original_scopes);
	let user_id = session.user.get("id").map(better_auth::js::string).unwrap_or_default();
	let reference_id = consent_reference_id(provider, &session, &scopes).await?;
	let found = find_consent(ctx, &client_id, &user_id, reference_id.as_deref()).await?;
	let now = iso_at(now_seconds());
	let resources = query.get_all("resource");
	let resources = (!resources.is_empty()).then_some(resources);
	let db = ctx.scope().adapter().clone();
	match found.as_ref().and_then(|f| f.get("id")).filter(|id| better_auth::db::schema::truthy(id)) {
		Some(id) => {
			let mut update = json!({
				"scopes": scopes,
				"requestedUserInfoClaims": accepted_user_info_claims,
				"updatedAt": now,
			});
			if let Some(resources) = &resources {
				update["resources"] = json!(resources);
			}
			db.update(CONSENT, &[Where::eq("id", id.clone())], update.as_object().cloned().unwrap_or_default()).await?;
		}
		None => {
			let mut consent = json!({
				"clientId": client_id,
				"userId": user_id,
				"scopes": scopes,
				"requestedUserInfoClaims": accepted_user_info_claims,
				"createdAt": now,
				"updatedAt": now,
			});
			if let Some(resources) = &resources {
				consent["resources"] = json!(resources);
			}
			if let Some(reference) = &reference_id {
				consent["referenceId"] = json!(reference);
			}
			db.create(CONSENT, consent.as_object().cloned().unwrap_or_default(), false).await?;
		}
	}

	if ctx.body_str("scope").is_some() {
		query.set("scope", &scopes.join(" "));
	}
	if accepted_claims.is_some() {
		match claims_request::filter_user_info_claims(original_claims.as_ref(), &accepted_user_info_claims) {
			Some(filtered) => query.set("claims", &Value::Object(filtered).to_string()),
			None => query.delete("claims"),
		}
	}
	let mut next = query.without_prompt("consent");
	if satisfied_login {
		next = next.without_prompt("login");
		next.delete("max_age");
	}
	ctx.query = Value::Object(next.to_map());
	let session_id = session.session.get("id").map(better_auth::js::string);
	let cleared = state.post_login_cleared_for_session.is_some() && state.post_login_cleared_for_session == session_id;
	run_authorize(ctx, AuthorizeSettings { post_login: cleared, ..Default::default() }, true).await
}

/// `POST /oauth2/continue`: resumes an authorization after account
/// selection, sign-up, or the post-login page.
pub async fn continue_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let flag = |key: &str| ctx.body.get(key) == Some(&Value::Bool(true));
	let (selected, created, post_login) = (flag("selected"), flag("created"), flag("postLogin"));
	if !selected && !created && !post_login {
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "Missing parameters"));
	}
	let (state, query) = signed_query(ctx)?;
	if selected {
		ctx.query = Value::Object(query.without_prompt("select_account").to_map());
		return run_authorize(ctx, AuthorizeSettings::default(), true).await;
	}
	if created {
		ctx.query = Value::Object(query.without_prompt("create").to_map());
		return run_authorize(ctx, AuthorizeSettings::default(), true).await;
	}
	ctx.query = Value::Object(query.to_map());
	// `postLogin: true` only picks this branch; it does not prove the gate
	// was passed. Only the server's marker in the signed query does, and
	// without it the gate runs again for the live session.
	let session = ctx.session_from_ctx(false, false).await?;
	let session_id = session.and_then(|s| s.session.get("id").map(better_auth::js::string));
	let cleared = state.post_login_cleared_for_session.is_some() && state.post_login_cleared_for_session == session_id;
	run_authorize(ctx, AuthorizeSettings { post_login: cleared, is_post_login_continuation: true, ..Default::default() }, true).await
}
