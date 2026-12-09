//! The consent management handlers, `oauthConsent/endpoints.ts` upstream:
//! a user reads, narrows and revokes the consents they gave.

use better_auth::api::{Ctx, Reply};
use better_auth::db::{FindMany, Record, SessionWithUser, Where};
use better_auth::{ApiError, Error, Result};
use serde_json::{Value, json};

use crate::oauth_client::endpoints::not_found;
use crate::schema::CONSENT;
use crate::utils::get_client;

fn unauthorized() -> Error {
	ApiError::new("UNAUTHORIZED", None).into()
}

async fn session(ctx: &mut Ctx) -> Result<SessionWithUser> {
	ctx.session_from_ctx(false, false).await?.ok_or_else(unauthorized)
}

/// The consent `id` names, which must be the signed-in user's.
async fn own_consent(ctx: &Ctx, session: &SessionWithUser, id: &str) -> Result<Record> {
	if id.is_empty() {
		return Err(not_found("missing id parameter"));
	}
	let consent = ctx.scope().adapter().find_one(CONSENT, &[Where::eq("id", id)], None).await?.ok_or_else(|| not_found("no consent"))?;
	if consent.get("userId") != session.user.get("id") {
		return Err(unauthorized());
	}
	Ok(consent)
}

/// `GET /oauth2/get-consent`.
pub async fn get_consent_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let session = session(ctx).await?;
	let id = ctx.query_str("id").unwrap_or_default().to_string();
	let consent = own_consent(ctx, &session, &id).await?;
	ctx.json(Value::Object(consent))
}

/// `GET /oauth2/get-consents`.
pub async fn get_consents_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let session = session(ctx).await?;
	let user_id = session.user.get("id").cloned().unwrap_or(Value::Null);
	let query = FindMany { model: CONSENT.into(), r#where: vec![Where::eq("userId", user_id)], ..Default::default() };
	let consents = ctx.scope().adapter().find_many(query).await?;
	ctx.json(json!(consents))
}

/// `POST /oauth2/delete-consent`.
pub async fn delete_consent_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let session = session(ctx).await?;
	let id = ctx.body_str("id").unwrap_or_default().to_string();
	own_consent(ctx, &session, &id).await?;
	ctx.scope().adapter().delete(CONSENT, &[Where::eq("id", id.as_str())]).await?;
	ctx.json(Value::Null)
}

/// `POST /oauth2/update-consent`: the scopes must be ones the client may
/// hold.
pub async fn update_consent_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let session = session(ctx).await?;
	let id = ctx.body_str("id").unwrap_or_default().to_string();
	let consent = own_consent(ctx, &session, &id).await?;
	let client_id = consent.get("clientId").and_then(Value::as_str).unwrap_or_default().to_string();
	let client = get_client(ctx, provider, &client_id).await?.ok_or_else(|| not_found("client not found"))?;
	let allowed: Vec<String> = match client.get("scopes").and_then(Value::as_array) {
		Some(scopes) => scopes.iter().filter_map(Value::as_str).map(String::from).collect(),
		None => provider.options().scopes.clone().unwrap_or_default(),
	};
	let updates = ctx.body.get("update").and_then(Value::as_object).cloned().unwrap_or_default();
	let scopes = updates.get("scopes").and_then(Value::as_array);
	if scopes.is_some_and(|s| !s.iter().all(|scope| scope.as_str().is_some_and(|scope| allowed.iter().any(|a| a == scope)))) {
		let owner = client
			.get("referenceId")
			.filter(|v| !v.is_null())
			.or_else(|| client.get("userId").filter(|v| !v.is_null()))
			.map(better_auth::js::string)
			.unwrap_or_else(|| "undefined".into());
		return Err(ApiError::new(
			"BAD_REQUEST",
			Some(json!({ "error_description": format!("unable to provide scopes to {owner}"), "error": "invalid_request" })),
		)
		.into());
	}
	let mut change = updates;
	change.insert("updatedAt".into(), json!(crate::utils::iso_at(better_auth::runtime::now_ms().div_euclid(1000))));
	let updated = ctx.scope().adapter().update(CONSENT, &[Where::eq("id", id.as_str())], change).await?;
	ctx.json(updated.map(Value::Object).unwrap_or(Value::Null))
}
