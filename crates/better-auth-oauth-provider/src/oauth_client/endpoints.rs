//! The client management handlers, `oauthClient/endpoints.ts` upstream.

use better_auth::api::{Ctx, Reply};
use better_auth::db::{FindMany, Record, SessionWithUser, Where};
use better_auth::{ApiError, Error, Result};
use serde_json::{Map, Value, json};

use super::client_credentials::{normalize_client_credentials_scopes, validate_client_credentials_scopes};
use super::privileges::{ClientAction, assert_client_privileges};
use crate::OAuthProvider;
use crate::register::{CheckSettings, RegistrationSource, check_oauth_client, oauth_to_schema, schema_to_oauth};
use crate::schema::CLIENT;
use crate::utils::{assert_not_trusted_client, client_reference, generate_client_secret, get_client, owns_client, store_client_secret};

/// `NOT_FOUND`, `{ error_description, error: "not_found" }`.
pub fn not_found(description: &str) -> Error {
	ApiError::new("NOT_FOUND", Some(json!({ "error_description": description, "error": "not_found" }))).into()
}

fn unauthorized() -> Error {
	ApiError::new("UNAUTHORIZED", None).into()
}

/// A client in its wire form, without its (stored) secret.
fn without_secret(client: &Record) -> Result<Map<String, Value>> {
	let mut out = schema_to_oauth(client)?;
	better_auth::db::take(&mut out, "client_secret");
	Ok(out)
}

fn ceiling(client: &Record) -> Value {
	client.get("clientCredentialsScopes").filter(|v| v.is_array()).cloned().unwrap_or_else(|| json!([]))
}

/// The client `client_id` names, which the signed-in user must own.
async fn owned_client(ctx: &mut Ctx, provider: &OAuthProvider, session: &SessionWithUser, client_id: &str) -> Result<Record> {
	let client = get_client(ctx, provider, client_id).await?.ok_or_else(|| not_found("client not found"))?;
	if !owns_client(provider, session, &client).await? {
		return Err(unauthorized());
	}
	Ok(client)
}

/// The session, after `clientPrivileges` allowed `action`.
async fn authorized(ctx: &mut Ctx, provider: &OAuthProvider, action: ClientAction, client_id: Option<&str>) -> Result<SessionWithUser> {
	let session = ctx.session_from_ctx(false, false).await?;
	assert_client_privileges(ctx, provider, session.as_ref(), action, client_id).await?;
	session.ok_or_else(unauthorized)
}

fn body_client_id(ctx: &Ctx) -> String {
	ctx.body_str("client_id").unwrap_or_default().to_string()
}

/// `GET /oauth2/get-client`.
pub async fn get_client_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let client_id = ctx.query_str("client_id").unwrap_or_default().to_string();
	let session = authorized(ctx, provider, ClientAction::Read, Some(&client_id)).await?;
	let client = owned_client(ctx, provider, &session, &client_id).await?;
	ctx.json(Value::Object(without_secret(&client)?))
}

/// The client fields any signed-in user may see, for login and consent
/// pages.
pub async fn get_client_public_endpoint(ctx: &mut Ctx, client_id: &str) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let client = get_client(ctx, provider, client_id).await?.ok_or_else(|| not_found("client not found"))?;
	if client.get("disabled").is_some_and(better_auth::db::schema::truthy) {
		return Err(not_found("client not found"));
	}
	let public: Record = ["clientId", "name", "uri", "contacts", "icon", "tos", "policy"]
		.iter()
		.filter_map(|k| client.get(*k).map(|v| (k.to_string(), v.clone())))
		.collect();
	ctx.json(Value::Object(schema_to_oauth(&public)?))
}

/// `GET /oauth2/get-clients`: the user's clients, or with
/// `clientReference` its reference's.
pub async fn get_clients_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let session = authorized(ctx, provider, ClientAction::List, None).await?;
	let owner = match client_reference(provider, &session).await? {
		Some(reference) => Where::eq("referenceId", reference),
		None => match session.user.get("id").and_then(Value::as_str).filter(|id| !id.is_empty()) {
			Some(user_id) => Where::eq("userId", user_id),
			None => return Err(ApiError::msg("BAD_REQUEST", "either user_id or reference_id must be provided").into()),
		},
	};
	let rows = ctx.scope().adapter().find_many(FindMany { model: CLIENT.into(), r#where: vec![owner], ..Default::default() }).await?;
	let clients = rows.iter().map(without_secret).collect::<Result<Vec<_>>>()?;
	ctx.json(json!(clients))
}

/// `POST /oauth2/delete-client`.
pub async fn delete_client_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let client_id = body_client_id(ctx);
	let session = authorized(ctx, provider, ClientAction::Delete, Some(&client_id)).await?;
	assert_not_trusted_client(provider, &client_id).await?;
	owned_client(ctx, provider, &session, &client_id).await?;
	ctx.scope().adapter().delete(CLIENT, &[Where::eq("clientId", client_id.as_str())]).await?;
	ctx.json(Value::Null)
}

/// `updateClientEndpoint`: a client's owner changes its metadata. An
/// administrator may also set the client credentials scope ceiling, even
/// of a client someone else owns when that is all the update does.
pub async fn update_client_endpoint(ctx: &mut Ctx, admin: bool) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let client_id = body_client_id(ctx);
	let session = authorized(ctx, provider, ClientAction::Update, Some(&client_id)).await?;
	assert_not_trusted_client(provider, &client_id).await?;
	let client = get_client(ctx, provider, &client_id).await?.ok_or_else(|| not_found("client not found"))?;
	let mut updates = ctx.body.get("update").and_then(Value::as_object).cloned().unwrap_or_default();
	let raw_ceiling = better_auth::db::take(&mut updates, "client_credentials_scopes");
	let owns = owns_client(provider, &session, &client).await?;
	let cross_owner_ceiling = !owns && admin && raw_ceiling.is_some() && updates.is_empty();
	if !owns && !cross_owner_ceiling {
		return Err(unauthorized());
	}
	if cross_owner_ceiling {
		assert_client_privileges(ctx, provider, Some(&session), ClientAction::ConfigureClientCredentialsScopes, Some(&client_id)).await?;
	}
	if updates.is_empty() && raw_ceiling.is_none() {
		let mut response = without_secret(&client)?;
		if admin {
			response.insert("client_credentials_scopes".into(), ceiling(&client));
		}
		return ctx.json(Value::Object(response));
	}
	let list = |v: Option<&Value>| v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>());
	let final_grants = list(updates.get("grant_types")).or_else(|| list(client.get("grantTypes"))).unwrap_or_default();
	let final_auth_method =
		updates.get("token_endpoint_auth_method").or_else(|| client.get("tokenEndpointAuthMethod")).and_then(Value::as_str).map(String::from);
	let new_ceiling =
		raw_ceiling.as_ref().map(|raw| normalize_client_credentials_scopes(raw.as_array().into_iter().flatten().filter_map(Value::as_str)));
	if let Some(new_ceiling) = &new_ceiling {
		validate_client_credentials_scopes(provider, new_ceiling, &final_grants, final_auth_method.as_deref())?;
		if !new_ceiling.is_empty() && !cross_owner_ceiling {
			assert_client_privileges(ctx, provider, Some(&session), ClientAction::ConfigureClientCredentialsScopes, Some(&client_id)).await?;
		}
	}
	// A discovered client is checked against the rules it registered under.
	let mut merged = schema_to_oauth(&client)?;
	merged.extend(updates.clone());
	let discovery_id = client.get("clientDiscoveryId").and_then(Value::as_str).map(String::from);
	let settings = CheckSettings {
		source: discovery_id.as_ref().map(|_| RegistrationSource::ClientMetadataDocument),
		client_discovery_id: discovery_id.as_deref(),
	};
	check_oauth_client(ctx, provider, &merged, settings).await?;

	let mut changes = oauth_to_schema(&updates);
	if !final_grants.iter().any(|g| g == "client_credentials") || final_auth_method.as_deref() == Some("none") {
		changes.insert("clientCredentialsScopes".into(), json!([]));
	} else if let Some(new_ceiling) = &new_ceiling {
		changes.insert("clientCredentialsScopes".into(), json!(new_ceiling));
	}
	// Switching methods clears the old method's credentials; leaving
	// private_key_jwt issues a secret so the client is not left without one.
	if let Some(method) = updates.get("token_endpoint_auth_method").and_then(Value::as_str).filter(|m| !m.is_empty()) {
		if method == "private_key_jwt" {
			changes.insert("clientSecret".into(), Value::Null);
		} else {
			changes.insert("jwks".into(), Value::Null);
			changes.insert("jwksUri".into(), Value::Null);
			if !changes.get("clientSecret").is_some_and(better_auth::db::schema::truthy) {
				let secret = generate_client_secret(provider).await?;
				changes.insert("clientSecret".into(), json!(store_client_secret(ctx, provider, &secret).await?));
			}
		}
	}
	// A discovered client's `updatedAt` is when its document was last
	// checked, which bounds how long it may be served stale.
	if discovery_id.is_none() {
		changes.insert("updatedAt".into(), json!(crate::utils::iso_at(better_auth::runtime::now_ms().div_euclid(1000))));
	}
	let updated = ctx.scope().adapter().update(CLIENT, &[Where::eq("clientId", client_id.as_str())], changes).await?;
	let Some(updated) = updated else {
		return Err(ApiError::new(
			"INTERNAL_SERVER_ERROR",
			Some(json!({ "error_description": "unable to update client", "error": "invalid_client" })),
		)
		.into());
	};
	let mut response = without_secret(&updated)?;
	if admin {
		response.insert("client_credentials_scopes".into(), ceiling(&updated));
	}
	ctx.json(Value::Object(response))
}

/// `POST /oauth2/client/rotate-secret`: a new secret for a confidential
/// client, returned once.
pub async fn rotate_client_secret_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let client_id = body_client_id(ctx);
	let session = authorized(ctx, provider, ClientAction::Rotate, Some(&client_id)).await?;
	assert_not_trusted_client(provider, &client_id).await?;
	let client = owned_client(ctx, provider, &session, &client_id).await?;
	let has_secret = client.get("clientSecret").is_some_and(better_auth::db::schema::truthy);
	if client.get("tokenEndpointAuthMethod").and_then(Value::as_str) == Some("none") || !has_secret {
		return Err(ApiError::new(
			"BAD_REQUEST",
			Some(
				json!({ "error_description": "secret rotation is only available for clients using client_secret authentication", "error": "invalid_client" }),
			),
		)
		.into());
	}
	let secret = generate_client_secret(provider).await?;
	let stored = store_client_secret(ctx, provider, &secret).await?;
	let now = crate::utils::iso_at(better_auth::runtime::now_ms().div_euclid(1000));
	let change: Record = json!({ "clientSecret": stored, "updatedAt": now }).as_object().cloned().unwrap_or_default();
	let updated = ctx.scope().adapter().update(CLIENT, &[Where::eq("clientId", client_id.as_str())], change).await?;
	let Some(mut updated) = updated else {
		return Err(ApiError::new(
			"INTERNAL_SERVER_ERROR",
			Some(json!({ "error_description": "unable to update client", "error": "invalid_client" })),
		)
		.into());
	};
	let prefix = provider.options().prefix.client_secret.clone().unwrap_or_default();
	updated.insert("clientSecret".into(), json!(format!("{prefix}{secret}")));
	ctx.json(Value::Object(schema_to_oauth(&updated)?))
}
