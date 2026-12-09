//! The resource administration handlers, `oauthResource/endpoints.ts`
//! upstream.

use better_auth::api::{Ctx, Reply};
use better_auth::db::{Record, SessionWithUser, Where};
use better_auth::{ApiError, Error, Result};
use serde_json::{Value, json};

use super::privileges::{ResourceAction, assert_resource_privileges};
use crate::OAuthProvider;
use crate::resources::{assert_identifier_valid, invalidate_resource_cache, resource_row};
use crate::schema::{CLIENT, CLIENT_RESOURCE, RESOURCE};
use crate::types::OAuthResourceInput;
use crate::utils::oauth_error;

/// The fields an update may change; the identifier is the key.
const UPDATABLE: [&str; 10] = [
	"name",
	"accessTokenTtl",
	"refreshTokenTtl",
	"signingAlgorithm",
	"signingKeyId",
	"allowedScopes",
	"customClaims",
	"dpopBoundAccessTokensRequired",
	"disabled",
	"metadata",
];

fn not_found(description: String) -> Error {
	ApiError::new("NOT_FOUND", Some(json!({ "error": "not_found", "error_description": description }))).into()
}

/// A path parameter decoded: the router leaves them encoded, and an
/// identifier is a URI. One that does not decode is looked up as it is.
fn param(ctx: &Ctx, name: &str) -> String {
	let raw = ctx.params.get(name).and_then(Value::as_str).unwrap_or_default();
	better_auth::url::decode_uri_component(raw).unwrap_or_else(|| raw.to_string())
}

async fn authorized(ctx: &mut Ctx, provider: &OAuthProvider, action: ResourceAction, resource_id: Option<&str>) -> Result<SessionWithUser> {
	let session = ctx.session_from_ctx(false, false).await?;
	assert_resource_privileges(ctx, provider, session.as_ref(), action, resource_id).await?;
	session.ok_or_else(|| ApiError::new("UNAUTHORIZED", None).into())
}

async fn find(ctx: &Ctx, provider: &OAuthProvider, identifier: &str) -> Result<Option<Record>> {
	ctx.scope().adapter().find_one(&provider.model(RESOURCE), &[Where::eq("identifier", identifier)], None).await
}

/// A failed insert the unique index refused.
fn is_duplicate(error: &Error) -> bool {
	let message = error.to_string().to_lowercase();
	message.contains("unique") || message.contains("duplicate") || better_auth::db::is_unique_violation(error)
}

/// `POST /admin/oauth2/resources`.
pub async fn create_resource_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	authorized(ctx, provider, ResourceAction::Create, None).await?;
	let input: OAuthResourceInput = serde_json::from_value(ctx.body.clone()).unwrap_or_default();
	if input.identifier.is_empty() {
		return Err(oauth_error("BAD_REQUEST", "invalid_request", "identifier is required"));
	}
	assert_identifier_valid(provider, &input.identifier).await?;
	let row = resource_row(&input, &better_auth::time::now_iso());
	let created = match ctx.scope().adapter().create(&provider.model(RESOURCE), row, false).await {
		Ok(created) => created,
		Err(e) if is_duplicate(&e) => {
			return Err(oauth_error("BAD_REQUEST", "invalid_request", format!("resource {} already exists", input.identifier)));
		}
		Err(e) => return Err(e),
	};
	invalidate_resource_cache(provider, &input.identifier);
	ctx.status = Some(201);
	ctx.json(Value::Object(created))
}

/// `GET /admin/oauth2/resources`.
pub async fn list_resources_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	authorized(ctx, provider, ResourceAction::List, None).await?;
	let rows = ctx.scope().adapter().find_many(better_auth::db::FindMany { model: provider.model(RESOURCE), ..Default::default() }).await?;
	ctx.json(json!(rows))
}

/// `GET /admin/oauth2/resources/:identifier`.
pub async fn get_resource_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let identifier = param(ctx, "identifier");
	authorized(ctx, provider, ResourceAction::Read, Some(&identifier)).await?;
	let row = find(ctx, provider, &identifier).await?.ok_or_else(|| not_found(format!("resource {identifier} not found")))?;
	ctx.json(Value::Object(row))
}

/// `PATCH /admin/oauth2/resources/:identifier`: changes only the fields
/// the body has.
pub async fn update_resource_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let identifier = param(ctx, "identifier");
	authorized(ctx, provider, ResourceAction::Update, Some(&identifier)).await?;
	if find(ctx, provider, &identifier).await?.is_none() {
		return Err(not_found(format!("resource {identifier} not found")));
	}
	let mut update = Record::new();
	update.insert("updatedAt".into(), json!(better_auth::time::now_iso()));
	for key in UPDATABLE {
		if let Some(value) = ctx.body.get(key) {
			update.insert(key.into(), value.clone());
		}
	}
	let by_identifier = [Where::eq("identifier", identifier.as_str())];
	ctx.scope().adapter().update(&provider.model(RESOURCE), &by_identifier, update).await?;
	invalidate_resource_cache(provider, &identifier);
	// An update need not return the row as stored: read it back.
	let refreshed = find(ctx, provider, &identifier).await?.ok_or_else(|| not_found(format!("resource {identifier} not found")))?;
	ctx.json(Value::Object(refreshed))
}

/// `DELETE /admin/oauth2/resources/:identifier`. Tokens already issued for
/// the resource stop verifying once its row is gone.
pub async fn delete_resource_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let identifier = param(ctx, "identifier");
	authorized(ctx, provider, ResourceAction::Delete, Some(&identifier)).await?;
	if find(ctx, provider, &identifier).await?.is_none() {
		return Err(not_found(format!("resource {identifier} not found")));
	}
	ctx.scope().adapter().delete(&provider.model(RESOURCE), &[Where::eq("identifier", identifier.as_str())]).await?;
	invalidate_resource_cache(provider, &identifier);
	ctx.json(json!({ "deleted": true }))
}

/// `POST /admin/oauth2/resources/:identifier/clients/:client_id`.
pub async fn link_client_resource_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let resource_id = param(ctx, "identifier");
	let client_id = param(ctx, "client_id");
	let session = ctx.session_from_ctx(false, false).await?;
	assert_resource_privileges(ctx, provider, session.as_ref(), ResourceAction::Link, Some(&resource_id)).await?;
	if find(ctx, provider, &resource_id).await?.is_none() {
		return Err(not_found(format!("resource {resource_id} not found")));
	}
	let db = ctx.scope().adapter().clone();
	if db.find_one(&provider.model(CLIENT), &[Where::eq("clientId", client_id.as_str())], None).await?.is_none() {
		return Err(not_found(format!("client {client_id} not found")));
	}
	// The compound unique index makes the optimistic insert safe.
	let link = json!({ "clientId": client_id, "resourceId": resource_id, "createdAt": better_auth::time::now_iso() });
	match db.create(&provider.model(CLIENT_RESOURCE), link.as_object().cloned().unwrap_or_default(), false).await {
		Ok(_) => ctx.json(json!({ "linked": true })),
		Err(e) if is_duplicate(&e) => ctx.json(json!({ "linked": true, "alreadyLinked": true })),
		Err(e) => Err(e),
	}
}

/// `DELETE /admin/oauth2/resources/:identifier/clients/:client_id`.
pub async fn unlink_client_resource_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let auth = ctx.auth.clone();
	let provider = crate::provider(&auth)?;
	let resource_id = param(ctx, "identifier");
	let client_id = param(ctx, "client_id");
	let session = ctx.session_from_ctx(false, false).await?;
	assert_resource_privileges(ctx, provider, session.as_ref(), ResourceAction::Unlink, Some(&resource_id)).await?;
	let link = [Where::eq("clientId", client_id.as_str()), Where::eq("resourceId", resource_id.as_str())];
	ctx.scope().adapter().delete_many(&provider.model(CLIENT_RESOURCE), &link).await?;
	ctx.json(json!({ "unlinked": true }))
}
