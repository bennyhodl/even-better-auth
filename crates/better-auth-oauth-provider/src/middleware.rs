//! `middleware/index.ts` upstream.

use better_auth::api::Ctx;
use better_auth::runtime::{BoxFuture, boxed};
use better_auth::{ApiError, Result};
use serde_json::json;

use crate::utils::verify_oauth_query_params;

/// `publicSessionMiddleware`: before login, a signed authorization query
/// (`oauth_query`) stands in for a session, and only for its own client.
pub fn public_session_middleware(ctx: &mut Ctx) -> BoxFuture<'_, Result<()>> {
	boxed(async move {
		let auth = ctx.auth.clone();
		let provider = crate::provider(&auth)?;
		if !provider.options().allow_public_client_prelogin {
			return Err(ApiError::new("BAD_REQUEST", None).into());
		}
		let query = ctx.body_str("oauth_query").unwrap_or_default();
		if !verify_oauth_query_params(query, &ctx.auth.secret) {
			return Err(ApiError::new("UNAUTHORIZED", Some(json!({ "error": "invalid_signature" }))).into());
		}
		let signed_client = url::form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == "client_id").map(|(_, v)| v.into_owned());
		if signed_client.as_deref() != ctx.body_str("client_id") {
			return Err(ApiError::new(
				"UNAUTHORIZED",
				Some(json!({ "error": "invalid_client", "error_description": "client_id does not match the signed oauth_query" })),
			)
			.into());
		}
		Ok(())
	})
}
