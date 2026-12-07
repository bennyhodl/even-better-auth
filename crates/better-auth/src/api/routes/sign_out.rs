//! `POST /sign-out`.

use serde_json::{Value, json};

use crate::api::{Ctx, Endpoint, Reply};
use crate::db::str_field;
use crate::error::Result;
use crate::runtime::boxed;
use crate::validation as v;

pub fn endpoint() -> Endpoint {
	Endpoint {
		operation_id: Some("signOut"),
		require_headers: true,
		body: Some(|| {
			v::optional(v::object(vec![
				("callbackURL", v::optional(v::string())),
				("disableRedirect", v::optional(v::boolean())),
				("state", v::optional(v::string())),
			]))
		}),
		..Endpoint::new("signOut", "/sign-out", &["POST"], |ctx| boxed(sign_out(ctx)))
	}
}

async fn sign_out(ctx: &mut Ctx) -> Result<Reply> {
	let scope = ctx.scope().clone();
	let token = ctx.signed_cookie(&ctx.auth.cookies.session_token.name.clone());
	let mut current = None;
	if let Some(t) = &token {
		match ctx.internal().find_session(&scope, t).await {
			Ok(s) => current = s,
			Err(e) => ctx.auth.logger.error_with("Failed to read session from database", e),
		}
		if let Err(e) = ctx.internal().delete_session(&scope, t).await {
			ctx.auth.logger.error_with("Failed to delete session from database", e);
		}
	}
	ctx.delete_session_cookie(false)?;
	let logout_url = match current {
		Some(s) => provider_logout_url(ctx, str_field(&s.user, "id").unwrap_or_default()).await,
		None => None,
	};
	if let Some(url) = logout_url {
		let redirect = !ctx.body.get("disableRedirect").is_some_and(crate::db::schema::truthy);
		if redirect {
			ctx.set_header("Location", &url);
		}
		return ctx.json(json!({ "success": true, "url": url, "redirect": redirect }));
	}
	ctx.json(json!({ "success": true }))
}

/// The end-session URL of the most recently used provider that has one.
async fn provider_logout_url(ctx: &mut Ctx, user_id: &str) -> Option<String> {
	let scope = ctx.scope().clone();
	let accounts = match ctx.internal().find_accounts(&scope, user_id).await {
		Ok(a) => a,
		Err(e) => {
			ctx.auth.logger.error_with("Failed to create provider logout URL", e);
			return None;
		}
	};
	let mut logout: Vec<_> = accounts
		.into_iter()
		.filter(|a| {
			let pid = str_field(a, "providerId").unwrap_or_default();
			ctx.auth.social_providers.iter().any(|p| p.id() == pid && p.supports_end_session())
		})
		.collect();
	if logout.is_empty() {
		return None;
	}
	logout.sort_by_key(|a| std::cmp::Reverse(a.get("updatedAt").and_then(crate::time::to_ms).unwrap_or(0)));
	let post_logout = ctx
		.body_str("callbackURL")
		.and_then(|cb| url::Url::parse(&ctx.auth.base_url).ok().and_then(|b| b.join(cb).ok()))
		.map(|u| u.to_string());
	let state = ctx.body_str("state").map(String::from);
	let mut seen = std::collections::HashSet::new();
	for a in logout {
		let pid = str_field(&a, "providerId").unwrap_or_default().to_string();
		if !seen.insert(pid.clone()) {
			continue;
		}
		let Some(provider) = ctx.auth.social_providers.iter().find(|p| p.id() == pid).cloned() else { continue };
		let id_token = a.get("idToken").and_then(Value::as_str).map(String::from);
		match provider.end_session_url(id_token.as_deref(), post_logout.as_deref(), state.as_deref()).await {
			Ok(Some(url)) => return Some(url),
			Ok(None) => {}
			Err(e) => ctx.auth.logger.error_with(&format!("Failed to create logout URL for provider \"{pid}\""), e),
		}
	}
	None
}
