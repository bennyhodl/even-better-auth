//! The core endpoints, `api/routes` upstream.

mod account;
mod email_verification;
mod error_page;
mod password;
mod sign_in;
mod sign_out;
mod sign_up;
mod social;
mod update_user;

use serde_json::{Value, json};

use super::Endpoint;
use super::session;
use crate::callback::Callback;
use crate::error::{ApiError, Result, codes};
use crate::runtime::boxed;

pub(crate) use password::reset_credential_password;
pub use sign_up::create_email_verification_token;

pub fn core_endpoints() -> Vec<Endpoint> {
	let mut out = vec![
		sign_up::endpoint(),
		sign_in::email_endpoint(),
		sign_out::endpoint(),
		session::get_session_endpoint(),
		session::list_sessions_endpoint(),
		session::revoke_session_endpoint(),
		session::revoke_sessions_endpoint(),
		session::revoke_other_sessions_endpoint(),
		session::update_session_endpoint(),
		ok_endpoint(),
		error_endpoint(),
	];
	out.extend(update_user::endpoints());
	out.extend(email_verification::endpoints());
	out.extend(password::endpoints());
	out.extend(social::endpoints());
	out.extend(account::endpoints());
	out
}

fn ok_endpoint() -> Endpoint {
	Endpoint {
		openapi: Some(|| crate::api::openapi::metadata("core", "ok")),
		..Endpoint::new("ok", "/ok", &["GET"], |ctx| boxed(async move { ctx.json(json!({ "ok": true })) }))
	}
}

/// `assertPasswordNotTooShort`.
pub fn assert_password_not_too_short(ctx: &super::Ctx, password: &str) -> Result<()> {
	if password.encode_utf16().count() < ctx.auth.min_password_length {
		ctx.auth.logger.warn("Password is too short");
		return Err(ApiError::from_code("BAD_REQUEST", codes::PASSWORD_TOO_SHORT).into());
	}
	Ok(())
}

/// `assertPasswordNotTooLong`.
pub fn assert_password_not_too_long(ctx: &super::Ctx, password: &str) -> Result<()> {
	if password.encode_utf16().count() > ctx.auth.max_password_length {
		ctx.auth.logger.warn("Password is too long");
		return Err(ApiError::from_code("BAD_REQUEST", codes::PASSWORD_TOO_LONG).into());
	}
	Ok(())
}

/// `runInBackgroundOrAwait`: runs a user callback, logging (not raising)
/// its failure.
pub async fn run_callback(ctx: &super::Ctx, f: &Callback, args: Vec<Value>) {
	if let Err(e) = f.call(args).await {
		ctx.auth.logger.error_with("Failed to run background task:", e);
	}
}

fn error_endpoint() -> Endpoint {
	Endpoint {
		openapi: Some(|| crate::api::openapi::metadata("core", "error")),
		..Endpoint::new("error", "/error", &["GET"], |ctx| {
			boxed(async move {
				use super::{RawResponse, Reply};
				let url = ctx.request.as_ref().map(|r| r.url.clone()).unwrap_or_default();
				let parsed = ::url::Url::parse(&url).map_err(|_| crate::error::Error::internal("Invalid URL"))?;
				let get = |k: &str| parsed.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned()).filter(|v| !v.is_empty());
				let raw_code = get("error").unwrap_or_else(|| "UNKNOWN".into());
				let raw_description = get("error_description");
				let valid = !raw_code.is_empty() && raw_code.chars().all(|c| c.is_ascii_alphanumeric() || "'_-".contains(c));
				let code = if valid { raw_code } else { "UNKNOWN".into() };
				let mut params = vec![("error", code.as_str())];
				if let Some(d) = &raw_description {
					params.push(("error_description", d.as_str()));
				}
				let opts = &ctx.auth.options.on_api_error;
				let redirect = |location: String| {
					let mut headers = http::HeaderMap::new();
					if let Ok(v) = location.parse() {
						headers.insert("location", v);
					}
					Reply::Response(RawResponse::new(302, headers, vec![]))
				};
				if let Some(error_url) = &opts.error_url {
					return Ok(redirect(crate::url::append_query_params(error_url, &params)?));
				}
				if crate::env::is_production() && opts.customize_default_error_page.is_null() {
					return Ok(redirect(format!("/?{}", crate::url::form_urlencode(&params))));
				}
				let description = raw_description.as_deref().map(error_page::sanitize);
				let html = error_page::render(&opts.customize_default_error_page, &code, description.as_deref());
				let mut headers = http::HeaderMap::new();
				headers.insert("content-type", "text/html".parse().unwrap());
				Ok(Reply::Response(RawResponse::new(200, headers, html.into_bytes())))
			})
		})
	}
}
