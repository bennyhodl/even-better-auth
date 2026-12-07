//! Origin and CSRF checks, `middlewares/origin-check.ts` upstream.

use serde_json::Value;

use super::Ctx;
use crate::error::{ApiError, ErrorCode, Result, codes};
use crate::context::SkipOriginCheck;
use crate::options::StringsOrFn;
use crate::runtime::{BoxFuture, boxed};
use crate::url::{get_base_url, get_origin, matches_origin_pattern, normalize_pathname};

fn skip_csrf_for_backward_compat(ctx: &Ctx) -> bool {
	ctx.auth.skip_origin_check == SkipOriginCheck::All && ctx.auth.options.advanced.disable_csrf_check_unset()
}

fn should_skip_origin_check(ctx: &Ctx) -> bool {
	match &ctx.auth.skip_origin_check {
		SkipOriginCheck::All => true,
		SkipOriginCheck::None => false,
		SkipOriginCheck::Paths(paths) => ctx.request.as_ref().is_some_and(|req| {
			let Ok(base) = url::Url::parse(&ctx.auth.base_url) else { return false };
			let current = normalize_pathname(&req.url, base.path());
			paths.iter().any(|p| {
				let p = p.trim_end_matches('/');
				current == p || current.starts_with(&format!("{p}/"))
			})
		}),
	}
}

fn label_error(label: &str) -> crate::error::Error {
	let code: Option<ErrorCode> = match label {
		"origin" => Some(codes::INVALID_ORIGIN),
		"callbackURL" => Some(codes::INVALID_CALLBACK_URL),
		"redirectURL" => Some(codes::INVALID_REDIRECT_URL),
		"errorCallbackURL" => Some(codes::INVALID_ERROR_CALLBACK_URL),
		"newUserCallbackURL" => Some(codes::INVALID_NEW_USER_CALLBACK_URL),
		_ => None,
	};
	match code {
		Some(c) => ApiError::from_code("FORBIDDEN", c).into(),
		None => ApiError::msg("FORBIDDEN", format!("Invalid {label}")).into(),
	}
}

/// Validates a URL against the trusted origins; relative paths are allowed
/// except for `origin`.
pub fn validate_url(ctx: &Ctx, url: &Value, label: &str) -> Result<()> {
	if !crate::db::schema::truthy(url) {
		return Ok(());
	}
	let Some(url) = url.as_str() else {
		return Err(ApiError::msg("BAD_REQUEST", format!("Invalid {label}: expected a string")).into());
	};
	if !ctx.auth.is_trusted_origin(url, label != "origin") {
		ctx.auth.logger.error(&format!("Invalid {label}: {url}"));
		ctx.auth.logger.info(&format!("If it's a valid URL, please add {url} to trustedOrigins in your auth config\n"));
		return Err(label_error(label));
	}
	Ok(())
}

/// The router-level middleware on every path: origin check for
/// state-changing requests plus callback URL validation.
pub async fn origin_check(ctx: &mut Ctx) -> Result<()> {
	let Some(req) = &ctx.request else { return Ok(()) };
	if matches!(req.method.as_str(), "GET" | "OPTIONS" | "HEAD") {
		return Ok(());
	}
	validate_origin(ctx, false).await?;
	if should_skip_origin_check(ctx) {
		return Ok(());
	}
	let callback = match ctx.body.get("callbackURL").filter(|v| crate::db::schema::truthy(v)) {
		Some(v) => v.clone(),
		None => ctx.query.get("callbackURL").cloned().unwrap_or(Value::Null),
	};
	validate_url(ctx, &callback, "callbackURL")?;
	for (key, label) in [("redirectTo", "redirectURL"), ("errorCallbackURL", "errorCallbackURL"), ("newUserCallbackURL", "newUserCallbackURL")] {
		let v = ctx.body.get(key).cloned().unwrap_or(Value::Null);
		validate_url(ctx, &v, label)?;
	}
	Ok(())
}

/// `originCheck(getValue)`: validates specific callback URLs.
pub fn origin_check_values(ctx: &Ctx, urls: &[Option<String>]) -> Result<()> {
	if ctx.request.is_none() || should_skip_origin_check(ctx) {
		return Ok(());
	}
	for url in urls.iter().flatten() {
		validate_url(ctx, &Value::String(url.clone()), "callbackURL")?;
	}
	Ok(())
}

async fn validate_origin(ctx: &Ctx, force: bool) -> Result<()> {
	let Some(req) = &ctx.request else { return Ok(()) };
	let h = &req.headers;
	let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(String::from);
	let origin = get("origin");
	let origin_header = origin.clone().filter(|o| !o.is_empty()).or_else(|| get("referer")).unwrap_or_default();
	let use_cookies = h.contains_key("cookie");
	if ctx.auth.skip_csrf_check {
		return Ok(());
	}
	if skip_csrf_for_backward_compat(ctx) {
		if ctx.auth.options.advanced.disable_origin_check == Some(Value::Bool(true)) {
			static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
			crate::logger::deprecation(
				&WARNED,
				"disableOriginCheck: true currently also disables CSRF checks. In a future version, disableOriginCheck will ONLY disable URL validation. To keep CSRF disabled, add disableCSRFCheck: true to your config.",
			);
		}
		return Ok(());
	}
	if should_skip_origin_check(ctx) {
		return Ok(());
	}
	if !(force || use_cookies) {
		return Ok(());
	}
	let infer = origin.as_deref() == Some("null") && get("sec-fetch-site").as_deref() == Some("same-origin");
	let inferred = if infer {
		get_base_url(
			None,
			ctx.auth.options.base_path.as_deref(),
			Some(crate::url::Source { headers: h, url: Some(&req.url) }),
			false,
			ctx.auth.options.advanced.trusted_proxy_headers.unwrap_or(false),
		)?
		.and_then(|u| get_origin(&u))
	} else {
		None
	};
	let to_validate = inferred.unwrap_or(origin_header);
	if to_validate.is_empty() || to_validate == "null" {
		return Err(ApiError::from_code("FORBIDDEN", codes::MISSING_OR_NULL_ORIGIN).into());
	}
	let mut trusted = ctx.auth.trusted_origins.clone();
	if let Some(StringsOrFn::Fn(f)) = &ctx.auth.options.trusted_origins {
		let v = f.call(vec![ctx.request_json()]).await?;
		if let Some(arr) = v.as_array() {
			trusted.extend(arr.iter().filter_map(|s| s.as_str().filter(|s| !s.is_empty()).map(String::from)));
		}
	}
	if !trusted.iter().any(|o| matches_origin_pattern(&to_validate, o, false)) {
		ctx.auth.logger.error(&format!("Invalid origin: {to_validate}"));
		return Err(ApiError::from_code("FORBIDDEN", codes::INVALID_ORIGIN).into());
	}
	Ok(())
}

/// `formCsrfMiddleware`: protects sign-in/sign-up forms against
/// cross-site submission.
pub fn form_csrf(ctx: &mut Ctx) -> BoxFuture<'_, Result<()>> {
	boxed(async move {
		let Some(req) = &ctx.request else { return Ok(()) };
		if ctx.auth.skip_csrf_check || skip_csrf_for_backward_compat(ctx) {
			return Ok(());
		}
		let h = req.headers.clone();
		if h.contains_key("cookie") {
			return validate_origin(ctx, false).await;
		}
		let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(String::from);
		let (site, mode, dest) = (get("sec-fetch-site"), get("sec-fetch-mode"), get("sec-fetch-dest"));
		let present = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
		if present(&site) || present(&mode) || present(&dest) {
			if site.as_deref() == Some("cross-site") && mode.as_deref() == Some("navigate") {
				ctx.auth.logger.error("Blocked cross-site navigation login attempt (CSRF protection)");
				return Err(ApiError::from_code("FORBIDDEN", codes::CROSS_SITE_NAVIGATION_LOGIN_BLOCKED).into());
			}
			return validate_origin(ctx, true).await;
		}
		if get("origin").filter(|o| !o.is_empty()).or_else(|| get("referer")).is_some_and(|o| !o.is_empty()) {
			return validate_origin(ctx, true).await;
		}
		Ok(())
	})
}

