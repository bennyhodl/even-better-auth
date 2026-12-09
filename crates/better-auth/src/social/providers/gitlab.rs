//! GitLab, `social-providers/gitlab.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::Result;
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

pub struct Gitlab(pub Base);

/// `cleanDoubleSlashes`: collapses runs of `/` everywhere but after the scheme.
fn clean_double_slashes(input: &str) -> String {
	let collapse = |part: &str| {
		let mut out = String::with_capacity(part.len());
		for c in part.chars() {
			if c != '/' || !out.ends_with('/') {
				out.push(c);
			}
		}
		out
	};
	input.split("://").map(collapse).collect::<Vec<_>>().join("://")
}

impl Gitlab {
	/// `issuerToEndpoints`: an endpoint under the configured issuer.
	fn endpoint(&self, path: &str) -> String {
		clean_double_slashes(&format!("{}{path}", self.0.options.str("issuer").unwrap_or("https://gitlab.com")))
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Gitlab {
	identity!("gitlab", "Gitlab");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["read_user"], &req.scopes);
		let endpoint = self.endpoint("/oauth/authorize");
		let mut u = util::auth_url(&self.0, &endpoint, &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		u.login_hint = req.login_hint.as_deref();
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		util::exchange(&self.0, &self.0.token_call(&self.endpoint("/oauth/token")), &req, true).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		self.0.refresh(&self.endpoint("/oauth/token"), refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let Some(profile) = self.0.get_json(&self.endpoint("/api/v4/user"), &[("authorization", util::bearer(tokens))]).await? else {
			return Ok(None);
		};
		if profile.get("state").and_then(Value::as_str) != Some("active") || profile.get("locked").is_some_and(util::truthy) {
			return Ok(None);
		}
		// `??`, not `||`: an empty name stays empty. GitLab may provide
		// email_verified, but not always; default to false.
		let name =
			profile.get("name").filter(|v| !v.is_null()).or_else(|| profile.get("username")).filter(|v| !v.is_null()).cloned().unwrap_or(json!(""));
		let verified = profile.get("email_verified").filter(|v| !v.is_null()).cloned().unwrap_or(json!(false));
		let user = user_map(&[
			("name", name),
			("email", util::field(&profile, "email")),
			("image", util::field(&profile, "avatar_url")),
			("emailVerified", verified),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "id"))
	}
}
