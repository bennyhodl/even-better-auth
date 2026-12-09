//! LinkedIn, `social-providers/linkedin.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::Result;
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://www.linkedin.com/oauth/v2/accessToken";

pub struct Linkedin(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Linkedin {
	identity!("linkedin", "Linkedin");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["profile", "email", "openid"], &req.scopes);
		let mut u = util::auth_url(&self.0, "https://www.linkedin.com/oauth/v2/authorization", &req, scopes);
		u.login_hint = req.login_hint.as_deref();
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		util::exchange(&self.0, &self.0.token_call(TOKEN_ENDPOINT), &req, false).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		self.0.refresh(TOKEN_ENDPOINT, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let Some(profile) = self.0.get_json("https://api.linkedin.com/v2/userinfo", &[("authorization", util::bearer(tokens))]).await? else {
			return Ok(None);
		};
		let verified = profile.get("email_verified").filter(|v| !v.is_null()).cloned().unwrap_or(json!(false));
		let user = user_map(&[
			("name", util::field(&profile, "name")),
			("email", util::field(&profile, "email")),
			("emailVerified", verified),
			("image", util::field(&profile, "picture")),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "sub"))
	}
}
