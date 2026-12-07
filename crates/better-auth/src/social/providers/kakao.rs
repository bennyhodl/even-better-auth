//! Kakao, `social-providers/kakao.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::Result;
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://kauth.kakao.com/oauth/token";

pub struct Kakao(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Kakao {
	identity!("kakao", "Kakao");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["account_email", "profile_image", "profile_nickname"], &req.scopes);
		let mut u = util::auth_url(&self.0, "https://kauth.kakao.com/oauth/authorize", &req, scopes);
		u.login_hint = req.login_hint.as_deref();
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		util::exchange(&self.0, &self.0.token_call(TOKEN_ENDPOINT), &req, false).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str) -> Result<Tokens> {
		self.0.refresh(TOKEN_ENDPOINT, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let Some(profile) = self.0.get_json("https://kapi.kakao.com/v2/user/me", &[("authorization", util::bearer(tokens))]).await?.filter(util::truthy) else {
			return Ok(None);
		};
		let account = profile.get("kakao_account").filter(|v| util::truthy(v)).cloned().unwrap_or(json!({}));
		let kakao_profile = account.get("profile").filter(|v| util::truthy(v)).cloned().unwrap_or(json!({}));
		let flag = |k: &str| account.get(k).is_some_and(util::truthy);
		let name = match util::first_str(&kakao_profile, &["nickname"]) {
			"" => util::first_str(&account, &["name"]),
			nickname => nickname,
		};
		let image = match util::first_str(&kakao_profile, &["profile_image_url", "thumbnail_image_url"]) {
			"" => util::field(&kakao_profile, "thumbnail_image_url"),
			url => json!(url),
		};
		let user = user_map(&[
			("name", json!(name)),
			("email", util::field(&account, "email")),
			("image", image),
			("emailVerified", json!(flag("is_email_valid") && flag("is_email_verified"))),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "id"))
	}
}
