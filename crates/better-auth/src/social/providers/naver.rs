//! Naver, `social-providers/naver.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::Result;
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://nid.naver.com/oauth2.0/token";

pub struct Naver(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Naver {
	identity!("naver", "Naver");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["profile", "email"], &req.scopes);
		oauth2::create_authorization_url(util::auth_url(&self.0, "https://nid.naver.com/oauth2.0/authorize", &req, scopes))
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
		let Some(profile) =
			self.0.get_json("https://openapi.naver.com/v1/nid/me", &[("authorization", util::bearer(tokens))]).await?.filter(util::truthy)
		else {
			return Ok(None);
		};
		if profile.get("resultcode").and_then(Value::as_str) != Some("00") {
			return Ok(None);
		}
		let res = profile.get("response").filter(|v| util::truthy(v)).cloned().unwrap_or(json!({}));
		let user = user_map(&[
			("name", json!(util::first_str(&res, &["name", "nickname"]))),
			("email", util::field(&res, "email")),
			("image", util::field(&res, "profile_image")),
			("emailVerified", json!(false)),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(profile.get("response").map(|r| util::field(r, "id")).unwrap_or(Value::Null))
	}
}
