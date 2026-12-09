//! Kick, `social-providers/kick.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::{Error, Result};
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://id.kick.com/oauth/token";

pub struct Kick(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Kick {
	identity!("kick", "Kick");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["user:read"], &req.scopes);
		let mut u = util::auth_url(&self.0, "https://id.kick.com/oauth/authorize", &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		util::exchange(&self.0, &self.0.token_call(TOKEN_ENDPOINT), &req, true).await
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
		let Some(data) = self.0.get_json("https://api.kick.com/public/v1/users", &[("authorization", util::bearer(tokens))]).await? else {
			return Ok(None);
		};
		let Some(profile) = data.get("data").and_then(|d| d.get(0)).cloned() else {
			return Err(Error::internal("Cannot read properties of undefined (reading 'name')"));
		};
		// Kick does not provide an email_verified claim; default to false.
		let user = user_map(&[
			("name", util::field(&profile, "name")),
			("email", util::field(&profile, "email")),
			("image", util::field(&profile, "profile_picture")),
			("emailVerified", json!(false)),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "user_id"))
	}
}
