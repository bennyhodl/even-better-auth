//! Figma, `social-providers/figma.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::{Error, Result};
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://api.figma.com/v1/oauth/token";

pub struct Figma(pub Base);

impl Figma {
	async fn fetch_user(&self, tokens: &Tokens) -> Result<Option<UserInfo>> {
		let Some(profile) = self.0.get_json("https://api.figma.com/v1/me", &[("authorization", util::bearer(tokens))]).await?.filter(util::truthy)
		else {
			self.0.logger.error("Failed to fetch user from Figma");
			return Ok(None);
		};
		let user = user_map(&[
			("name", util::field(&profile, "handle")),
			("email", util::field(&profile, "email")),
			("image", util::field(&profile, "img_url")),
			("emailVerified", json!(false)),
		]);
		self.0.user_info(user, profile).await
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Figma {
	identity!("figma", "Figma");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		util::require_credentials(&self.0, "Client Id and Client Secret are required for Figma. Make sure to provide them in the options.")?;
		if req.code_verifier.is_empty() {
			return Err(Error::config("codeVerifier is required for Figma"));
		}
		let scopes = self.0.scopes(&["current_user:read"], &req.scopes);
		let mut u = util::auth_url(&self.0, "https://www.figma.com/oauth", &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let mut call = self.0.token_call(TOKEN_ENDPOINT);
		call.auth = TokenEndpointAuth::Basic;
		util::exchange(&self.0, &call, &req, true).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		util::refresh_with(&self.0, TOKEN_ENDPOINT, refresh_token, TokenEndpointAuth::Basic, vec![]).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		match self.fetch_user(tokens).await {
			Ok(user) => Ok(user),
			Err(e) => {
				self.0.logger.error_with("Failed to fetch user info from Figma:", e);
				Ok(None)
			}
		}
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "id"))
	}
}
