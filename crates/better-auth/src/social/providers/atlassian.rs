//! Atlassian, `social-providers/atlassian.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::{Error, Result};
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://auth.atlassian.com/oauth/token";

pub struct Atlassian(pub Base);

impl Atlassian {
	async fn fetch_user(&self, tokens: &Tokens) -> Result<Option<UserInfo>> {
		if tokens.access_token.as_deref().is_none_or(str::is_empty) {
			return Ok(None);
		}
		let Some(profile) = self.0.get_json("https://api.atlassian.com/me", &[("authorization", util::bearer(tokens))]).await? else {
			return Ok(None);
		};
		if !util::truthy(&profile) {
			return Ok(None);
		}
		let user = user_map(&[
			("name", util::field(&profile, "name")),
			("email", util::field(&profile, "email")),
			("image", util::field(&profile, "picture")),
			("emailVerified", json!(false)),
		]);
		self.0.user_info(user, profile).await
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Atlassian {
	identity!("atlassian", "Atlassian");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		util::require_credentials(&self.0, "Client Id and Secret are required for Atlassian")?;
		if req.code_verifier.is_empty() {
			return Err(Error::config("codeVerifier is required for Atlassian"));
		}
		let scopes = self.0.scopes(&["read:jira-user", "offline_access"], &req.scopes);
		let mut u = util::auth_url(&self.0, "https://auth.atlassian.com/authorize", &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		u.prompt = self.0.options.prompt.as_deref();
		u.additional_params = util::merge_params(req.additional_params.clone(), &[("audience".into(), "api.atlassian.com".into())]);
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
		match self.fetch_user(tokens).await {
			Ok(user) => Ok(user),
			Err(e) => {
				self.0.logger.error_with("Failed to fetch user info from Atlassian:", e);
				Ok(None)
			}
		}
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "account_id"))
	}
}
