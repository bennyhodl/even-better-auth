//! Roblox, `social-providers/roblox.ts` upstream.

use serde_json::{Value, json};

use super::{bearer, field, or, placeholder_email, refresh, token_call};
use crate::error::Result;
use crate::http_client::SharedHttp;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://apis.roblox.com/oauth/v1/token";

pub struct Roblox(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Roblox {
	fn id(&self) -> &str {
		"roblox"
	}
	fn name(&self) -> &str {
		"Roblox"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &SharedHttp {
		&self.0.http
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["openid", "profile"], &req.scopes);
		let mut u = super::auth_url(&self.0, "https://apis.roblox.com/oauth/v1/authorize", &req, scopes);
		u.prompt = Some(self.0.options.prompt.as_deref().filter(|s| !s.is_empty()).unwrap_or("select_account consent"));
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let call = token_call(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Default, true);
		let redirect = super::redirect(&self.0, &req.redirect_uri);
		oauth2::validate_authorization_code(self.0.http.as_ref(), &call, &req.code, None, &redirect, None).await.map(Some)
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		refresh(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Default, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let headers = [("authorization", bearer(tokens))];
		let Some(profile) = self.0.get_json("https://apis.roblox.com/oauth/v1/userinfo", &headers).await? else { return Ok(None) };
		let user = user_map(&[
			("name", or(&[field(&profile, "nickname"), field(&profile, "preferred_username"), json!("")])),
			("image", field(&profile, "picture")),
			("email", json!(placeholder_email(&field(&profile, "sub"), "roblox")?)),
			("emailVerified", json!(false)),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(field(profile, "sub"))
	}
}
