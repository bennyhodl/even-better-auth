//! Slack, `social-providers/slack.ts` upstream.

use serde_json::{Value, json};

use super::{bearer, field, or, refresh, token_call};
use crate::error::Result;
use crate::http_client::SharedHttp;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://slack.com/api/openid.connect.token";

pub struct Slack(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Slack {
	fn id(&self) -> &str {
		"slack"
	}
	fn name(&self) -> &str {
		"Slack"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &SharedHttp {
		&self.0.http
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		// Requested scopes come before the configured ones here.
		let o = &self.0.options;
		let mut scopes: Vec<String> =
			if o.disable_default_scope { vec![] } else { ["openid", "profile", "email"].iter().map(|s| s.to_string()).collect() };
		scopes.extend(req.scopes.iter().cloned());
		scopes.extend(o.scope.iter().cloned());
		let u = super::auth_url(&self.0, "https://slack.com/openid/connect/authorize", &req, scopes);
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
		let Some(profile) = self.0.get_json("https://slack.com/api/openid.connect.userInfo", &headers).await? else { return Ok(None) };
		let user = user_map(&[
			("name", or(&[field(&profile, "name"), json!("")])),
			("email", field(&profile, "email")),
			("emailVerified", field(&profile, "email_verified")),
			("image", or(&[field(&profile, "picture"), field(&profile, "https://slack.com/user_image_512")])),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(field(profile, "https://slack.com/user_id"))
	}
}
