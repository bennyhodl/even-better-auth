//! Twitch, `social-providers/twitch.ts` upstream.

use serde_json::Value;

use super::{decode_id_token, field, refresh, token_call};
use crate::error::Result;
use crate::http_client::SharedHttp;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://id.twitch.tv/oauth2/token";

pub struct Twitch(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Twitch {
	fn id(&self) -> &str {
		"twitch"
	}
	fn name(&self) -> &str {
		"Twitch"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &SharedHttp {
		&self.0.http
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["user:read:email", "openid"], &req.scopes);
		// `options.claims || [...]`: an empty array is truthy and kept.
		let claims = match self.0.options.extra.get("claims").and_then(Value::as_array) {
			Some(list) => list.iter().filter_map(Value::as_str).map(String::from).collect(),
			None => ["email", "email_verified", "preferred_username", "picture"].iter().map(|s| s.to_string()).collect(),
		};
		let mut u = super::auth_url(&self.0, "https://id.twitch.tv/oauth2/authorize", &req, scopes);
		u.claims = Some(claims);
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
		let Some(id_token) = tokens.id_token.as_deref().filter(|s| !s.is_empty()) else {
			self.0.logger.error("No idToken found in token");
			return Ok(None);
		};
		let profile = Value::Object(decode_id_token(id_token)?);
		let user = user_map(&[
			("name", field(&profile, "preferred_username")),
			("email", field(&profile, "email")),
			("image", field(&profile, "picture")),
			("emailVerified", field(&profile, "email_verified")),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(field(profile, "sub"))
	}
}
