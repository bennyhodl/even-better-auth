//! Twitter, `social-providers/twitter.ts` upstream.

use serde_json::{Value, json};

use super::{bearer, field, placeholder_email, refresh, token_call, truthy};
use crate::error::Result;
use crate::http_client::HttpClient;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://api.x.com/2/oauth2/token";

pub struct Twitter(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Twitter {
	fn id(&self) -> &str {
		"twitter"
	}
	fn name(&self) -> &str {
		"Twitter"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &dyn HttpClient {
		self.0.http.as_ref()
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["users.read", "tweet.read", "offline.access", "users.email"], &req.scopes);
		let mut u = super::auth_url(&self.0, "https://x.com/i/oauth2/authorize", &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let call = token_call(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Basic, true);
		let redirect = super::redirect(&self.0, &req.redirect_uri);
		oauth2::validate_authorization_code(self.0.http.as_ref(), &call, &req.code, req.code_verifier.as_deref(), &redirect, None)
			.await
			.map(Some)
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str) -> Result<Tokens> {
		refresh(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Basic, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let headers = [("authorization", bearer(tokens))];
		let Some(mut profile) = self.0.get_json("https://api.x.com/2/users/me?user.fields=profile_image_url", &headers).await? else {
			return Ok(None);
		};
		let email_data = self.0.get_json("https://api.x.com/2/users/me?user.fields=confirmed_email", &headers).await?;
		let mut email_verified = false;
		if let Some(confirmed) = email_data.as_ref().and_then(|d| d.pointer("/data/confirmed_email")).filter(|v| truthy(v)) {
			profile["data"]["email"] = confirmed.clone();
			email_verified = true;
		}
		let data = field(&profile, "data");
		let email = match field(&data, "email") {
			Value::String(e) if !e.is_empty() => json!(e),
			_ => json!(placeholder_email(&field(&data, "id"), "twitter")?),
		};
		let user = user_map(&[
			("name", field(&data, "name")),
			("email", email),
			("image", field(&data, "profile_image_url")),
			("emailVerified", json!(email_verified)),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(profile.pointer("/data/id").cloned().unwrap_or(Value::Null))
	}
}
