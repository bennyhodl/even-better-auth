//! VK, `social-providers/vk.ts` upstream.

use serde_json::{Value, json};

use super::{field, js_str, map_profile, refresh, token_call, truthy};
use crate::error::Result;
use crate::http_client::{Body, FetchRequest, HttpClient};
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://id.vk.com/oauth2/auth";

pub struct Vk(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Vk {
	fn id(&self) -> &str {
		"vk"
	}
	fn name(&self) -> &str {
		"VK"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &dyn HttpClient {
		self.0.http.as_ref()
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let scopes = self.0.scopes(&["email", "phone"], &req.scopes);
		let mut u = super::auth_url(&self.0, "https://id.vk.com/authorize", &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let call = token_call(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Default, true);
		let redirect = super::redirect(&self.0, &req.redirect_uri);
		oauth2::validate_authorization_code(
			self.0.http.as_ref(),
			&call,
			&req.code,
			req.code_verifier.as_deref(),
			&redirect,
			req.device_id.as_deref(),
		)
		.await
		.map(Some)
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str) -> Result<Tokens> {
		refresh(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Default, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let Some(access_token) = tokens.access_token.as_deref().filter(|s| !s.is_empty()) else { return Ok(None) };
		let client_id = js_str(&self.0.options.client_id);
		let form = crate::url::form_urlencode(&[("access_token", access_token), ("client_id", &client_id)]);
		let request = FetchRequest::post("https://id.vk.com/oauth2/user_info", Body::Text(form))
			.header("content-type", "application/x-www-form-urlencoded")
			.follow_redirects();
		let Some(profile) = self.0.http.fetch(request).await?.data() else { return Ok(None) };

		let mapped = map_profile(&self.0, &profile).await?;
		let vk_user = field(&profile, "user");
		if !truthy(&field(&vk_user, "email")) && !mapped.get("email").is_some_and(truthy) {
			return Ok(None);
		}
		let name = format!("{} {}", js_str(&field(&vk_user, "first_name")), js_str(&field(&vk_user, "last_name")));
		let mut user = user_map(&[
			("first_name", field(&vk_user, "first_name")),
			("last_name", field(&vk_user, "last_name")),
			("email", field(&vk_user, "email")),
			("image", field(&vk_user, "avatar")),
			("emailVerified", json!(false)),
			("birthday", field(&vk_user, "birthday")),
			("sex", field(&vk_user, "sex")),
			("name", json!(name)),
		]);
		user.extend(mapped);
		Ok(Some(UserInfo { user, data: profile }))
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(profile.pointer("/user/user_id").cloned().unwrap_or(Value::Null))
	}
}
