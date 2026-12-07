//! Zoom, `social-providers/zoom.ts` upstream.

use serde_json::{Value, json};

use super::{bearer, field, refresh, token_call, truthy};
use crate::error::Result;
use crate::http_client::HttpClient;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://zoom.us/oauth/token";

pub struct Zoom(pub Base);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Zoom {
	fn id(&self) -> &str {
		"zoom"
	}
	fn name(&self) -> &str {
		"Zoom"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &dyn HttpClient {
		self.0.http.as_ref()
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		// Zoom passes no scopes: neither defaults, `options.scope`, nor requested.
		let mut u = super::auth_url(&self.0, "https://zoom.us/oauth/authorize", &req, vec![]);
		// `{ pkce: true, ...userOptions }`
		if self.0.options.flag("pkce") != Some(false) {
			u.code_verifier = Some(&req.code_verifier);
		}
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let call = token_call(&self.0, TOKEN_ENDPOINT, TokenEndpointAuth::Default, true);
		let redirect = super::redirect(&self.0, &req.redirect_uri);
		oauth2::validate_authorization_code(self.0.http.as_ref(), &call, &req.code, req.code_verifier.as_deref(), &redirect, None)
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
		let headers = [("authorization", bearer(tokens))];
		let Some(profile) = self.0.get_json("https://api.zoom.us/v2/users/me", &headers).await? else { return Ok(None) };
		let user = user_map(&[
			("name", field(&profile, "display_name")),
			("image", field(&profile, "pic_url")),
			("email", field(&profile, "email")),
			("emailVerified", json!(truthy(&field(&profile, "verified")))),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(field(profile, "id"))
	}
}
