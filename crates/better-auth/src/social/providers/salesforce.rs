//! Salesforce, `social-providers/salesforce.ts` upstream.

use serde_json::{Value, json};

use super::{bearer, error_value, field, nullish, or, refresh, token_call};
use crate::error::{Error, Result};
use crate::http_client::HttpClient;
use crate::logger::Level;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

pub struct Salesforce(pub Base);

impl Salesforce {
	/// `https://<loginUrl>/services/oauth2/<path>`, else the sandbox or
	/// production login host.
	fn endpoint(&self, path: &str) -> String {
		let o = &self.0.options;
		match o.str("loginUrl") {
			Some(login_url) => format!("https://{login_url}/services/oauth2/{path}"),
			None if o.str("environment").unwrap_or("production") == "sandbox" => format!("https://test.salesforce.com/services/oauth2/{path}"),
			None => format!("https://login.salesforce.com/services/oauth2/{path}"),
		}
	}

	/// The body of `getUserInfo`'s `try`.
	async fn fetch_user(&self, tokens: &Tokens) -> Result<Option<UserInfo>> {
		let headers = [("authorization", bearer(tokens))];
		let Some(user) = self.0.get_json(&self.endpoint("userinfo"), &headers).await? else {
			self.0.logger.error("Failed to fetch user info from Salesforce");
			return Ok(None);
		};
		let photos = field(&user, "photos");
		let map = user_map(&[
			("name", field(&user, "name")),
			("email", field(&user, "email")),
			("image", or(&[field(&photos, "picture"), field(&photos, "thumbnail")])),
			("emailVerified", nullish(&[field(&user, "email_verified"), json!(false)])),
		]);
		self.0.user_info(map, user).await
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Salesforce {
	fn id(&self) -> &str {
		"salesforce"
	}
	fn name(&self) -> &str {
		"Salesforce"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &dyn HttpClient {
		self.0.http.as_ref()
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let o = &self.0.options;
		if o.primary_client_id().is_none() || o.client_secret.as_deref().is_none_or(str::is_empty) {
			self.0.logger.error("Client Id and Client Secret are required for Salesforce. Make sure to provide them in the options.");
			return Err(Error::config("CLIENT_ID_AND_SECRET_REQUIRED"));
		}
		if req.code_verifier.is_empty() {
			return Err(Error::config("codeVerifier is required for Salesforce"));
		}
		let scopes = self.0.scopes(&["openid", "email", "profile"], &req.scopes);
		let endpoint = self.endpoint("authorize");
		let mut u = super::auth_url(&self.0, &endpoint, &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let endpoint = self.endpoint("token");
		let call = token_call(&self.0, &endpoint, TokenEndpointAuth::Default, true);
		let redirect = super::redirect(&self.0, &req.redirect_uri);
		oauth2::validate_authorization_code(self.0.http.as_ref(), &call, &req.code, req.code_verifier.as_deref(), &redirect, None)
			.await
			.map(Some)
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str) -> Result<Tokens> {
		refresh(&self.0, &self.endpoint("token"), TokenEndpointAuth::Default, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		match self.fetch_user(tokens).await {
			Ok(info) => Ok(info),
			Err(e) => {
				self.0.logger.log(Level::Error, "Failed to fetch user info from Salesforce:", vec![error_value(&e)]);
				Ok(None)
			}
		}
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(field(profile, "user_id"))
	}
}
