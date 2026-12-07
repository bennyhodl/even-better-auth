//! PayPal, `social-providers/paypal.ts` upstream.

use serde_json::{Value, json};

use super::{error_value, field, refresh, token_call, truthy};
use crate::error::{Error, Result};
use crate::http_client::HttpClient;
use crate::logger::Level;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

pub struct PayPal(pub Base);

impl PayPal {
	/// `options.environment || "sandbox"` is `"sandbox"`.
	fn sandbox(&self) -> bool {
		self.0.options.str("environment").unwrap_or("sandbox") == "sandbox"
	}
	fn authorization_endpoint(&self) -> &'static str {
		if self.sandbox() { "https://www.sandbox.paypal.com/signin/authorize" } else { "https://www.paypal.com/signin/authorize" }
	}
	fn token_endpoint(&self) -> &'static str {
		if self.sandbox() { "https://api-m.sandbox.paypal.com/v1/oauth2/token" } else { "https://api-m.paypal.com/v1/oauth2/token" }
	}
	fn user_info_endpoint(&self) -> &'static str {
		if self.sandbox() {
			"https://api-m.sandbox.paypal.com/v1/identity/oauth2/userinfo"
		} else {
			"https://api-m.paypal.com/v1/identity/oauth2/userinfo"
		}
	}

	/// The body of `getUserInfo`'s `try`.
	async fn fetch_user(&self, tokens: &Tokens, access_token: &str) -> Result<Option<UserInfo>> {
		let url = format!("{}?schema=paypalv1.1", self.user_info_endpoint());
		let headers = [("authorization", format!("Bearer {access_token}")), ("accept", "application/json".to_string())];
		let Some(info) = self.0.get_json(&url, &headers).await?.filter(truthy) else {
			self.0.logger.error("Failed to fetch user info from PayPal");
			return Ok(None);
		};
		if let Some(id_token) = tokens.id_token.as_deref().filter(|s| !s.is_empty()) {
			let Some(claims) = oauth2::decode_jwt(id_token) else {
				self.0.logger.log(
					Level::Error,
					"Failed to decode PayPal ID token:",
					vec![json!({ "name": "JWTInvalid", "message": "Invalid JWT" })],
				);
				return Ok(None);
			};
			let id_token_subject = claims.get("sub").cloned().unwrap_or(Value::Null);
			// OIDC binds UserInfo to the ID Token with `sub`. Keep `user_id`
			// as the account id below for existing PayPal account mappings.
			let user_info_subject = info.get("sub").filter(|v| !v.is_null()).cloned().unwrap_or_else(|| field(&info, "user_id"));
			if !truthy(&id_token_subject) || user_info_subject != id_token_subject {
				self.0.logger.error("PayPal user info subject does not match ID token subject");
				return Ok(None);
			}
		}
		let user = user_map(&[
			("name", field(&info, "name")),
			("email", field(&info, "email")),
			("image", field(&info, "picture")),
			("emailVerified", field(&info, "email_verified")),
		]);
		self.0.user_info(user, info).await
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for PayPal {
	fn id(&self) -> &str {
		"paypal"
	}
	fn name(&self) -> &str {
		"PayPal"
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
			self.0.logger.error("Client Id and Client Secret is required for PayPal. Make sure to provide them in the options.");
			return Err(Error::config("CLIENT_ID_AND_SECRET_REQUIRED"));
		}
		// Log in with PayPal has no OAuth2 scopes; sending any is an "invalid scope" error.
		let mut u = super::auth_url(&self.0, self.authorization_endpoint(), &req, vec![]);
		u.code_verifier = Some(&req.code_verifier);
		u.prompt = o.prompt.as_deref();
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let call = token_call(&self.0, self.token_endpoint(), TokenEndpointAuth::Basic, false);
		let redirect = super::redirect(&self.0, &req.redirect_uri);
		match oauth2::validate_authorization_code(self.0.http.as_ref(), &call, &req.code, req.code_verifier.as_deref(), &redirect, None).await {
			Ok(tokens) => Ok(Some(tokens)),
			Err(e) => {
				self.0.logger.log(Level::Error, "PayPal token exchange failed:", vec![error_value(&e)]);
				Err(Error::config("FAILED_TO_GET_ACCESS_TOKEN"))
			}
		}
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str) -> Result<Tokens> {
		// A user `refreshAccessToken` is called outside the `try`.
		if self.0.options.refresh_access_token.is_some() {
			return refresh(&self.0, self.token_endpoint(), TokenEndpointAuth::Basic, refresh_token).await;
		}
		match refresh(&self.0, self.token_endpoint(), TokenEndpointAuth::Basic, refresh_token).await {
			Ok(tokens) => Ok(tokens),
			Err(e) => {
				self.0.logger.log(Level::Error, "PayPal token refresh failed:", vec![error_value(&e)]);
				Err(Error::config("FAILED_TO_REFRESH_ACCESS_TOKEN"))
			}
		}
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let Some(access_token) = tokens.access_token.as_deref().filter(|s| !s.is_empty()) else {
			self.0.logger.error("Access token is required to fetch PayPal user info");
			return Ok(None);
		};
		match self.fetch_user(tokens, access_token).await {
			Ok(info) => Ok(info),
			Err(e) => {
				self.0.logger.log(Level::Error, "Failed to fetch user info from PayPal:", vec![error_value(&e)]);
				Ok(None)
			}
		}
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(field(profile, "user_id"))
	}
}
