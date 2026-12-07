//! Vercel, `social-providers/vercel.ts` upstream.

use serde_json::{Value, json};

use super::{bearer, field, nullish, token_call};
use crate::error::{Error, Result};
use crate::http_client::HttpClient;
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

pub struct Vercel(pub Base);

impl Vercel {
	/// The checks upstream runs when the provider is constructed.
	fn check_options(&self) -> Result<()> {
		let o = &self.0.options;
		let method = o.token_endpoint_auth.as_ref().map(|a| a.method.as_str());
		let has_secret = o.client_secret.as_deref().is_some_and(|s| !s.is_empty());
		match method {
			Some(m @ ("private_key_jwt" | "none")) if has_secret => {
				Err(Error::config(format!("Vercel {m} token endpoint authentication cannot be combined with clientSecret")))
			}
			Some(m @ ("client_secret_basic" | "client_secret_post")) if !has_secret => {
				Err(Error::config(format!("Vercel {m} token endpoint authentication requires clientSecret")))
			}
			_ => Ok(()),
		}
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Vercel {
	fn validate_options(&self) -> Result<()> {
		self.check_options()
	}
	fn id(&self) -> &str {
		"vercel"
	}
	fn name(&self) -> &str {
		"Vercel"
	}
	fn options(&self) -> &ProviderOptions {
		&self.0.options
	}
	fn http(&self) -> &dyn HttpClient {
		self.0.http.as_ref()
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		if req.code_verifier.is_empty() {
			return Err(Error::config("codeVerifier is required for Vercel"));
		}
		// No default scopes: only configured and requested ones.
		let mut scopes = self.0.options.scope.clone();
		scopes.extend(req.scopes.iter().cloned());
		let mut u = super::auth_url(&self.0, "https://vercel.com/oauth/authorize", &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let call = token_call(&self.0, "https://api.vercel.com/login/oauth/token", self.0.options.token_auth(), true);
		let redirect = super::redirect(&self.0, &req.redirect_uri);
		oauth2::validate_authorization_code(self.0.http.as_ref(), &call, &req.code, req.code_verifier.as_deref(), &redirect, None)
			.await
			.map(Some)
	}

	/// Upstream defines no `refreshAccessToken`, even when the user sets one.
	fn can_refresh(&self) -> bool {
		false
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let headers = [("authorization", bearer(tokens))];
		let Some(profile) = self.0.get_json("https://api.vercel.com/login/oauth/userinfo", &headers).await? else { return Ok(None) };
		let user = user_map(&[
			("name", nullish(&[field(&profile, "name"), field(&profile, "preferred_username"), json!("")])),
			("email", field(&profile, "email")),
			("image", field(&profile, "picture")),
			("emailVerified", nullish(&[field(&profile, "email_verified"), json!(false)])),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(field(profile, "sub"))
	}
}
