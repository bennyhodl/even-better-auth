//! Paybin, `social-providers/paybin.ts` upstream.

use serde_json::{Value, json};

use super::{decode_id_token, field, or, refresh, token_call};
use crate::error::{Error, Result};
use crate::http_client::HttpClient;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};

pub struct Paybin(pub Base);

impl Paybin {
	/// `options.issuer || "https://idp.paybin.io"`.
	fn issuer_url(&self) -> &str {
		self.0.options.str("issuer").unwrap_or("https://idp.paybin.io")
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Paybin {
	fn id(&self) -> &str {
		"paybin"
	}
	fn name(&self) -> &str {
		"Paybin"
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
			self.0.logger.error("Client Id and Client Secret is required for Paybin. Make sure to provide them in the options.");
			return Err(Error::config("CLIENT_ID_AND_SECRET_REQUIRED"));
		}
		if req.code_verifier.is_empty() {
			return Err(Error::config("codeVerifier is required for Paybin"));
		}
		let scopes = self.0.scopes(&["openid", "email", "profile"], &req.scopes);
		let endpoint = format!("{}/oauth2/authorize", self.issuer_url());
		let mut u = super::auth_url(&self.0, &endpoint, &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		u.prompt = o.prompt.as_deref();
		u.login_hint = req.login_hint.as_deref();
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let endpoint = format!("{}/oauth2/token", self.issuer_url());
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
		refresh(&self.0, &format!("{}/oauth2/token", self.issuer_url()), TokenEndpointAuth::Default, refresh_token).await
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let Some(id_token) = tokens.id_token.as_deref().filter(|s| !s.is_empty()) else { return Ok(None) };
		let profile = Value::Object(decode_id_token(id_token)?);
		let user = user_map(&[
			("name", or(&[field(&profile, "name"), field(&profile, "preferred_username"), json!("")])),
			("email", field(&profile, "email")),
			("image", field(&profile, "picture")),
			("emailVerified", or(&[field(&profile, "email_verified"), json!(false)])),
		]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(field(profile, "sub"))
	}
}
