//! Google, `social-providers/google.ts` upstream.

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::super::{AuthorizationRequest, Base, CodeExchange, IdTokenConfig, Provider, ProviderOptions, UserInfo, UserInfoInput, user_map};
use crate::error::{Error, Result};
use crate::http_client::HttpClient;
use crate::oauth2::{self, Tokens};

const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const CERTS: &str = "https://www.googleapis.com/oauth2/v3/certs";
const ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];

pub struct Google(pub Base);

/// `isGoogleHostedDomainAllowed`.
pub fn hosted_domain_allowed(configured: Option<&str>, token_hd: Option<&Value>) -> bool {
	let Some(configured) = configured else { return true };
	match token_hd.and_then(Value::as_str) {
		Some(hd) if !hd.is_empty() => configured == "*" || hd == configured,
		_ => false,
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Google {
	fn id(&self) -> &str {
		"google"
	}
	fn name(&self) -> &str {
		"Google"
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
			self.0.logger.error("Client Id and Client Secret is required for Google. Make sure to provide them in the options.");
			return Err(Error::config("CLIENT_ID_AND_SECRET_REQUIRED"));
		}
		if req.code_verifier.is_empty() {
			return Err(Error::config("codeVerifier is required for Google"));
		}
		let scopes = self.0.scopes(&["email", "profile", "openid"], &req.scopes);
		let mut params = vec![];
		if o.flag("includeGrantedScopes") != Some(false) {
			params.push(("include_granted_scopes".to_string(), "true".to_string()));
		}
		for (k, v) in &req.additional_params {
			params.retain(|(n, _)| n != k);
			params.push((k.clone(), v.clone()));
		}
		let display = req.display.clone().or_else(|| o.str("display").map(String::from));
		let mut u = self.0.auth_url("https://accounts.google.com/o/oauth2/v2/auth", &req, scopes);
		u.access_type = o.str("accessType");
		u.display = display.as_deref();
		u.hd = o.str("hd");
		u.additional_params = params;
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		self.0.exchange(TOKEN_ENDPOINT, &req).await.map(Some)
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str) -> Result<Tokens> {
		self.0.refresh(TOKEN_ENDPOINT, refresh_token).await
	}

	fn id_token(&self) -> Option<IdTokenConfig> {
		let hd = self.0.options.str("hd").map(String::from);
		Some(IdTokenConfig {
			jwks_url: Some(CERTS.into()),
			issuer: ISSUERS.iter().map(|s| s.to_string()).collect(),
			audience: self.0.options.client_ids(),
			algorithms: vec!["RS256".into()],
			max_token_age: Some(3600),
			verify_claims: hd.map(|hd| {
				let f: crate::social::ClaimsCheck =
					Arc::new(move |c: &Map<String, Value>| hosted_domain_allowed(Some(&hd), c.get("hd")));
				f
			}),
			..Default::default()
		})
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let Some(id_token) = &tokens.id_token else { return Ok(None) };
		let Some(profile) = oauth2::decode_jwt(id_token) else { return Ok(None) };
		let hd = self.0.options.str("hd");
		if !hosted_domain_allowed(hd, profile.get("hd")) {
			let got = profile.get("hd").and_then(Value::as_str).unwrap_or("<missing>");
			self.0.logger.error(&format!(
				"Google sign-in rejected: id token hosted domain (hd) \"{got}\" does not satisfy the configured \"hd\" option \"{}\".",
				hd.unwrap_or_default()
			));
			return Ok(None);
		}
		let g = |k: &str| profile.get(k).cloned().unwrap_or(Value::Null);
		let user = user_map(&[("name", g("name")), ("email", g("email")), ("image", g("picture")), ("emailVerified", g("email_verified"))]);
		self.0.user_info(user, Value::Object(profile)).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(profile.get("sub").cloned().unwrap_or(json!(null)))
	}
}
