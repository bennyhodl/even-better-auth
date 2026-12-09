//! Apple, `social-providers/apple.ts` upstream.

use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::Result;
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, IdTokenConfig, Provider, UserInfo, UserInfoInput, user_map};

const TOKEN_ENDPOINT: &str = "https://appleid.apple.com/auth/token";
const JWKS: &str = "https://appleid.apple.com/auth/keys";
const ISSUER: &str = "https://appleid.apple.com";

pub struct Apple(pub Base);

impl Apple {
	/// `options.audience` when non-empty, else `appBundleIdentifier`, else the client ids.
	fn audience(&self) -> Vec<String> {
		let o = &self.0.options;
		match o.extra.get("audience") {
			Some(Value::String(s)) if !s.is_empty() => return vec![s.clone()],
			Some(Value::Array(a)) if !a.is_empty() => return a.iter().filter_map(Value::as_str).map(String::from).collect(),
			_ => {}
		}
		match o.str("appBundleIdentifier") {
			Some(b) => vec![b.to_string()],
			None => o.client_ids(),
		}
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Apple {
	identity!("apple", "Apple");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		util::require_credentials(&self.0, "Client ID and client secret are required for Apple. Make sure to provide them in the options.")?;
		let scopes = self.0.scopes(&["email", "name"], &req.scopes);
		let mut u = util::auth_url(&self.0, "https://appleid.apple.com/auth/authorize", &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		u.response_mode = Some("form_post");
		u.response_type = Some("code id_token");
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		util::exchange(&self.0, &self.0.token_call(TOKEN_ENDPOINT), &req, true).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		self.0.refresh(TOKEN_ENDPOINT, refresh_token).await
	}

	fn id_token(&self) -> Option<IdTokenConfig> {
		Some(IdTokenConfig {
			jwks_url: Some(JWKS.into()),
			issuer: vec![ISSUER.into()],
			audience: self.audience(),
			algorithms: vec!["RS256".into()],
			max_token_age: Some(3600),
			nonce_sha256: true,
			..Default::default()
		})
	}

	async fn get_user_info(&self, tokens: &Tokens, input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let Some(id_token) = tokens.id_token.as_deref().filter(|t| !t.is_empty()) else { return Ok(None) };
		let mut profile = util::decode_jwt(id_token)?;
		let name = match input.user.as_ref().and_then(|u| u.get("name")).filter(|n| util::truthy(n)) {
			Some(n) => format!("{} {}", util::first_str(n, &["firstName"]), util::first_str(n, &["lastName"])).trim().to_string(),
			None => util::first_str(&profile, &["name"]).to_string(),
		};
		let verified = profile.get("email_verified").and_then(oauth2::parse_string_boolean).unwrap_or(false);
		profile["name"] = json!(name);
		let user = user_map(&[("name", json!(name)), ("emailVerified", json!(verified)), ("email", util::field(&profile, "email"))]);
		self.0.user_info(user, profile).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "sub"))
	}
}
