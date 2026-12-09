//! Microsoft Entra ID, `social-providers/microsoft-entra-id.ts` upstream.
//!
//! Upstream rejects `clientSecret` together with `clientAssertion` when the
//! provider is constructed. A Rust provider is built infallibly, so the same
//! error is raised by the authorization, code exchange and refresh calls.
//!
//! The profile photo request is sent, but `HttpClient` only returns JSON, so
//! the image bytes are not available and `picture` is left as the token has it.

use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::{Error, Result};
use crate::http_client::FetchRequest;
use crate::oauth2::{self, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, IdTokenConfig, Provider, UserInfo, UserInfoInput, user_map};

/// Microsoft's fixed tenant id for personal (consumer) accounts.
const CONSUMER_TENANT_ID: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const DEFAULT_SCOPES: [&str; 5] = ["openid", "profile", "email", "User.Read", "offline_access"];

pub struct Microsoft(pub Base);

impl Microsoft {
	fn tenant(&self) -> String {
		self.0.options.str("tenantId").unwrap_or("common").to_string()
	}

	/// The authority without trailing slashes.
	fn authority(&self) -> String {
		self.0.options.str("authority").unwrap_or("https://login.microsoftonline.com").trim_end_matches('/').to_string()
	}

	fn endpoint(&self, path: &str) -> String {
		format!("{}/{}/oauth2/v2.0/{path}", self.authority(), self.tenant())
	}

	/// A client assertion replaces the secret; without one, the default applies.
	fn token_auth(&self) -> TokenEndpointAuth {
		match &self.0.options.client_assertion {
			Some(f) => TokenEndpointAuth::PrivateKeyJwt(f.clone()),
			None => TokenEndpointAuth::Default,
		}
	}

	fn check(&self) -> Result<()> {
		let o = &self.0.options;
		if o.client_secret.as_deref().is_some_and(|s| !s.is_empty()) && o.client_assertion.is_some() {
			return Err(Error::config("Microsoft Entra ID clientAssertion cannot be combined with clientSecret"));
		}
		Ok(())
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Microsoft {
	identity!("microsoft", "Microsoft EntraID");
	fn validate_options(&self) -> Result<()> {
		self.check()
	}

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		// Public clients (PKCE only) are supported, so clientSecret is not required.
		if self.0.options.primary_client_id().is_none() {
			self.0.logger.error("Client Id is required for Microsoft Entra ID. Make sure to provide it in the options.");
			return Err(Error::config("CLIENT_ID_AND_SECRET_REQUIRED"));
		}
		let scopes = self.0.scopes(&DEFAULT_SCOPES, &req.scopes);
		let endpoint = self.endpoint("authorize");
		let mut u = util::auth_url(&self.0, &endpoint, &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		u.prompt = self.0.options.prompt.as_deref();
		u.login_hint = req.login_hint.as_deref();
		oauth2::create_authorization_url(u)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let endpoint = self.endpoint("token");
		let mut call = self.0.token_call(&endpoint);
		call.auth = self.token_auth();
		util::exchange(&self.0, &call, &req, true).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		// The scopes are sent with the request, as Microsoft expects.
		let scope = self.0.scopes(&DEFAULT_SCOPES, &[]).join(" ");
		util::refresh_with(&self.0, &self.endpoint("token"), refresh_token, self.token_auth(), vec![("scope".into(), scope)]).await
	}

	fn id_token(&self) -> Option<IdTokenConfig> {
		let (tenant, authority) = (self.tenant(), self.authority());
		// The issuer varies per tenant on the multi-tenant endpoints, so only
		// specific tenants have it checked here.
		let multi_tenant = matches!(tenant.as_str(), "common" | "organizations" | "consumers");
		let issuer = if multi_tenant { vec![] } else { vec![format!("{authority}/{tenant}/v2.0")] };
		let jwks_url = format!("{authority}/{tenant}/discovery/v2.0/keys");
		// The multi-tenant endpoints skip the issuer check and the organizations
		// and consumers key sets overlap, so enforce the tenant binding here:
		// the issuer must name the token's own tenant, and the account class
		// must match the configured restriction.
		let verify: crate::social::ClaimsCheck = Arc::new(move |claims: &Map<String, Value>| {
			let Some(tid) = claims.get("tid").and_then(Value::as_str) else { return false };
			if claims.get("iss").and_then(Value::as_str) != Some(format!("{authority}/{tid}/v2.0").as_str()) {
				return false;
			}
			!(tenant == "organizations" && tid == CONSUMER_TENANT_ID) && !(tenant == "consumers" && tid != CONSUMER_TENANT_ID)
		});
		Some(IdTokenConfig {
			jwks_url: Some(jwks_url),
			issuer,
			audience: self.0.options.client_ids(),
			algorithms: vec!["RS256".into()],
			max_token_age: Some(3600),
			verify_claims: Some(verify),
			..Default::default()
		})
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let Some(id_token) = tokens.id_token.as_deref().filter(|t| !t.is_empty()) else { return Ok(None) };
		let user = util::decode_jwt(id_token)?;
		if user.get("oid").and_then(Value::as_str).is_none_or(|oid| oid.trim().is_empty()) {
			self.0.logger.error("Microsoft Entra ID token did not include a valid oid claim; unable to resolve a stable account identifier.");
			return Ok(None);
		}
		let o = &self.0.options;
		if !o.flag("disableProfilePhoto").unwrap_or(false) && tokens.access_token.as_deref().is_some_and(|t| !t.is_empty()) {
			let size = o.extra.get("profilePhotoSize").filter(|v| util::truthy(v)).map(Value::to_string).unwrap_or_else(|| "48".into());
			let url = format!("https://graph.microsoft.com/v1.0/me/photos/{size}x{size}/$value");
			// The response is binary, which `HttpClient` cannot return; a failed
			// request must not fail the sign-in either.
			let _ = self.0.http.fetch(FetchRequest::get(url).header("authorization", util::bearer(tokens)).follow_redirects()).await;
		}
		// Entra ID has no email_verified claim unless configured as an optional
		// claim; fall back to the verified email lists, then to false.
		let verified = match user.get("email_verified") {
			Some(v) => oauth2::parse_string_boolean(v).unwrap_or(false),
			None => util::truthy_str(user.get("email")).is_some_and(|email| {
				["verified_primary_email", "verified_secondary_email"]
					.iter()
					.any(|k| user.get(k).and_then(Value::as_array).is_some_and(|l| l.iter().any(|e| e.as_str() == Some(email))))
			}),
		};
		let map = user_map(&[
			("name", util::field(&user, "name")),
			("email", util::field(&user, "email")),
			("image", util::field(&user, "picture")),
			("emailVerified", json!(verified)),
		]);
		self.0.user_info(map, user).await
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "oid"))
	}
}
