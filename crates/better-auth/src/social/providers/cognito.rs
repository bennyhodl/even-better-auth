//! Cognito, `social-providers/cognito.ts` upstream.
//!
//! Upstream validates `domain`, `region` and `userPoolId` when the provider is
//! constructed. A Rust provider is built infallibly, so the same check runs
//! (with the same log and error) the first time an endpoint is needed.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};

use super::group_a_util::{self as util, identity};
use crate::error::{Error, Result};
use crate::oauth2::{self, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange, IdTokenConfig, Provider, UserInfo, UserInfoInput, user_map};

/// `encodeURIComponent`'s unreserved set.
const URI_COMPONENT: &AsciiSet =
	&NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'!').remove(b'~').remove(b'*').remove(b'\'').remove(b'(').remove(b')');

pub struct Cognito(pub Base);

struct Endpoints {
	authorization: String,
	token: String,
	userinfo: String,
	issuer: String,
	jwks: String,
}

impl Cognito {
	fn endpoints(&self) -> Option<Endpoints> {
		let o = &self.0.options;
		let (domain, region, pool) = (o.str("domain")?, o.str("region")?, o.str("userPoolId")?);
		let clean = domain.strip_prefix("https://").or_else(|| domain.strip_prefix("http://")).unwrap_or(domain);
		let issuer = format!("https://cognito-idp.{region}.amazonaws.com/{pool}");
		Some(Endpoints {
			authorization: format!("https://{clean}/oauth2/authorize"),
			token: format!("https://{clean}/oauth2/token"),
			userinfo: format!("https://{clean}/oauth2/userinfo"),
			jwks: format!("{issuer}/.well-known/jwks.json"),
			issuer,
		})
	}

	fn require_endpoints(&self) -> Result<Endpoints> {
		self.endpoints().ok_or_else(|| {
			self.0.logger.error("Domain, region and userPoolId are required for Amazon Cognito. Make sure to provide them in the options.");
			Error::config("DOMAIN_AND_REGION_REQUIRED")
		})
	}

	async fn user_from_id_token(&self, id_token: &str) -> Result<Option<UserInfo>> {
		let mut profile = util::decode_jwt(id_token)?;
		profile["name"] = json!(util::first_str(&profile, &["name", "given_name", "username"]));
		let user = user_map(&[
			("name", util::field(&profile, "name")),
			("email", util::field(&profile, "email")),
			("image", util::field(&profile, "picture")),
			("emailVerified", util::field(&profile, "email_verified")),
		]);
		self.0.user_info(user, profile).await
	}

	async fn user_from_userinfo(&self, tokens: &Tokens, endpoint: &str) -> Result<Option<UserInfo>> {
		let Some(info) = self.0.get_json(endpoint, &[("authorization", util::bearer(tokens))]).await?.filter(util::truthy) else {
			return Ok(None);
		};
		// The user info endpoint returns `email_verified` as a string.
		let verified = info.get("email_verified").and_then(oauth2::parse_string_boolean).unwrap_or(false);
		let user = user_map(&[
			("name", json!(util::first_str(&info, &["name", "given_name", "username"]))),
			("email", util::field(&info, "email")),
			("image", util::field(&info, "picture")),
			("emailVerified", json!(verified)),
		]);
		self.0.user_info(user, info).await
	}
}

/// Cognito wants `%20` in `scope`, where `URLSearchParams` writes `+`.
fn encode_scope(url: url::Url) -> Result<url::Url> {
	let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
	let Some(scope) = pairs.iter().find(|(k, _)| k == "scope").map(|(_, v)| v.clone()).filter(|s| !s.is_empty()) else { return Ok(url) };
	let rest = pairs.iter().filter(|(k, _)| k != "scope");
	let query = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(rest).finish();
	let mut url = url;
	url.set_query(if query.is_empty() { None } else { Some(&query) });
	let href = url.to_string();
	let separator = if href.contains('?') { "&" } else { "?" };
	url::Url::parse(&format!("{href}{separator}scope={}", utf8_percent_encode(&scope, URI_COMPONENT)))
		.map_err(|e| Error::internal(format!("Invalid URL: {e}")))
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Provider for Cognito {
	fn validate_options(&self) -> Result<()> {
		self.require_endpoints().map(|_| ())
	}
	identity!("cognito", "Cognito");

	async fn create_authorization_url(&self, req: AuthorizationRequest) -> Result<url::Url> {
		let endpoints = self.require_endpoints()?;
		let o = &self.0.options;
		if o.primary_client_id().is_none() {
			self.0.logger.error("ClientId is required for Amazon Cognito. Make sure to provide them in the options.");
			return Err(Error::config("CLIENT_ID_AND_SECRET_REQUIRED"));
		}
		if o.flag("requireClientSecret") == Some(true) && o.client_secret.as_deref().is_none_or(str::is_empty) {
			self.0.logger.error("Client Secret is required when requireClientSecret is true. Make sure to provide it in the options.");
			return Err(Error::config("CLIENT_SECRET_REQUIRED"));
		}
		let scopes = self.0.scopes(&["openid", "profile", "email"], &req.scopes);
		let identity_provider: Vec<(String, String)> =
			o.str("identityProvider").map(|p| ("identity_provider".to_string(), p.to_string())).into_iter().collect();
		let mut u = util::auth_url(&self.0, &endpoints.authorization, &req, scopes);
		u.code_verifier = Some(&req.code_verifier);
		u.prompt = o.prompt.as_deref();
		u.additional_params = util::merge_params(identity_provider, &req.additional_params);
		encode_scope(oauth2::create_authorization_url(u)?)
	}

	async fn validate_authorization_code(&self, req: CodeExchange) -> Result<Option<Tokens>> {
		let endpoints = self.require_endpoints()?;
		util::exchange(&self.0, &self.0.token_call(&endpoints.token), &req, true).await
	}

	fn can_refresh(&self) -> bool {
		true
	}
	async fn refresh_access_token(&self, refresh_token: &str, _ctx: &Value) -> Result<Tokens> {
		let endpoints = self.require_endpoints()?;
		self.0.refresh(&endpoints.token, refresh_token).await
	}

	fn id_token(&self) -> Option<IdTokenConfig> {
		let endpoints = self.endpoints()?;
		Some(IdTokenConfig {
			jwks_url: Some(endpoints.jwks),
			issuer: vec![endpoints.issuer],
			audience: self.0.options.client_ids(),
			algorithms: vec!["RS256".into()],
			max_token_age: Some(3600),
			..Default::default()
		})
	}

	async fn get_user_info(&self, tokens: &Tokens, _input: &UserInfoInput) -> Result<Option<UserInfo>> {
		if let Some(r) = self.0.user_info_override(tokens).await {
			return r;
		}
		let endpoints = self.require_endpoints()?;
		if let Some(id_token) = tokens.id_token.as_deref().filter(|t| !t.is_empty()) {
			match self.user_from_id_token(id_token).await {
				Ok(user) => return Ok(user),
				Err(e) => self.0.logger.error_with("Failed to decode ID token:", e),
			}
		}
		if tokens.access_token.as_deref().is_some_and(|t| !t.is_empty()) {
			match self.user_from_userinfo(tokens, &endpoints.userinfo).await {
				Ok(Some(user)) => return Ok(Some(user)),
				Ok(None) => {}
				Err(e) => self.0.logger.error_with("Failed to fetch user info from Cognito:", e),
			}
		}
		Ok(None)
	}

	async fn account_subject(&self, _tokens: &Tokens, profile: &Value) -> Result<Value> {
		Ok(util::field(profile, "sub"))
	}
}
