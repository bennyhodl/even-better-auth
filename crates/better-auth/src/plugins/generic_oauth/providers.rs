//! Ready-made [`Config`]s for well-known providers, `generic-oauth/providers`
//! upstream. The ones that read the profile from the provider's API take the
//! HTTP client to do it with: pass the server's.

use serde_json::{Map, Value, json};

use super::Config;
use crate::callback::Callback;
use crate::error::{Error, Result};
use crate::http_client::{FetchRequest, SharedHttp};
use crate::oauth2::{self, Tokens};
use crate::runtime::boxed;
use crate::social::TokenEndpointAuthOption;

/// `BaseOAuthProviderOptions`: what every helper takes.
#[derive(Debug, Clone, Default)]
pub struct HelperOptions {
	pub client_id: String,
	pub client_secret: Option<String>,
	pub token_endpoint_auth: Option<TokenEndpointAuthOption>,
	/// Replaces the helper's default scopes.
	pub scopes: Option<Vec<String>>,
	pub redirect_uri: Option<String>,
	pub end_session_endpoint: Option<String>,
	pub post_logout_redirect_uri: Option<String>,
	pub disable_provider_logout: bool,
	pub pkce: Option<bool>,
	pub disable_implicit_sign_up: bool,
	pub disable_sign_up: bool,
	pub override_user_info: bool,
}

impl HelperOptions {
	fn config(self, provider_id: &str, default_scopes: &[&str]) -> Config {
		Config {
			provider_id: provider_id.into(),
			client_id: self.client_id,
			client_secret: self.client_secret,
			token_endpoint_auth: self.token_endpoint_auth,
			scopes: Some(self.scopes.unwrap_or_else(|| default_scopes.iter().map(|s| s.to_string()).collect())),
			redirect_uri: self.redirect_uri,
			end_session_endpoint: self.end_session_endpoint,
			post_logout_redirect_uri: self.post_logout_redirect_uri,
			disable_provider_logout: self.disable_provider_logout,
			pkce: self.pkce,
			disable_implicit_sign_up: self.disable_implicit_sign_up,
			disable_sign_up: self.disable_sign_up,
			override_user_info: self.override_user_info,
			..Default::default()
		}
	}
}

const OIDC_SCOPES: [&str; 3] = ["openid", "profile", "email"];

/// A profile object without the fields the provider did not send.
fn profile(fields: &[(&str, Option<&Value>)]) -> Value {
	Value::Object(fields.iter().filter_map(|(k, v)| v.map(|v| ((*k).to_string(), v.clone()))).collect())
}

/// `accountSubject: ({ profile }) => profile[key] ?? ""`.
fn subject(key: &'static str) -> Option<Callback> {
	Some(Callback::new(move |args| {
		let subject = args.first().and_then(|a| a["profile"].get(key)).filter(|v| !v.is_null()).cloned();
		boxed(async move { Ok(subject.unwrap_or_else(|| json!(""))) })
	}))
}

/// A `getUserInfo` that asks the provider's API: `request` builds the call
/// from the tokens (or declines to), `read` turns its answer into a profile.
fn api_user_info(http: SharedHttp, request: fn(&Tokens) -> Option<FetchRequest>, read: fn(Value) -> Option<Value>) -> Option<Callback> {
	Some(Callback::new(move |args| {
		let http = http.clone();
		boxed(async move {
			let tokens = Tokens::from_json(args.first().unwrap_or(&Value::Null));
			let Some(request) = request(&tokens) else { return Ok(Value::Null) };
			let Some(data) = http.fetch(request.follow_redirects()).await?.data().filter(crate::db::schema::truthy) else { return Ok(Value::Null) };
			Ok(read(data).unwrap_or(Value::Null))
		})
	}))
}

/// `Authorization: <scheme> ${tokens.accessToken}`.
fn authorized(url: &str, scheme: &str, tokens: &Tokens) -> FetchRequest {
	FetchRequest::get(url).header("authorization", format!("{scheme} {}", tokens.access_token.as_deref().unwrap_or("undefined")))
}

fn oidc(provider_id: &str, base: &str, options: HelperOptions) -> Config {
	Config { discovery_url: Some(format!("{base}/.well-known/openid-configuration")), ..options.config(provider_id, &OIDC_SCOPES) }
}

/// Auth0, by tenant domain (`dev-xxx.eu.auth0.com`, with or without a scheme).
pub fn auth0(domain: &str, options: HelperOptions) -> Result<Config> {
	let with_scheme = if domain.starts_with("http://") || domain.starts_with("https://") { domain.to_string() } else { format!("https://{domain}") };
	let url = url::Url::parse(&with_scheme).map_err(|e| Error::internal(format!("Invalid URL: {e}")))?;
	let host = match (url.host_str(), url.port()) {
		(Some(host), Some(port)) => format!("{host}:{port}"),
		(host, _) => host.unwrap_or_default().to_string(),
	};
	Ok(oidc("auth0", &format!("https://{host}"), options))
}

/// Okta, by issuer (`https://dev-xxxxx.okta.com/oauth2/default`).
pub fn okta(issuer: &str, options: HelperOptions) -> Config {
	oidc("okta", issuer.strip_suffix('/').unwrap_or(issuer), options)
}

/// Keycloak, by issuer (`https://my-domain/realms/MyRealm`).
pub fn keycloak(issuer: &str, options: HelperOptions) -> Config {
	oidc("keycloak", issuer.strip_suffix('/').unwrap_or(issuer), options)
}

pub fn gumroad(options: HelperOptions, http: SharedHttp) -> Config {
	Config {
		account_subject: subject("id"),
		authorization_url: Some("https://gumroad.com/oauth/authorize".into()),
		token_url: Some("https://api.gumroad.com/oauth/token".into()),
		get_user_info: api_user_info(
			http,
			|tokens| Some(authorized("https://api.gumroad.com/v2/user", "Bearer", tokens)),
			|data| {
				let user = data.get("user").filter(|u| crate::db::schema::truthy(u) && data.get("success").is_some_and(crate::db::schema::truthy))?;
				Some(profile(&[
					("id", user.get("user_id")),
					("name", user.get("name")),
					("email", user.get("email")),
					("image", user.get("profile_url")),
					("emailVerified", Some(&json!(false))),
				]))
			},
		),
		..options.config("gumroad", &["view_profile"])
	}
}

pub fn hubspot(options: HelperOptions, http: SharedHttp) -> Config {
	Config {
		account_subject: subject("id"),
		authorization_url: Some("https://app.hubspot.com/oauth/authorize".into()),
		token_url: Some("https://api.hubapi.com/oauth/v1/token".into()),
		authentication: Some("post".into()),
		get_user_info: api_user_info(
			http,
			|tokens| {
				let token = tokens.access_token.as_deref().filter(|t| !t.is_empty())?;
				let url = format!("https://api.hubapi.com/oauth/v1/access-tokens/{}", crate::url::encode_uri_component(token));
				Some(FetchRequest::get(url).header("content-type", "application/json"))
			},
			|data| {
				let truthy = |v: Option<&Value>| v.filter(|v| crate::db::schema::truthy(v)).cloned();
				let id = truthy(data.get("user_id")).or_else(|| truthy(data.get("signed_access_token").and_then(|t| t.get("userId"))))?;
				Some(profile(&[("id", Some(&id)), ("name", data.get("user")), ("email", data.get("user")), ("emailVerified", Some(&json!(false)))]))
			},
		),
		..options.config("hubspot", &["oauth"])
	}
}

/// LINE. `provider_id` tells several channels (countries) apart; default
/// `line`.
pub fn line(provider_id: Option<&str>, options: HelperOptions, http: SharedHttp) -> Config {
	const USER_INFO_URL: &str = "https://api.line.me/oauth2/v2.1/userinfo";
	fn from(p: &Value) -> Value {
		profile(&[
			("sub", p.get("sub")),
			("name", p.get("name")),
			("email", p.get("email")),
			("image", p.get("picture")),
			("emailVerified", Some(&json!(false))),
		])
	}
	let get_user_info = Callback::new(move |args| {
		let http = http.clone();
		boxed(async move {
			let tokens = Tokens::from_json(args.first().unwrap_or(&Value::Null));
			// The ID token carries the profile; the user info endpoint is the fallback.
			if let Some(claims) = tokens.id_token.as_deref().and_then(oauth2::decode_jwt) {
				return Ok(from(&Value::Object(claims)));
			}
			let data = http.fetch(authorized(USER_INFO_URL, "Bearer", &tokens).follow_redirects()).await?.data();
			Ok(data.filter(crate::db::schema::truthy).map(|d| from(&d)).unwrap_or(Value::Null))
		})
	});
	Config {
		account_subject: subject("sub"),
		authorization_url: Some("https://access.line.me/oauth2/v2.1/authorize".into()),
		token_url: Some("https://api.line.me/oauth2/v2.1/token".into()),
		user_info_url: Some(USER_INFO_URL.into()),
		get_user_info: Some(get_user_info),
		..options.config(provider_id.unwrap_or("line"), &OIDC_SCOPES)
	}
}

/// `getMicrosoftProfileName`: `name`, else the given and family names.
fn microsoft_name(p: &Map<String, Value>) -> Option<Value> {
	let present = |k: &str| p.get(k).filter(|v| !v.is_null());
	if let Some(name) = present("name") {
		return Some(name.clone());
	}
	let part = |a: &str, b: &str| present(a).or_else(|| present(b)).map(crate::js::string).unwrap_or_default();
	let joined = format!("{} {}", part("given_name", "givenname"), part("family_name", "familyname")).trim().to_string();
	(!joined.is_empty()).then(|| json!(joined))
}

/// Microsoft Entra ID, for one tenant (its GUID). The account is the
/// token's `oid`, and ID tokens must verify against the tenant's keys.
pub fn microsoft_entra_id(tenant_id: &str, options: HelperOptions, http: SharedHttp) -> Result<Config> {
	const USER_INFO_URL: &str = "https://graph.microsoft.com/oidc/userinfo";
	let tenant = tenant_id.to_lowercase();
	let groups: Vec<&str> = tenant.split('-').collect();
	let is_guid = groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
		&& groups.iter().all(|g| g.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
	if !is_guid {
		return Err(Error::internal(
			"The generic microsoftEntraId helper requires a concrete Microsoft Entra tenant GUID. Use the built-in Microsoft provider for common, organizations, or consumers.",
		));
	}
	// `claims` win over `graph` (the user info endpoint's answer), which is
	// only trusted when it describes the token's subject.
	fn user_info(claims: &Map<String, Value>, graph: Option<&Map<String, Value>>, oid: &str) -> Result<Value> {
		let present = |m: &Map<String, Value>, k: &str| m.get(k).filter(|v| !v.is_null()).cloned();
		let both = |k: &str| present(claims, k).or_else(|| graph.and_then(|g| present(g, k)));
		let mut out = graph.cloned().unwrap_or_default();
		out.extend(claims.clone());
		let email = both("email");
		// Without the endpoint's answer upstream asks whether the claim is
		// truthy, with it whether there is one.
		let has_email = if graph.is_some() { email.is_some() } else { email.as_ref().is_some_and(crate::db::schema::truthy) };
		let verified = if has_email { both("email_verified").unwrap_or(json!(false)) } else { json!(false) };
		let email = match email {
			Some(email) => email,
			None => json!(crate::social::placeholder_email(&json!(oid), "microsoft-entra-id")?),
		};
		let fields = [
			("name", microsoft_name(claims).or_else(|| graph.and_then(microsoft_name))),
			("email", Some(email)),
			("image", both("picture")),
			("emailVerified", Some(verified)),
		];
		for (key, value) in fields {
			match value {
				Some(v) => out.insert(key.into(), v),
				None => crate::db::take(&mut out, key),
			};
		}
		Ok(Value::Object(out))
	}
	let get_user_info = Callback::new(move |args| {
		let http = http.clone();
		boxed(async move {
			let tokens = Tokens::from_json(args.first().unwrap_or(&Value::Null));
			let Some(claims) = tokens.id_token.as_deref().filter(|t| !t.is_empty()).and_then(oauth2::decode_jwt) else { return Ok(Value::Null) };
			let Some(oid) = claims.get("oid").and_then(Value::as_str).filter(|o| !o.trim().is_empty()).map(String::from) else {
				return Ok(Value::Null);
			};
			if tokens.access_token.as_deref().is_none_or(str::is_empty) {
				return user_info(&claims, None, &oid);
			}
			// A failed request leaves the token's claims.
			let graph = http.fetch(authorized(USER_INFO_URL, "Bearer", &tokens).follow_redirects()).await.ok().and_then(|r| r.data());
			let graph =
				graph.as_ref().and_then(Value::as_object).filter(|g| claims.get("sub").is_some_and(|s| s.is_string() && g.get("sub") == Some(s)));
			user_info(&claims, graph, &oid)
		})
	});
	let base = format!("https://login.microsoftonline.com/{tenant}");
	Ok(Config {
		account_subject: Some(Callback::new(|args| {
			let oid = args.first().and_then(|a| a["profile"].get("oid")).filter(|v| v.is_string()).cloned();
			boxed(async move { Ok(oid.unwrap_or_else(|| json!(""))) })
		})),
		discovery_url: Some(format!("{base}/v2.0/.well-known/openid-configuration")),
		require_id_token_verification: true,
		authorization_url: Some(format!("{base}/oauth2/v2.0/authorize")),
		token_url: Some(format!("{base}/oauth2/v2.0/token")),
		user_info_url: Some(USER_INFO_URL.into()),
		get_user_info: Some(get_user_info),
		..options.config("microsoft-entra-id", &OIDC_SCOPES)
	})
}

pub fn patreon(options: HelperOptions, http: SharedHttp) -> Config {
	Config {
		account_subject: subject("id"),
		authorization_url: Some("https://www.patreon.com/oauth2/authorize".into()),
		token_url: Some("https://www.patreon.com/api/oauth2/token".into()),
		get_user_info: api_user_info(
			http,
			|tokens| {
				let url = "https://www.patreon.com/api/oauth2/v2/identity?fields[user]=email,full_name,image_url,is_email_verified";
				Some(authorized(url, "Bearer", tokens))
			},
			|data| {
				let user = data.get("data")?;
				let attributes = user.get("attributes")?;
				Some(profile(&[
					("id", user.get("id")),
					("name", attributes.get("full_name")),
					("email", attributes.get("email")),
					("image", attributes.get("image_url")),
					("emailVerified", attributes.get("is_email_verified")),
				]))
			},
		),
		..options.config("patreon", &["identity[email]"])
	}
}

pub fn slack(options: HelperOptions, http: SharedHttp) -> Config {
	const USER_INFO_URL: &str = "https://slack.com/api/openid.connect.userInfo";
	Config {
		account_subject: subject("sub"),
		authorization_url: Some("https://slack.com/openid/connect/authorize".into()),
		token_url: Some("https://slack.com/api/openid.connect.token".into()),
		user_info_url: Some(USER_INFO_URL.into()),
		get_user_info: api_user_info(
			http,
			|tokens| Some(authorized(USER_INFO_URL, "Bearer", tokens)),
			|data| {
				let present = |k: &str| data.get(k).filter(|v| !v.is_null());
				Some(profile(&[
					("sub", data.get("sub")),
					("name", data.get("name")),
					("email", data.get("email")),
					("image", present("picture").or_else(|| data.get("https://slack.com/user_image_512"))),
					("emailVerified", Some(present("email_verified").unwrap_or(&json!(false)))),
				]))
			},
		),
		..options.config("slack", &OIDC_SCOPES)
	}
}

pub fn yandex(options: HelperOptions, http: SharedHttp) -> Config {
	Config {
		account_subject: subject("id"),
		authorization_url: Some("https://oauth.yandex.com/authorize".into()),
		token_url: Some("https://oauth.yandex.com/token".into()),
		get_user_info: api_user_info(
			http,
			|tokens| Some(authorized("https://login.yandex.ru/info?format=json", "OAuth", tokens)),
			|data| {
				let present = |k: &str| data.get(k).filter(|v| !v.is_null());
				let email =
					present("default_email").or_else(|| data.get("emails").and_then(|e| e.get(0))).filter(|e| crate::db::schema::truthy(e))?;
				let name = ["display_name", "real_name", "first_name", "login"].into_iter().find_map(present);
				let avatar = data
					.get("default_avatar_id")
					.filter(|id| crate::db::schema::truthy(id) && !data.get("is_avatar_empty").is_some_and(crate::db::schema::truthy));
				let image = avatar.map(|id| json!(format!("https://avatars.yandex.net/get-yapic/{}/islands-200", crate::js::string(id))));
				Some(profile(&[
					("id", data.get("id")),
					("name", name),
					("email", Some(email)),
					("emailVerified", Some(&json!(false))),
					("image", image.as_ref()),
				]))
			},
		),
		..options.config("yandex", &["login:info", "login:email", "login:avatar"])
	}
}
