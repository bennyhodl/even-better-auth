//! Pieces shared by the group A providers.

use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::oauth2::{self, AuthorizationUrl, Client, TokenCall, TokenEndpointAuth, Tokens};
use crate::social::{AuthorizationRequest, Base, CodeExchange};

/// The `id`/`name`/`options`/`http` methods every `Provider` impl repeats.
macro_rules! identity {
	($id:literal, $name:literal) => {
		fn id(&self) -> &str {
			$id
		}
		fn name(&self) -> &str {
			$name
		}
		fn options(&self) -> &$crate::social::ProviderOptions {
			&self.0.options
		}
		fn http(&self) -> &dyn $crate::http_client::HttpClient {
			self.0.http.as_ref()
		}
	};
}
pub(super) use identity;

/// JS truthiness of a JSON value.
pub fn truthy(v: &Value) -> bool {
	match v {
		Value::Null => false,
		Value::Bool(b) => *b,
		Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
		Value::String(s) => !s.is_empty(),
		_ => true,
	}
}

/// A non-empty string value, the strings a JS `||` chain keeps.
pub fn truthy_str(v: Option<&Value>) -> Option<&str> {
	v?.as_str().filter(|s| !s.is_empty())
}

/// `v.a || v.b || ""` over string fields.
pub fn first_str<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
	keys.iter().find_map(|k| truthy_str(v.get(k))).unwrap_or("")
}

/// `v[key]`, `undefined` as `null`.
pub fn field(v: &Value, key: &str) -> Value {
	v.get(key).cloned().unwrap_or(Value::Null)
}

/// `Bearer ${token.accessToken}`.
pub fn bearer(tokens: &Tokens) -> String {
	format!("Bearer {}", tokens.access_token.as_deref().unwrap_or("undefined"))
}

/// `decodeJwt`: throws on a malformed token.
pub fn decode_jwt(token: &str) -> Result<Value> {
	oauth2::decode_jwt(token).map(Value::Object).ok_or_else(|| Error::internal("Invalid JWT"))
}

/// `{ ...base, ...extra }` over string params: later values overwrite in place.
pub fn merge_params(base: Vec<(String, String)>, extra: &[(String, String)]) -> Vec<(String, String)> {
	let mut out = base;
	for (k, v) in extra {
		match out.iter_mut().find(|(n, _)| n == k) {
			Some(e) => e.1 = v.clone(),
			None => out.push((k.clone(), v.clone())),
		}
	}
	out
}

/// Fails with `CLIENT_ID_AND_SECRET_REQUIRED` unless both are configured.
pub fn require_credentials(base: &Base, message: &str) -> Result<()> {
	let o = &base.options;
	if o.primary_client_id().is_none() || o.client_secret.as_deref().is_none_or(str::is_empty) {
		base.logger.error(message);
		return Err(Error::config("CLIENT_ID_AND_SECRET_REQUIRED"));
	}
	Ok(())
}

/// `createAuthorizationURL` inputs for a call that passes only state,
/// redirect URI, scopes and additional params. PKCE, login hint and prompt are
/// opt-in because upstream providers pass them one by one.
pub fn auth_url<'a>(base: &'a Base, endpoint: &'a str, req: &'a AuthorizationRequest, scopes: Vec<String>) -> AuthorizationUrl<'a> {
	AuthorizationUrl { code_verifier: None, login_hint: None, prompt: None, ..base.auth_url(endpoint, req, scopes) }
}

/// `validateAuthorizationCode`, passing the code verifier only when upstream does.
pub async fn exchange(base: &Base, call: &TokenCall<'_>, req: &CodeExchange, pkce: bool) -> Result<Option<Tokens>> {
	let verifier = req.code_verifier.as_deref().filter(|_| pkce);
	oauth2::validate_authorization_code(base.http.as_ref(), call, &req.code, verifier, &req.redirect_uri, None).await.map(Some)
}

/// `refreshAccessToken` with a provider's own token endpoint authentication
/// and extra body params, or the user's `refreshAccessToken`.
pub async fn refresh_with(
	base: &Base,
	endpoint: &str,
	refresh_token: &str,
	auth: TokenEndpointAuth,
	extra: Vec<(String, String)>,
) -> Result<Tokens> {
	let o = &base.options;
	if let Some(f) = &o.refresh_access_token {
		return Ok(Tokens::from_json(&f.call(vec![json!(refresh_token)]).await?));
	}
	let call = TokenCall {
		client: Client {
			client_id: o.client_id.clone(),
			client_secret: o.client_secret.clone(),
			client_key: o.client_key.clone(),
			redirect_uri: None,
		},
		token_endpoint: endpoint,
		auth,
		additional_params: extra,
		..Default::default()
	};
	oauth2::refresh_access_token(base.http.as_ref(), &call, refresh_token).await
}
