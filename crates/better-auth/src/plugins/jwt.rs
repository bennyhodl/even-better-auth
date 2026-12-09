//! The JWT plugin: asymmetric keys in the `jwks` table, published at
//! `/jwks`, and JWTs signed with them (`/token`, the `set-auth-jwt` header,
//! and [`sign_jwt`] for other plugins, such as the OAuth provider).
//!
//! Keys are stored as upstream stores them: public and private JWK JSON,
//! the private one encrypted with the server secret unless
//! `disablePrivateKeyEncryption`. A database written by the TypeScript
//! server works unchanged.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{Hook, HookResult, Matcher, Plugin};
use crate::api::session::session_middleware;
use crate::api::{Ctx, Endpoint, Reply};
use crate::callback::Callback;
use crate::context::AuthContext;
use crate::db::{FindMany, Record, Scope, Where, str_field};
use crate::error::{ApiError, Error, Result};
use crate::options::{BaseUrl, PluginOptions, PluginTable};
use crate::runtime::{boxed, now_ms};
use crate::validation as v;

/// The algorithm of generated keys when `keyPairConfig` names none.
pub const DEFAULT_ALG: &str = "EdDSA";
const DEFAULT_GRACE_PERIOD: i64 = 60 * 60 * 24 * 30;
const TABLE: &str = "jwks";

/// `jwks.keyPairConfig`: the kind of key to generate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPairConfig {
	/// `EdDSA`, `ES256`, `ES512`, `PS256` or `RS256`.
	pub alg: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub crv: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub modulus_length: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct JwksOptions {
	/// Keys are published here instead; `/jwks` answers 404.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub remote_url: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub key_pair_config: Option<KeyPairConfig>,
	/// Further algorithms a caller may pin (`signingAlgorithm`); their keys
	/// are generated on first use.
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub key_pair_configs: Vec<KeyPairConfig>,
	#[serde(skip_serializing_if = "std::ops::Not::not")]
	pub disable_private_key_encryption: bool,
	/// Seconds until a key is replaced.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub rotation_interval: Option<i64>,
	/// Seconds an expired key stays published. Default 30 days.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub grace_period: Option<i64>,
	/// Default `/jwks`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub jwks_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct JwtClaims {
	#[serde(skip_serializing_if = "Option::is_none")]
	pub issuer: Option<String>,
	/// A string or an array of strings.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub audience: Option<Value>,
	/// Seconds since the epoch (number), a time string such as `"15m"`, or
	/// an ISO date. Default `"15m"`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub expiration_time: Option<Value>,
}

/// `jwt({ ... })`. Functions (`definePayload`, `getSubject`, `sign`, and
/// the `adapter` pair) are [`Callback`]s taking upstream's arguments.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
	/// Sign `jwt` cookie-cache values with these keys.
	#[serde(skip_serializing_if = "std::ops::Not::not")]
	pub session_cookie_cache: bool,
	pub jwks: JwksOptions,
	pub jwt: JwtClaims,
	#[serde(skip_serializing_if = "std::ops::Not::not")]
	pub disable_setting_jwt_header: bool,
	#[serde(skip)]
	pub define_payload: Option<Callback>,
	#[serde(skip)]
	pub get_subject: Option<Callback>,
	#[serde(skip)]
	pub sign: Option<Callback>,
	#[serde(skip)]
	pub get_jwks: Option<Callback>,
	#[serde(skip)]
	pub create_jwk: Option<Callback>,
}

impl From<Options> for PluginOptions {
	fn from(o: Options) -> PluginOptions {
		let mut rest = IndexMap::new();
		rest.insert("options".into(), serde_json::to_value(&o).expect("options serialize"));
		let mut p = PluginOptions { id: "jwt".into(), rest, schema: schema(), ..Default::default() };
		for (path, f) in [
			(&["options", "jwt", "definePayload"][..], o.define_payload),
			(&["options", "jwt", "getSubject"], o.get_subject),
			(&["options", "jwt", "sign"], o.sign),
			(&["options", "adapter", "getJwks"], o.get_jwks),
			(&["options", "adapter", "createJwk"], o.create_jwk),
		] {
			if let Some(f) = f {
				p.set_callback(path, f);
			}
		}
		p
	}
}

/// The `jwks` table.
pub fn schema() -> IndexMap<String, PluginTable> {
	serde_json::from_value(json!({
		"jwks": { "fields": {
			"publicKey": { "type": "string", "required": true },
			"privateKey": { "type": "string", "required": true },
			"createdAt": { "type": "date", "required": true },
			"expiresAt": { "type": "date", "required": false },
			"alg": { "type": "string", "required": false },
			"crv": { "type": "string", "required": false },
		}}
	}))
	.expect("a valid schema")
}

/// The options as one call sees them: the plugin's, or the plugin's with a
/// `signJWT` caller's `overrideOptions` on top.
#[derive(Clone)]
pub struct Config {
	pub options: Options,
	/// The options as given, for overriding.
	raw: Value,
	callbacks: Arc<PluginOptions>,
}

impl Config {
	fn from_raw(raw: Value, callbacks: Arc<PluginOptions>) -> Config {
		let f = |path: &[&str]| path.iter().try_fold(&raw, |v, k| v.get(k)).and_then(|v| callbacks.callback(v));
		let mut options: Options = serde_json::from_value(raw.clone()).unwrap_or_default();
		options.define_payload = f(&["jwt", "definePayload"]);
		options.get_subject = f(&["jwt", "getSubject"]);
		options.sign = f(&["jwt", "sign"]);
		options.get_jwks = f(&["adapter", "getJwks"]);
		options.create_jwk = f(&["adapter", "createJwk"]);
		Config { options, raw, callbacks }
	}

	/// `{ ...options, ...overrides }`.
	pub fn with_overrides(&self, overrides: &Value) -> Config {
		let mut raw = self.raw.as_object().cloned().unwrap_or_default();
		if let Some(o) = overrides.as_object() {
			raw.extend(o.clone());
		}
		Config::from_raw(Value::Object(raw), self.callbacks.clone())
	}

	/// `getDefaultKeyAlg`.
	pub fn default_alg(&self) -> &str {
		self.options.jwks.key_pair_config.as_ref().map_or(DEFAULT_ALG, |c| c.alg.as_str())
	}

	fn grace_period(&self) -> i64 {
		self.options.jwks.grace_period.unwrap_or(DEFAULT_GRACE_PERIOD)
	}

	/// The path of the key set endpoint.
	pub fn jwks_path(&self) -> &str {
		self.options.jwks.jwks_path.as_deref().unwrap_or("/jwks")
	}
}

pub struct Jwt {
	config: Config,
}

impl Jwt {
	pub fn new(p: &PluginOptions) -> Self {
		let raw = p.rest.get("options").cloned().filter(Value::is_object).unwrap_or_else(|| json!({}));
		Jwt { config: Config::from_raw(raw, Arc::new(p.clone())) }
	}

	pub fn config(&self) -> &Config {
		&self.config
	}
}

/// The JWT plugin's configuration, when the server runs it.
pub fn config(auth: &AuthContext) -> Option<&Config> {
	super::find::<Jwt>(auth).map(Jwt::config)
}

/// A row of the `jwks` table.
#[derive(Debug, Clone)]
pub struct Jwk {
	pub id: String,
	pub public_key: String,
	pub private_key: String,
	pub created_at: i64,
	pub expires_at: Option<i64>,
	pub alg: Option<String>,
	pub crv: Option<String>,
}

impl Jwk {
	fn from_record(r: &Value) -> Option<Jwk> {
		let s = |k: &str| r.get(k).and_then(Value::as_str).map(String::from);
		Some(Jwk {
			id: s("id")?,
			public_key: s("publicKey")?,
			private_key: s("privateKey")?,
			created_at: r.get("createdAt").and_then(crate::time::to_ms).unwrap_or(0),
			expires_at: r.get("expiresAt").and_then(crate::time::to_ms),
			alg: s("alg"),
			crv: s("crv"),
		})
	}

	fn live(&self, now: i64) -> bool {
		self.expires_at.is_none_or(|e| e > now)
	}
}

/// Where keys come from: the `jwks` table in the current transaction, or the
/// `adapter` functions.
pub struct Keys<'a> {
	pub auth: &'a AuthContext,
	pub scope: &'a Scope,
	pub config: &'a Config,
}

impl<'a> Keys<'a> {
	pub fn new(ctx: &'a Ctx, config: &'a Config) -> Self {
		Keys { auth: &ctx.auth, scope: ctx.scope(), config }
	}

	/// `getAllKeys`.
	pub async fn all(&self) -> Result<Vec<Jwk>> {
		if let Some(f) = &self.config.options.get_jwks {
			let out = f.call(vec![self.scope.endpoint()]).await?;
			return Ok(out.as_array().map(|a| a.iter().filter_map(Jwk::from_record).collect()).unwrap_or_default());
		}
		let rows = self.scope.adapter().find_many(FindMany { model: TABLE.into(), ..Default::default() }).await?;
		Ok(rows.iter().filter_map(|r| Jwk::from_record(&Value::Object(r.clone()))).collect())
	}

	fn newest(keys: impl Iterator<Item = Jwk>) -> Option<Jwk> {
		// Stable on ties, like `Array.prototype.sort`: the first one listed.
		keys.fold(None, |best: Option<Jwk>, k| match best {
			Some(b) if b.created_at >= k.created_at => Some(b),
			_ => Some(k),
		})
	}

	/// `getLatestKey`: the newest unexpired key.
	pub async fn latest(&self) -> Result<Option<Jwk>> {
		let now = now_ms();
		Ok(Self::newest(self.all().await?.into_iter().filter(|k| k.live(now))))
	}

	/// `getLatestKeyByAlg`: a key without `alg` counts as the default one's.
	pub async fn latest_by_alg(&self, alg: &str) -> Result<Option<Jwk>> {
		let (now, default) = (now_ms(), self.config.default_alg());
		Ok(Self::newest(
			self.all().await?.into_iter().filter(|k| k.alg.as_deref() == Some(alg) || (k.alg.is_none() && default == alg)).filter(|k| k.live(now)),
		))
	}

	/// `getKeyById`.
	pub async fn by_id(&self, id: &str) -> Result<Option<Jwk>> {
		if self.config.options.get_jwks.is_some() {
			return Ok(self.all().await?.into_iter().find(|k| k.id == id));
		}
		let row = self.scope.adapter().find_one(TABLE, &[Where::eq("id", id)], None).await?;
		Ok(row.and_then(|r| Jwk::from_record(&Value::Object(r))))
	}

	/// `createJwk`: generates a key pair of `config` (the default one when
	/// `None`) and stores it.
	pub async fn create(&self, config: Option<&KeyPairConfig>) -> Result<Jwk> {
		let options = &self.config.options;
		let default = KeyPairConfig { alg: DEFAULT_ALG.into(), crv: Some("Ed25519".into()), modulus_length: None };
		let kp = config.or(options.jwks.key_pair_config.as_ref()).unwrap_or(&default);
		let pair = crate::jose::generate(&kp.alg, kp.modulus_length)?;
		let crv = kp.crv.clone().or_else(|| pair.public.get("crv").and_then(Value::as_str).map(String::from));
		let private = pair.private.to_string();
		let private_key = if options.jwks.disable_private_key_encryption {
			private
		} else {
			Value::String(crate::crypto::symmetric_encrypt(self.auth.symmetric_key(), &private)?).to_string()
		};
		let mut data = Record::new();
		data.insert("alg".into(), json!(kp.alg));
		if let Some(crv) = crv {
			data.insert("crv".into(), json!(crv));
		}
		data.insert("publicKey".into(), json!(pair.public.to_string()));
		data.insert("privateKey".into(), json!(private_key));
		data.insert("createdAt".into(), json!(crate::time::now_iso()));
		if let Some(secs) = options.jwks.rotation_interval {
			data.insert("expiresAt".into(), json!(crate::time::iso_in(secs)));
		}
		let created = match &options.create_jwk {
			Some(f) => f.call(vec![Value::Object(data), self.scope.endpoint()]).await?,
			None => Value::Object(self.scope.adapter().create(TABLE, data, false).await?),
		};
		Jwk::from_record(&created).ok_or_else(|| Error::internal("createJwk returned no key"))
	}
}

/// A private key ready to sign with, `ResolvedSigningKey` upstream.
#[derive(Debug, Clone)]
pub struct SigningKey {
	pub alg: String,
	pub kid: String,
	pub private_jwk: Value,
}

/// A caller pinning the key: `signingKeyId` / `signingAlgorithm`.
#[derive(Debug, Clone, Default)]
pub struct KeyOverrides {
	pub signing_key_id: Option<String>,
	pub signing_algorithm: Option<String>,
}

/// `resolveSigningKey`: the key to sign with, generating one when there is
/// none (or the newest has expired). `None` with a remote `jwt.sign`.
pub async fn resolve_signing_key(keys: &Keys<'_>, overrides: &KeyOverrides) -> Result<Option<SigningKey>> {
	let options = &keys.config.options;
	if options.sign.is_some() {
		return Ok(None);
	}
	let primary = keys.config.default_alg().to_string();
	let mut key = if let Some(id) = &overrides.signing_key_id {
		let key = keys.by_id(id).await?.ok_or_else(|| {
			Error::config(format!("signJWT: signingKeyId \"{id}\" not found in JWKS. The key must be provisioned before it can be referenced."))
		})?;
		if let Some(wanted) = &overrides.signing_algorithm {
			let effective = key.alg.clone().unwrap_or_else(|| primary.clone());
			if &effective != wanted {
				let has = key.alg.clone().unwrap_or_else(|| format!("unset (inherits keyPairConfig.alg \"{primary}\")"));
				return Err(Error::config(format!("signJWT: signingKeyId \"{id}\" has alg \"{has}\" but signingAlgorithm was set to \"{wanted}\".")));
			}
		}
		Some(key)
	} else if let Some(alg) = &overrides.signing_algorithm {
		match keys.latest_by_alg(alg).await? {
			Some(k) => Some(k),
			None => {
				let preconfig = options.jwks.key_pair_configs.iter().find(|c| &c.alg == alg);
				if preconfig.is_none() && &primary != alg {
					let extra = options.jwks.key_pair_configs.iter().map(|c| c.alg.as_str()).collect::<Vec<_>>().join(", ");
					let extra = if extra.is_empty() { "none".to_string() } else { extra };
					return Err(Error::config(format!(
						"signJWT: no key with alg \"{alg}\" found in JWKS. The plugin auto-mints only one key matching keyPairConfig.alg=\"{primary}\"; additional algs configured via keyPairConfigs: {extra}. Add \"{alg}\" to jwks.keyPairConfigs so the plugin provisions it on first use, or mint the key explicitly via createJwk()."
					)));
				}
				Some(keys.create(preconfig.or(options.jwks.key_pair_config.as_ref())).await?)
			}
		}
	} else {
		match keys.latest_by_alg(&primary).await? {
			Some(k) => Some(k),
			None => {
				let latest = keys.latest().await?;
				// The newest key was minted for a pinned algorithm: don't
				// sign default tokens with it.
				let minted_for_pinning = options.get_jwks.is_none()
					&& latest
						.as_ref()
						.and_then(|k| k.alg.as_ref())
						.is_some_and(|a| a != &primary && options.jwks.key_pair_configs.iter().any(|c| &c.alg == a));
				if minted_for_pinning { None } else { latest }
			}
		}
	};
	if key.as_ref().is_none_or(|k| k.expires_at.is_some_and(|e| e < now_ms())) {
		if overrides.signing_key_id.is_some() || overrides.signing_algorithm.is_some() {
			return Err(Error::config(
				"signJWT: requested signing key is expired and an explicit kid/alg was provided; not auto-minting a replacement. Rotate the key explicitly.",
			));
		}
		key = Some(keys.create(None).await?);
	}
	let key = key.expect("set above");
	let private = if options.jwks.disable_private_key_encryption {
		key.private_key.clone()
	} else {
		let sealed: String = serde_json::from_str(&key.private_key).unwrap_or_else(|_| key.private_key.clone());
		crate::crypto::symmetric_decrypt(keys.auth.symmetric_key(), &sealed).map_err(|_| {
			Error::config("Failed to decrypt private key. Make sure the secret currently in use is the same as the one used to encrypt the private key. If you are using a different secret, either clean up your JWKS or disable private key encryption.")
		})?
	};
	let private_jwk: Value = serde_json::from_str(&private).map_err(|e| Error::internal(e.to_string()))?;
	Ok(Some(SigningKey { alg: key.alg.unwrap_or(primary), kid: key.id, private_jwk }))
}

/// What to sign: `signJWT(ctx, { payload, header, ... })`.
#[derive(Debug, Clone, Default)]
pub struct SignRequest {
	pub payload: Map<String, Value>,
	/// Extra protected-header members (`typ`, `cty`).
	pub header: Map<String, Value>,
	pub key: Option<SigningKey>,
	pub overrides: KeyOverrides,
}

/// `options.baseURL` when it is a string, else `""`.
fn static_base_url(auth: &AuthContext) -> String {
	match &auth.options.base_url {
		Some(BaseUrl::Static(s)) => s.clone(),
		_ => String::new(),
	}
}

/// `toExpJWT`: an expiration as seconds since the epoch, from seconds since
/// the epoch, a time string counted from `iat`, or a date.
pub fn to_exp_jwt(expiration: &Value, iat: i64) -> Result<i64> {
	Ok(match expiration {
		Value::Number(n) => n.as_f64().unwrap_or_default() as i64,
		Value::String(s) => match crate::time::duration_secs(s) {
			Ok(secs) => iat + secs,
			Err(e) => crate::time::parse_ms(s).map(|ms| ms / 1000).ok_or(e)?,
		},
		_ => iat + 15 * 60,
	})
}

/// `signJWT`: signs `payload` with the plugin's keys (or `jwt.sign`),
/// filling `exp`, `iss` and `aud` from the options and base URL.
pub async fn sign_jwt(keys: &Keys<'_>, request: SignRequest) -> Result<String> {
	let options = &keys.config.options;
	let mut payload = request.payload;
	let now = now_ms() / 1000;
	let iat = payload.get("iat").and_then(Value::as_f64).map(|v| v as i64);
	let default_exp = to_exp_jwt(options.jwt.expiration_time.as_ref().unwrap_or(&json!("15m")), iat.unwrap_or(now))?;
	let exp = payload.get("exp").cloned().filter(|v| !v.is_null()).unwrap_or(json!(default_exp));
	let base = static_base_url(keys.auth);
	let iss =
		payload.get("iss").cloned().filter(|v| !v.is_null()).unwrap_or_else(|| json!(options.jwt.issuer.clone().unwrap_or_else(|| base.clone())));
	let aud = payload.get("aud").cloned().filter(|v| !v.is_null()).unwrap_or_else(|| options.jwt.audience.clone().unwrap_or_else(|| json!(base)));
	let empty = |v: &Value| v.as_str() == Some("") || v.is_null();
	if empty(&iss) || empty(&aud) {
		keys.auth.logger.warn(
			"[better-auth] The JWT plugin signed a JWT without an issuer or audience because no base URL was resolved for this call. Set `baseURL`, or `jwt.issuer` and `jwt.audience` in the JWT plugin options.",
		);
	}
	if let Some(sign) = &options.sign {
		payload.insert("exp".into(), exp);
		payload.insert("iss".into(), iss);
		payload.insert("aud".into(), aud);
		let config = json!({ "signingKeyId": request.overrides.signing_key_id, "signingAlgorithm": request.overrides.signing_algorithm });
		let header = if request.header.is_empty() { Value::Null } else { Value::Object(request.header) };
		let out = sign.call(vec![Value::Object(payload), header, config]).await?;
		return out.as_str().map(String::from).ok_or_else(|| Error::internal("jwt.sign returned no token"));
	}
	let key = match request.key {
		Some(k) => k,
		None => resolve_signing_key(keys, &request.overrides).await?.ok_or_else(|| Error::internal("no signing key"))?,
	};
	// `SignJWT` setters, in their order: claims already in the payload keep
	// their place.
	payload.insert("exp".into(), exp);
	payload.insert("iss".into(), iss);
	payload.insert("aud".into(), aud);
	let mut header = request.header;
	header.insert("alg".into(), json!(key.alg));
	header.insert("kid".into(), json!(key.kid));
	crate::jose::sign_compact(header, &Value::Object(payload), &key.alg, &key.private_jwk)
}

/// `getJwtToken`: the session's JWT, its payload from `definePayload` (the
/// user by default).
pub async fn session_jwt(ctx: &Ctx, config: &Config) -> Result<String> {
	let session = ctx.session.as_ref().or(ctx.new_session.as_ref()).ok_or_else(|| Error::internal("no session"))?;
	let session_json = json!({ "session": session.session, "user": session.user });
	let defined = match &config.options.define_payload {
		Some(f) => f.call(vec![session_json.clone()]).await?,
		None => Value::Object(session.user.clone()),
	};
	let subject = match &config.options.get_subject {
		Some(f) => f.call(vec![session_json]).await?.as_str().map(String::from),
		None => None,
	};
	let mut payload = Map::new();
	payload.insert("iat".into(), json!(now_ms() / 1000));
	if let Value::Object(m) = defined {
		payload.extend(m);
	}
	payload.insert("sub".into(), json!(subject.or_else(|| str_field(&session.user, "id").map(String::from))));
	sign_jwt(&Keys::new(ctx, config), SignRequest { payload, ..Default::default() }).await
}

/// `verifyJWT`: the payload of a JWT signed with these keys, with `iss`
/// and `aud` checked, or `None`.
pub async fn verify_jwt(keys: &Keys<'_>, token: &str) -> Result<Option<Map<String, Value>>> {
	let logger = &keys.auth.logger;
	let parts: Vec<&str> = token.split('.').collect();
	if parts.len() != 3 {
		return Ok(None);
	}
	let Some(kid) = crate::jose::decode_header(token).and_then(|h| h.get("kid").and_then(Value::as_str).map(String::from)) else {
		logger.debug("JWT missing kid in header");
		return Ok(None);
	};
	let all = keys.all().await?;
	if all.is_empty() {
		logger.debug("No JWKS keys available");
		return Ok(None);
	}
	let Some(key) = all.into_iter().find(|k| k.id == kid) else {
		logger.debug(&format!("No JWKS key found for kid: {kid}"));
		return Ok(None);
	};
	let alg = key.alg.clone().unwrap_or_else(|| keys.config.default_alg().to_string());
	let base = static_base_url(keys.auth);
	let base = (!base.is_empty()).then_some(base);
	let issuer = keys.config.options.jwt.issuer.clone().or(base.clone());
	let audience: Vec<String> = match keys.config.options.jwt.audience.clone() {
		Some(Value::String(s)) => vec![s],
		Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
		_ => base.into_iter().collect(),
	};
	if issuer.is_none() || audience.is_empty() {
		logger.warn(
			"[better-auth] The JWT plugin is verifying a JWT without checking its issuer or audience because no base URL was resolved for this call. Set `baseURL`, or `jwt.issuer` and `jwt.audience` in the JWT plugin options.",
		);
	}
	let Ok(public) = serde_json::from_str::<Value>(&key.public_key) else { return Ok(None) };
	let header = crate::jose::decode_header(token).unwrap_or_default();
	if header.get("alg").and_then(Value::as_str) != Some(alg.as_str()) {
		logger.debug("JWT verification failed: unexpected alg");
		return Ok(None);
	}
	let (Ok(sig), Ok(body)) = (B64.decode(parts[2]), B64.decode(parts[1])) else { return Ok(None) };
	if !crate::oauth2::jwks::verify_with_jwk(&alg, &public, format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig) {
		logger.debug("JWT verification failed: signature verification failed");
		return Ok(None);
	}
	let Ok(Value::Object(payload)) = serde_json::from_slice::<Value>(&body) else { return Ok(None) };
	let checks = crate::oauth2::jwks::VerifyOptions { issuer: issuer.into_iter().collect(), audience, ..Default::default() };
	if let Err(e) = crate::oauth2::jwks::check_claims(&payload, &checks) {
		logger.debug(&format!("JWT verification failed: {e:?}"));
		return Ok(None);
	}
	// `!payload.sub || !payload.aud`: an empty string fails too.
	if !payload.get("sub").is_some_and(crate::db::schema::truthy) || !payload.get("aud").is_some_and(crate::db::schema::truthy) {
		return Ok(None);
	}
	Ok(Some(payload))
}

/// The `/jwks` document: unexpired keys (and expired ones within the grace
/// period), generating the first key when there is none.
pub async fn public_jwks(keys: &Keys<'_>) -> Result<Value> {
	let mut all = keys.all().await?;
	if all.is_empty() {
		keys.create(None).await?;
		all = keys.all().await?;
	}
	if all.is_empty() {
		return Err(Error::config("No key sets found. Make sure you have a key in your database."));
	}
	let (now, grace) = (now_ms(), keys.config.grace_period() * 1000);
	let default_crv = keys.config.options.jwks.key_pair_config.as_ref().and_then(|c| c.crv.clone());
	let out: Vec<Value> = all
		.into_iter()
		.filter(|k| k.expires_at.is_none_or(|e| e + grace > now))
		.map(|k| {
			let mut jwk = Map::new();
			jwk.insert("alg".into(), json!(k.alg.clone().unwrap_or_else(|| keys.config.default_alg().to_string())));
			if let Some(crv) = k.crv.clone().or_else(|| default_crv.clone()) {
				jwk.insert("crv".into(), json!(crv));
			}
			if let Ok(Value::Object(public)) = serde_json::from_str::<Value>(&k.public_key) {
				jwk.extend(public);
			}
			jwk.insert("kid".into(), json!(k.id));
			Value::Object(jwk)
		})
		.collect();
	Ok(json!({ "keys": out }))
}

const SESSION_COOKIE_JWT_TYPE: &str = "better-auth.session-cache+jwt";
const SESSION_COOKIE_JWT_AUDIENCE: &str = "better-auth:session-cache";
const SESSION_COOKIE_JWT_ISSUER: &str = "better-auth:session-cache";

/// `sessionCookieCache`: `jwt` cookie-cache values signed with these keys.
struct CookieSigner(Config);

impl CookieSigner {
	fn issuer(auth: &AuthContext) -> String {
		let base = match &auth.options.base_url {
			Some(BaseUrl::Static(s)) => s.clone(),
			_ => auth.base_url.clone(),
		};
		if base.is_empty() { SESSION_COOKIE_JWT_ISSUER.into() } else { base }
	}
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl crate::context::CookieCacheSigner for CookieSigner {
	async fn sign(&self, ctx: &Ctx, data: &Value, max_age: i64) -> Result<String> {
		let key = resolve_signing_key(&Keys::new(ctx, &self.0), &KeyOverrides::default()).await?.ok_or_else(|| {
			Error::config("`jwt({ sessionCookieCache: true })` requires locally managed JWT plugin keys and does not support `jwt.sign`.")
		})?;
		let mut payload = data.as_object().cloned().unwrap_or_default();
		let sid = data.get("session").and_then(|s| s.get("token")).cloned().unwrap_or(Value::Null);
		let sub = data.get("user").and_then(|u| u.get("id")).cloned().unwrap_or(Value::Null);
		let now = now_ms() / 1000;
		payload.insert("sid".into(), sid);
		payload.insert("iat".into(), json!(now));
		payload.insert("exp".into(), json!(now + max_age));
		payload.insert("iss".into(), json!(Self::issuer(&ctx.auth)));
		payload.insert("aud".into(), json!(SESSION_COOKIE_JWT_AUDIENCE));
		payload.insert("sub".into(), sub);
		let mut header = Map::new();
		header.insert("alg".into(), json!(key.alg));
		header.insert("kid".into(), json!(key.kid));
		header.insert("typ".into(), json!(SESSION_COOKIE_JWT_TYPE));
		crate::jose::sign_compact(header, &Value::Object(payload), &key.alg, &key.private_jwk)
	}

	async fn verify(&self, ctx: &Ctx, token: &str) -> Result<Option<(Record, i64)>> {
		let Some(header) = crate::jose::decode_header(token) else { return Ok(None) };
		if header.get("typ").and_then(Value::as_str) != Some(SESSION_COOKIE_JWT_TYPE) {
			return Ok(None);
		}
		let Some(kid) = header.get("kid").and_then(Value::as_str) else {
			ctx.auth.logger.debug("Cookie-cache JWT missing kid in header");
			return Ok(None);
		};
		let Some(key) = Keys::new(ctx, &self.0).all().await?.into_iter().find(|k| k.id == kid) else {
			ctx.auth.logger.debug(&format!("No JWKS key found for cookie-cache JWT kid: {kid}"));
			return Ok(None);
		};
		let alg = key.alg.clone().unwrap_or_else(|| self.0.default_alg().to_string());
		let parts: Vec<&str> = token.split('.').collect();
		let (Ok(public), [h, p, sig]) = (serde_json::from_str::<Value>(&key.public_key), parts.as_slice()) else { return Ok(None) };
		let (Ok(sig), Ok(body)) = (B64.decode(sig), B64.decode(p)) else { return Ok(None) };
		if header.get("alg").and_then(Value::as_str) != Some(alg.as_str())
			|| !crate::oauth2::jwks::verify_with_jwk(&alg, &public, format!("{h}.{p}").as_bytes(), &sig)
		{
			return Ok(None);
		}
		let Ok(Value::Object(payload)) = serde_json::from_slice::<Value>(&body) else { return Ok(None) };
		let checks = crate::oauth2::jwks::VerifyOptions {
			issuer: vec![Self::issuer(&ctx.auth)],
			audience: vec![SESSION_COOKIE_JWT_AUDIENCE.into()],
			clock_tolerance: 15,
			..Default::default()
		};
		if crate::oauth2::jwks::check_claims(&payload, &checks).is_err() {
			return Ok(None);
		}
		// `parseSessionCookieJwtPayload`.
		let Some(data) = crate::api::session::parse_cache_payload(&Value::Object(payload.clone())) else { return Ok(None) };
		let user_id = data.get("user").and_then(|u| u.get("id"));
		let token_of_session = data.get("session").and_then(|s| s.get("token"));
		if !payload.get("iss").and_then(Value::as_str).is_some_and(|i| !i.is_empty())
			|| payload.get("sub") != user_id
			|| payload.get("sid") != token_of_session
		{
			return Ok(None);
		}
		let expires_at = payload.get("exp").and_then(Value::as_f64).map_or_else(now_ms, |e| e as i64 * 1000);
		let mut out = payload;
		out.extend(data);
		Ok(Some((out, expires_at)))
	}
}

fn config_of(ctx: &Ctx) -> Result<Config> {
	config(&ctx.auth).cloned().ok_or_else(|| Error::internal("the JWT plugin is not enabled"))
}

async fn get_jwks(ctx: &mut Ctx) -> Result<Reply> {
	let config = config_of(ctx)?;
	if config.options.jwks.remote_url.is_some() {
		return Err(ApiError::new("NOT_FOUND", None).into());
	}
	let out = public_jwks(&Keys::new(ctx, &config)).await?;
	ctx.json(out)
}

async fn get_token(ctx: &mut Ctx) -> Result<Reply> {
	let config = config_of(ctx)?;
	let token = session_jwt(ctx, &config).await?;
	ctx.json(json!({ "token": token }))
}

async fn sign_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let config = config_of(ctx)?;
	let config = match ctx.body.get("overrideOptions") {
		Some(o) if o.is_object() => config.with_overrides(o),
		_ => config,
	};
	let payload = ctx.body.get("payload").and_then(Value::as_object).cloned().unwrap_or_default();
	let token = sign_jwt(&Keys::new(ctx, &config), SignRequest { payload, ..Default::default() }).await?;
	ctx.json(json!({ "token": token }))
}

async fn verify_endpoint(ctx: &mut Ctx) -> Result<Reply> {
	let config = config_of(ctx)?;
	let config = match ctx.body_str("issuer") {
		Some(issuer) => {
			let mut jwt = config.raw.get("jwt").cloned().filter(Value::is_object).unwrap_or_else(|| json!({}));
			jwt["issuer"] = json!(issuer);
			config.with_overrides(&json!({ "jwt": jwt }))
		}
		None => config,
	};
	let token = ctx.body_str("token").unwrap_or_default().to_string();
	let payload = verify_jwt(&Keys::new(ctx, &config), &token).await?;
	ctx.json(json!({ "payload": payload }))
}

/// After `/get-session`: the session's JWT in `set-auth-jwt`.
async fn set_jwt_header(ctx: &mut Ctx) -> HookResult {
	let config = config_of(ctx)?;
	if config.options.disable_setting_jwt_header {
		return Ok(None);
	}
	if ctx.session.is_none() && ctx.new_session.is_none() {
		return Ok(None);
	}
	let jwt = session_jwt(ctx, &config).await?;
	let exposed = ctx.response_headers.get("access-control-expose-headers").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
	let mut set: Vec<String> = vec![];
	for h in exposed.split(',').map(str::trim).filter(|h| !h.is_empty()).chain(["set-auth-jwt"]) {
		if !set.iter().any(|s| s == h) {
			set.push(h.to_string());
		}
	}
	ctx.set_header("set-auth-jwt", &jwt);
	ctx.set_header("Access-Control-Expose-Headers", &set.join(", "));
	Ok(None)
}

fn sign_body() -> v::Schema {
	v::object(vec![("payload", v::record(v::any())), ("overrideOptions", v::optional(v::record(v::any())))])
}

fn verify_body() -> v::Schema {
	v::object(vec![("token", v::string()), ("issuer", v::optional(v::string()))])
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for Jwt {
	fn id(&self) -> &str {
		"jwt"
	}

	async fn init(&self, ctx: &mut AuthContext) -> Result<()> {
		let o = &self.config.options;
		if o.sign.is_some() && o.jwks.remote_url.is_none() {
			return Err(Error::config("options.jwks.remoteUrl must be set when using options.jwt.sign"));
		}
		if o.jwks.remote_url.is_some() && o.jwks.key_pair_config.is_none() {
			return Err(Error::config("options.jwks.keyPairConfig.alg must be specified when options.jwks.remoteUrl is used for OpenID metadata"));
		}
		let path = self.config.jwks_path();
		if path.is_empty() || !path.starts_with('/') || path.contains("..") {
			return Err(Error::config("options.jwks.jwksPath must be a non-empty string starting with '/' and not contain '..'"));
		}
		if !o.session_cookie_cache {
			return Ok(());
		}
		if ctx.options.session.cookie_cache.strategy.as_deref() != Some("jwt") {
			return Err(Error::config("`jwt({ sessionCookieCache: true })` requires `session.cookieCache.strategy = \"jwt\"`."));
		}
		if o.sign.is_some() {
			return Err(Error::config(
				"`jwt({ sessionCookieCache: true })` requires locally managed JWT plugin keys and does not support `jwt.sign`.",
			));
		}
		let grace = o.jwks.grace_period;
		let max_age = ctx.options.session.cookie_cache.max_age.filter(|m| *m != 0).unwrap_or(60 * 5);
		if let Some(grace) = grace.filter(|g| max_age > *g) {
			ctx.logger.warn(&format!(
				"[better-auth] `session.cookieCache.maxAge` ({max_age}s) exceeds the JWT plugin JWKS grace period ({grace}s). Rotated keys may stop verifying cookie-cache JWTs before the cookie expires."
			));
		}
		ctx.session_config.cookie_cache_signer = Some(Arc::new(CookieSigner(self.config.clone())));
		Ok(())
	}

	fn endpoints(&self) -> Vec<Endpoint> {
		vec![
			Endpoint {
				path: self.config.jwks_path().to_string().into(),
				operation_id: Some("getJSONWebKeySet"),
				openapi: Some(|| crate::api::openapi::metadata("jwt", "getJwks")),
				..Endpoint::new("getJwks", "/jwks", &["GET"], |ctx| boxed(get_jwks(ctx)))
			},
			Endpoint {
				require_headers: true,
				middleware: &[session_middleware],
				operation_id: Some("getJSONWebToken"),
				openapi: Some(|| crate::api::openapi::metadata("jwt", "getToken")),
				..Endpoint::new("getToken", "/token", &["GET"], |ctx| boxed(get_token(ctx)))
			},
			Endpoint { server_only: true, body: Some(sign_body), ..Endpoint::new("signJWT", "", &["POST"], |ctx| boxed(sign_endpoint(ctx))) },
			Endpoint { server_only: true, body: Some(verify_body), ..Endpoint::new("verifyJWT", "", &["POST"], |ctx| boxed(verify_endpoint(ctx))) },
		]
	}

	fn after(&self) -> Vec<Hook> {
		vec![Hook { matcher: Matcher::Native(|ctx| ctx.path == "/get-session"), handler: Arc::new(|ctx| boxed(set_jwt_header(ctx))) }]
	}
}
