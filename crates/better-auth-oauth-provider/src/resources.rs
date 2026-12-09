//! Protected resources (RFC 8707), `resources.ts` upstream: identifier
//! checks, lookups, seeding `oauthResource` from `options.resources`, and
//! the policy a token request resolves against its resources.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use better_auth::api::Ctx;
use better_auth::context::AuthContext;
use better_auth::db::{FindMany, Operator, Record, Where};
use better_auth::logger::Level;
use better_auth::{Error, Result};
use serde_json::{Map, Value, json};

use crate::OAuthProvider;
use crate::schema::{CLIENT_RESOURCE, RESOURCE};
use crate::types::{OAuthResourceInput, SeedMode};
use crate::utils::oauth_error;
use crate::zod::resource_uri_issue;

/// The asymmetric JWS algorithms the JWT plugin signs with.
pub const JWS_ALGORITHMS: [&str; 5] = ["EdDSA", "ES256", "ES512", "PS256", "RS256"];

/// What the provider remembers about resources between requests.
#[derive(Default)]
pub struct ResourceState {
	/// The seed generation in which this instance's seed finished
	/// (`resourceSeedScope: "adapter"`).
	seeded: Mutex<Option<u64>>,
	/// Rows of the identifiers in `cachedResources`.
	cache: Mutex<HashMap<String, Record>>,
}

/// The entries seeded in this process (`resourceSeedScope: "process"`),
/// by what their seed writes.
static SEEDED_ENTRIES: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn entry_seeded(key: &str) -> bool {
	SEEDED_ENTRIES.lock().unwrap().as_ref().is_some_and(|s| s.contains(key))
}

fn mark_entry_seeded(key: String) {
	SEEDED_ENTRIES.lock().unwrap().get_or_insert_with(HashSet::new).insert(key);
}

/// Upstream keeps which seeds finished in module state, which a reset
/// forgets; an instance's own mark counts in the generation it was set.
static SEED_GENERATION: AtomicU64 = AtomicU64::new(0);

fn generation() -> u64 {
	SEED_GENERATION.load(Ordering::Relaxed)
}

/// `resetSeedStateForTests`: forgets every seed this process finished, so a
/// test can seed again. Not for production code.
#[doc(hidden)]
pub fn reset_seed_state_for_tests() {
	*SEEDED_ENTRIES.lock().unwrap() = None;
	SEED_GENERATION.fetch_add(1, Ordering::Relaxed);
}

/// `checkIdentifier`: why `identifier` is not a resource identifier, by
/// `identifierValidator` or RFC 8707 §2.
async fn check_identifier(provider: &OAuthProvider, identifier: &str) -> Result<Option<String>> {
	if let Some(validator) = &provider.options().identifier_validator {
		let ok = better_auth::db::schema::truthy(&validator.call(vec![json!(identifier)]).await?);
		return Ok((!ok).then(|| format!("resource identifier {identifier} failed validation")));
	}
	Ok(resource_uri_issue(&json!(identifier)).map(|issue| format!("resource identifier {identifier} is invalid: {issue}")))
}

/// `assertIdentifierValid`: `invalid_target` for an identifier that is not
/// one.
pub async fn assert_identifier_valid(provider: &OAuthProvider, identifier: &str) -> Result<()> {
	match check_identifier(provider, identifier).await? {
		Some(reason) => Err(oauth_error("BAD_REQUEST", "invalid_target", reason)),
		None => Ok(()),
	}
}

/// `invalidateResourceCache`.
pub fn invalidate_resource_cache(provider: &OAuthProvider, identifier: &str) {
	provider.resource_state().cache.lock().unwrap().remove(identifier);
}

/// `getResource`: the resource row for `identifier`, from the cache when
/// it is in `cachedResources`. Seeds the configured resources first, which
/// retries a seed that failed at startup.
pub async fn get_resource(auth: &AuthContext, provider: &OAuthProvider, identifier: &str) -> Result<Option<Record>> {
	seed_resources_once(auth, provider).await?;
	let cached = match &provider.options().cached_resources {
		Some(set) => set.has(identifier).await?,
		None => false,
	};
	if cached && let Some(row) = provider.resource_state().cache.lock().unwrap().get(identifier) {
		return Ok(Some(row.clone()));
	}
	let row = auth.adapter.find_one(&provider.model(RESOURCE), &[Where::eq("identifier", identifier)], None).await?;
	if cached && let Some(row) = &row {
		provider.resource_state().cache.lock().unwrap().insert(identifier.to_string(), row.clone());
	}
	Ok(row)
}

/// The row a resource input writes: its policy, `null` for what it leaves
/// to the plugin's defaults. The admin endpoint writes the same row.
pub fn resource_row(input: &OAuthResourceInput, now: &str) -> Record {
	let row = json!({
		"identifier": input.identifier,
		"name": input.name.clone().unwrap_or_else(|| input.identifier.clone()),
		"accessTokenTtl": input.access_token_ttl,
		"refreshTokenTtl": input.refresh_token_ttl,
		"signingAlgorithm": input.signing_algorithm,
		"signingKeyId": input.signing_key_id,
		"allowedScopes": input.allowed_scopes,
		"customClaims": input.custom_claims,
		"dpopBoundAccessTokensRequired": input.dpop_bound_access_tokens_required.unwrap_or(false),
		"disabled": input.disabled.unwrap_or(false),
		"policyVersion": 1,
		"metadata": input.metadata,
		"createdAt": now,
		"updatedAt": now,
	});
	row.as_object().cloned().unwrap_or_default()
}

/// `buildSeedUpdate`: `overwrite` replaces every policy column, `merge`
/// only the ones the input sets.
fn seed_update(input: &OAuthResourceInput, mode: SeedMode, now: &str) -> Record {
	if mode == SeedMode::Overwrite {
		let mut row = resource_row(input, now);
		row.remove("identifier");
		row.remove("createdAt");
		return row;
	}
	let mut update = Record::new();
	update.insert("updatedAt".into(), json!(now));
	let given = serde_json::to_value(input).unwrap_or_default();
	for (key, value) in given.as_object().into_iter().flatten() {
		if key != "identifier" {
			update.insert(key.clone(), value.clone());
		}
	}
	update
}

/// `seedResources`: writes the configured resources' rows, as
/// `resourceSeedMode` says. `is_complete` names an entry another seed
/// already finished; `on_seeded` hears each entry this one finishes.
async fn seed_resources(
	auth: &AuthContext,
	provider: &OAuthProvider,
	is_complete: impl Fn(&OAuthResourceInput) -> bool,
	on_seeded: impl Fn(&OAuthResourceInput),
) -> Result<()> {
	let options = provider.options();
	let mode = options.resource_seed_mode.unwrap_or_default();
	let model = provider.model(RESOURCE);
	for entry in &options.resources {
		let raw = entry.input();
		if is_complete(&raw) {
			continue;
		}
		// A typo in the configuration skips its entry rather than failing
		// startup.
		if let Some(reason) = check_identifier(provider, &raw.identifier).await? {
			better_auth::logger::Logger::default().warn(&format!("oauth-provider: skipping resource seed for {} — {reason}", raw.identifier));
			continue;
		}
		let mut input = raw.clone();
		if let Some(alg) = input.signing_algorithm.as_deref().filter(|a| !JWS_ALGORITHMS.contains(a)) {
			better_auth::logger::Logger::default().warn(&format!(
				"oauth-provider: dropping unsupported signingAlgorithm \"{alg}\" for resource {} — must be one of {}. Continuing without an algorithm override.",
				input.identifier,
				JWS_ALGORITHMS.join(", ")
			));
			input.signing_algorithm = None;
		}
		let by_identifier = [Where::eq("identifier", input.identifier.as_str())];
		let now = better_auth::time::now_iso();
		if auth.adapter.find_one(&model, &by_identifier, None).await?.is_none() {
			match auth.adapter.create(&model, resource_row(&input, &now), false).await {
				Ok(_) => {
					on_seeded(&raw);
					continue;
				}
				// Another process inserted the row first: the seed goes on as
				// for an existing row.
				Err(e) => {
					let raced = auth.adapter.find_one(&model, &by_identifier, None).await.ok().flatten();
					if raced.is_none() {
						return Err(e);
					}
				}
			}
		}
		if mode == SeedMode::InsertOnly {
			on_seeded(&raw);
			continue;
		}
		// Another seed finished meanwhile: writing now would undo an edit made
		// since.
		if is_complete(&raw) {
			continue;
		}
		auth.adapter.update(&model, &by_identifier, seed_update(&input, mode, &now)).await?;
		on_seeded(&raw);
	}
	Ok(())
}

/// `seedResourcesOnce`: seeds until one seed completes; a failure leaves it
/// to the next call.
pub async fn seed_resources_once(auth: &AuthContext, provider: &OAuthProvider) -> Result<()> {
	let options = provider.options();
	if options.resource_seed_scope.as_deref() == Some("process") {
		let mode = options.resource_seed_mode.unwrap_or_default();
		let model = provider.model(RESOURCE);
		let key = |input: &OAuthResourceInput| json!([model, format!("{mode:?}"), input]).to_string();
		return seed_resources(auth, provider, |input| entry_seeded(&key(input)), |input| mark_entry_seeded(key(input))).await;
	}
	let state = provider.resource_state();
	let finished = || *state.seeded.lock().unwrap() == Some(generation());
	if finished() {
		return Ok(());
	}
	seed_resources(auth, provider, |_| finished(), |_| {}).await?;
	*state.seeded.lock().unwrap() = Some(generation());
	Ok(())
}

/// `logStartupSeedFailure`: a missing table is expected before migrations
/// run and stays quiet; anything else is logged.
pub fn log_startup_seed_failure(auth: &AuthContext, error: &Error) {
	let message = error.to_string().to_lowercase();
	let after = |a: &str, b: &[&str]| message.find(a).is_some_and(|i| b.iter().any(|b| message[i..].contains(b)));
	let missing_table = message.contains("no such table")
		|| after("relation", &["does not exist"])
		|| after("table", &["does not exist", "doesn't exist", "doesnt exist"])
		|| after("model", &["does not exist", "was not found in the schema"]);
	if missing_table {
		auth.logger.debug("oauth-provider: oauthResource table not yet created; deferring resource seed to first access.");
		return;
	}
	let detail = match error {
		Error::Internal { name, message, .. } => json!({ "name": name, "message": message }),
		Error::Api(e) => json!({ "name": "APIError", "message": e.message(), "status": e.status.to_json(), "body": e.body }),
	};
	auth.logger.log(Level::Error, "oauth-provider: could not seed `resources` at startup; retrying on first resource access.", vec![detail]);
}

/// `resolveEnforcePerClientResources`: on unless set off.
pub fn enforce_per_client_resources(provider: &OAuthProvider) -> (bool, &'static str) {
	match provider.options().enforce_per_client_resources {
		Some(value) => (value, "explicit"),
		None => (true, "default"),
	}
}

/// `logEnforcePerClientResourcesResolution`.
pub fn log_enforce_per_client_resources(provider: &OAuthProvider) {
	let (value, source) = enforce_per_client_resources(provider);
	better_auth::logger::Logger::default().info(&format!("oauth-provider: enforcePerClientResources resolved to {value} ({source})"));
}

/// The most `aud` values a token may carry before it is refused unread: a
/// bound on the resource lookups one request can cause.
const MAX_AUD_VALUES: usize = 64;

/// `ResolvedResourcePolicy`: what a request's resources decide about the
/// token it gets.
#[derive(Debug, Clone, Default)]
pub struct ResourcePolicy {
	/// `aud`: none without resources; the userinfo endpoint joins when
	/// `openid` is requested.
	pub audience: Option<Vec<String>>,
	/// The smallest of the resources' lifetimes, seconds.
	pub access_token_ttl: Option<i64>,
	pub refresh_token_ttl: Option<i64>,
	pub signing_algorithm: Option<String>,
	pub signing_key_id: Option<String>,
	/// Merged `customClaims`, unfiltered: reserved names are stripped where
	/// every access token claim is.
	pub raw_custom_claims: Map<String, Value>,
	pub dpop_bound_access_tokens_required: bool,
	/// The requested scopes every resource allows.
	pub effective_scopes: Vec<String>,
}

impl ResourcePolicy {
	/// The `aud` claim: a string for one audience, a list for several.
	pub fn audience_claim(&self) -> Option<Value> {
		self.audience.as_deref().and_then(crate::utils::to_audience_claim)
	}
}

/// The userinfo endpoint, an audience of every `openid` token with
/// resources, and never a configured resource.
pub fn user_info_audience(auth: &AuthContext) -> String {
	format!("{}/oauth2/userinfo", auth.base_url)
}

/// `normalizeResourceParam`.
fn normalize_resource_param(resource: Option<&Value>) -> Option<Vec<String>> {
	match resource? {
		Value::String(s) => Some(vec![s.clone()]),
		Value::Array(a) => {
			Some(a.iter().filter_map(Value::as_str).filter(|s| !s.is_empty()).map(String::from).collect::<Vec<_>>()).filter(|v| !v.is_empty())
		}
		_ => None,
	}
}

/// `extractRepeatedResourceFromForm`: every `resource` of a form body, which
/// the body parser keeps only the last of (RFC 8707 §2 lets it repeat).
pub fn repeated_form_resources(ctx: &Ctx) -> Option<Vec<String>> {
	let values: Vec<String> = crate::utils::raw_form(ctx)?.get_all("resource").into_iter().filter(|v| !v.is_empty()).collect();
	(!values.is_empty()).then_some(values)
}

/// `isAudienceClaimAllowed`: every `aud` value besides `implicit` is a
/// resource that still exists. A disabled one still counts: disabling stops
/// new tokens, deleting ends issued ones.
pub async fn is_audience_claim_allowed(auth: &AuthContext, provider: &OAuthProvider, audience: Option<&Value>, implicit: &[String]) -> Result<bool> {
	let values: Vec<Value> = match audience {
		None | Some(Value::Null) => return Ok(true),
		Some(Value::Array(a)) => a.clone(),
		Some(one) => vec![one.clone()],
	};
	if values.len() > MAX_AUD_VALUES {
		return Ok(false);
	}
	let mut lookup: Vec<String> = vec![];
	for value in values {
		let value = better_auth::js::string(&value);
		if !implicit.contains(&value) && !lookup.contains(&value) {
			lookup.push(value);
		}
	}
	for identifier in lookup {
		if get_resource(auth, provider, &identifier).await?.is_none() {
			return Ok(false);
		}
	}
	Ok(true)
}

/// `resolveResourcePolicy`: the policy of the requested resources, each of
/// which must exist, be enabled and (with `enforcePerClientResources`) be
/// linked to the client. Without resources, the empty policy.
pub async fn resolve_resource_policy(
	ctx: &Ctx,
	provider: &OAuthProvider,
	resource: Option<&Value>,
	client_id: &str,
	requested_scopes: &[String],
) -> Result<ResourcePolicy> {
	let empty = ResourcePolicy { effective_scopes: requested_scopes.to_vec(), ..Default::default() };
	let Some(requested) = normalize_resource_param(resource) else { return Ok(empty) };
	let user_info = user_info_audience(&ctx.auth);
	let mut unique: Vec<String> = vec![];
	for r in requested {
		if !unique.contains(&r) {
			unique.push(r);
		}
	}
	let mut resolved: Vec<Record> = vec![];
	for identifier in unique.iter().filter(|i| **i != user_info) {
		let Some(row) = get_resource(&ctx.auth, provider, identifier).await? else {
			return Err(oauth_error("BAD_REQUEST", "invalid_target", format!("requested resource {identifier} is not configured")));
		};
		if row.get("disabled").is_some_and(better_auth::db::schema::truthy) {
			return Err(oauth_error("BAD_REQUEST", "invalid_target", format!("requested resource {identifier} is disabled")));
		}
		resolved.push(row);
	}
	if enforce_per_client_resources(provider).0 && !resolved.is_empty() {
		assert_client_linked(ctx, provider, client_id, &resolved).await?;
	}
	let identifier = |row: &Record| row.get("identifier").map(better_auth::js::string).unwrap_or_default();
	let mut effective = requested_scopes.to_vec();
	for row in &resolved {
		let Some(Value::Array(allowed)) = row.get("allowedScopes") else { continue };
		let intersection: Vec<String> = effective.iter().filter(|s| allowed.iter().any(|a| a.as_str() == Some(s.as_str()))).cloned().collect();
		if intersection.is_empty() {
			return Err(oauth_error(
				"BAD_REQUEST",
				"invalid_scope",
				format!("none of the requested scopes are allowed for resource {}", identifier(row)),
			));
		}
		effective = intersection;
	}
	let min = |field: &str| resolved.iter().filter_map(|row| row.get(field).and_then(Value::as_f64)).map(|t| t as i64).min();
	let pins = |field: &str| {
		let mut pins: Vec<String> = vec![];
		for value in resolved.iter().filter_map(|row| row.get(field).and_then(Value::as_str).filter(|s| !s.is_empty())) {
			if !pins.iter().any(|p| p == value) {
				pins.push(value.to_string());
			}
		}
		pins
	};
	let (algorithms, key_ids) = (pins("signingAlgorithm"), pins("signingKeyId"));
	if algorithms.len() > 1 {
		return Err(oauth_error(
			"BAD_REQUEST",
			"invalid_request",
			"multi-resource request has conflicting signingAlgorithm pins; a single JWS signature cannot satisfy multiple algorithms",
		));
	}
	if key_ids.len() > 1 {
		return Err(oauth_error(
			"BAD_REQUEST",
			"invalid_request",
			"multi-resource request has conflicting signingKeyId pins; a single JWS signature cannot satisfy multiple key ids",
		));
	}
	let mut claims = Map::new();
	for row in &resolved {
		if let Some(custom) = row.get("customClaims").and_then(object_column) {
			claims.extend(custom);
		}
	}
	let mut audience = unique.clone();
	if requested_scopes.iter().any(|s| s == "openid") && !audience.contains(&user_info) {
		audience.push(user_info);
	}
	Ok(ResourcePolicy {
		audience: Some(audience),
		access_token_ttl: min("accessTokenTtl"),
		refresh_token_ttl: min("refreshTokenTtl"),
		signing_algorithm: algorithms.into_iter().next(),
		signing_key_id: key_ids.into_iter().next(),
		raw_custom_claims: claims,
		dpop_bound_access_tokens_required: resolved.iter().any(|r| r.get("dpopBoundAccessTokensRequired") == Some(&Value::Bool(true))),
		effective_scopes: effective,
	})
}

/// A JSON column as an object: stored as text by some adapters.
fn object_column(value: &Value) -> Option<Map<String, Value>> {
	match value {
		Value::Object(m) => Some(m.clone()),
		Value::String(text) => serde_json::from_str::<Value>(text).ok()?.as_object().cloned(),
		_ => None,
	}
}

/// `assertClientLinkedToResources`.
async fn assert_client_linked(ctx: &Ctx, provider: &OAuthProvider, client_id: &str, resources: &[Record]) -> Result<()> {
	let query = FindMany { model: provider.model(CLIENT_RESOURCE), r#where: vec![Where::eq("clientId", client_id)], ..Default::default() };
	let links = ctx.scope().adapter().find_many(query).await?;
	let linked: Vec<String> = links.iter().filter_map(|l| l.get("resourceId").and_then(Value::as_str).map(String::from)).collect();
	let unlinked: Vec<String> =
		resources.iter().map(|r| r.get("identifier").map(better_auth::js::string).unwrap_or_default()).filter(|i| !linked.contains(i)).collect();
	if !unlinked.is_empty() {
		return Err(oauth_error("BAD_REQUEST", "invalid_target", format!("client {client_id} is not linked to resource(s) {}", unlinked.join(", "))));
	}
	Ok(())
}

/// `isClientLinkedToAnyResource`: whether `client_id` serves one of
/// `resources`, which lets it introspect tokens issued for them.
pub async fn is_client_linked_to_any_resource(ctx: &Ctx, provider: &OAuthProvider, client_id: &str, resources: &[String]) -> Result<bool> {
	if resources.is_empty() {
		return Ok(false);
	}
	let query = FindMany {
		model: provider.model(CLIENT_RESOURCE),
		r#where: vec![Where::eq("clientId", client_id), Where::op("resourceId", Operator::In, json!(resources))],
		limit: Some(1),
		..Default::default()
	};
	Ok(!ctx.scope().adapter().find_many(query).await?.is_empty())
}

/// `getResourceCustomClaims`: the existing resources' `customClaims`, in
/// the token's order, disabled ones included: an issued token keeps its
/// claims until it expires.
pub async fn resource_custom_claims(ctx: &Ctx, provider: &OAuthProvider, resources: &[String]) -> Result<Map<String, Value>> {
	if resources.is_empty() {
		return Ok(Map::new());
	}
	let query =
		FindMany { model: provider.model(RESOURCE), r#where: vec![Where::op("identifier", Operator::In, json!(resources))], ..Default::default() };
	let rows = ctx.scope().adapter().find_many(query).await?;
	let mut merged = Map::new();
	for identifier in resources {
		let row = rows.iter().find(|r| r.get("identifier").and_then(Value::as_str) == Some(identifier.as_str()));
		if let Some(custom) = row.and_then(|r| r.get("customClaims")).and_then(object_column) {
			merged.extend(custom);
		}
	}
	Ok(merged)
}
