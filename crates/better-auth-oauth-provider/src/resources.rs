//! Protected resources (RFC 8707), `resources.ts` upstream: identifier
//! checks, lookups, and seeding `oauthResource` from `options.resources`.
//!
//! The policy a token request resolves against its resources arrives with
//! the token endpoint.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use better_auth::context::AuthContext;
use better_auth::db::{Record, Where};
use better_auth::logger::Level;
use better_auth::{Error, Result};
use serde_json::json;

use crate::OAuthProvider;
use crate::schema::RESOURCE;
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
