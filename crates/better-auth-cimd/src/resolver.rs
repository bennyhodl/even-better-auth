//! Resolving a URL `client_id` to its client, `resolver.ts` upstream: a
//! cache of validated documents with HTTP freshness, a fetch budget that
//! bounds how many requests clients can make the server send, one fetch
//! per client at a time, and a stored client standing in while its
//! document cannot be refreshed.
//!
//! The state lives in one resolver, so separate plugin instances share no
//! trust state or validators.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use better_auth::api::Ctx;
use better_auth::db::Record;
use better_auth::runtime::{BoxFuture, boxed, now_ms};
use better_auth::{Error, Result};
use better_auth_oauth_provider::OAuthProvider;
use futures::FutureExt;
use futures::future::{Either, Shared, select};
use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::Settings;
use crate::store::{CacheHeaders, FETCH_TIMEOUT_MS, Failure, Fetched, Validators, fetch_document, invalid_client, persist, temporarily_unavailable};
use crate::validate::is_client_id_url_candidate;

const FETCH_BUDGET_WINDOW_MS: i64 = 60_000;
/// A request that joins another's fetch stops waiting after twice the
/// fetch timeout, so a URL policy callback that runs longer counts as a
/// stuck fetch.
const JOINED_FETCH_WAIT_MS: i64 = FETCH_TIMEOUT_MS * 2;
/// A fetch holds its concurrency permit on a lease this long. Only its own
/// request or one for the same client otherwise returns it, so a fetch
/// whose request ended would hold it forever.
const FETCH_PERMIT_LEASE_MS: i64 = JOINED_FETCH_WAIT_MS;
pub const MAX_METADATA_STALE_IF_ERROR_MS: i64 = 24 * 60 * 60 * 1000;
/// While a stored client stands in for a document that failed to refresh,
/// the document is fetched at most this often, so an outage does not spend
/// the origin's budget.
const STALE_CLIENT_REFETCH_INTERVAL_MS: i64 = 60_000;
/// How recent a transient failure must be for the stored client to stand
/// in when a local limit refuses the fetch instead.
const STALE_CLIENT_REFUSAL_WINDOW_MS: i64 = 5 * 60_000;

/// `CimdMetadataFetchPolicy`, resolved.
#[derive(Debug, Clone, Copy)]
pub struct FetchPolicy {
	pub minimum_fetch_interval_ms: i64,
	pub maximum_concurrent_fetches: usize,
	pub maximum_concurrent_fetches_per_origin: usize,
	pub maximum_fetches_per_minute: usize,
	pub maximum_fetches_per_origin_per_minute: usize,
}

/// A validated document in the cache.
struct CacheEntry {
	metadata: Map<String, Value>,
	expires_at: i64,
	validators: Validators,
	headers: CacheHeaders,
	/// Whether a request saved it. An entry is cached before it is saved,
	/// and a request that ends mid-save leaves it unsaved, so a cache hit
	/// returns the stored client unchanged only once this is set.
	saved: AtomicBool,
}

#[derive(Clone)]
struct FetchedMetadata {
	metadata: Map<String, Value>,
	next_entry: Option<Arc<CacheEntry>>,
}

type SharedFetch = Shared<BoxFuture<'static, std::result::Result<FetchedMetadata, Failure>>>;

/// A fetch in flight, which requests for the same client join.
struct InFlight {
	id: u64,
	fetched: SharedFetch,
	started_at: i64,
	flags: Arc<FetchFlags>,
}

#[derive(Default)]
struct FetchFlags {
	abandoned: AtomicBool,
	accepted_late: AtomicBool,
	permit: Mutex<Option<Permit>>,
}

impl FetchFlags {
	/// Whether the fetch was retired and its outcome is not used. A fetch
	/// the lease retired with no replacement is used when it answers late.
	fn is_discarded(&self) -> bool {
		self.abandoned.load(Ordering::SeqCst) && !self.accepted_late.load(Ordering::SeqCst)
	}
}

/// A fetch's share of the concurrency budget.
struct Permit {
	origin: String,
}

#[derive(Default)]
struct OriginState {
	active: usize,
	starts: VecDeque<i64>,
}

#[derive(Default)]
struct State {
	cache: IndexMap<String, Arc<CacheEntry>>,
	/// Evicting a transient record only makes the next request fetch.
	transient_failures: IndexMap<String, (i64, String)>,
	/// Evicting a terminal record moves the watermark, so stored clients
	/// validated before it are not served stale.
	terminal_failures: IndexMap<String, i64>,
	terminal_evicted_at: Option<i64>,
	in_flight: HashMap<String, Arc<InFlight>>,
	/// The latest fetch the lease retired for a client, until it settles or
	/// a newer one starts. Only this fetch may be used late.
	lease_retired: IndexMap<String, Arc<InFlight>>,
	last_fetch_start: IndexMap<String, i64>,
	origins: IndexMap<String, OriginState>,
	global_starts: VecDeque<i64>,
	active: usize,
	/// The mark of each client's fetch in flight. A failed fetch or save
	/// writes a new one, so a capacity refusal that ends later can tell the
	/// pacing record is no longer its own.
	fetch_marks: HashMap<String, u64>,
	last_mark: u64,
}

fn prune(starts: &mut VecDeque<i64>, now: i64) {
	while starts.front().is_some_and(|start| *start <= now - FETCH_BUDGET_WINDOW_MS) {
		starts.pop_front();
	}
}

fn refusal(description: &str) -> Failure {
	Failure { refusal: true, ..Failure::of(temporarily_unavailable(description)) }
}

fn origin_of(client_id: &str) -> String {
	url::Url::parse(client_id).map(|u| u.origin().ascii_serialization()).unwrap_or_default()
}

/// The `Cache-Control` directives, and the ones given twice.
fn parse_cache_control(value: Option<&str>) -> (HashMap<String, Option<String>>, Vec<String>) {
	let (mut directives, mut duplicates) = (HashMap::new(), vec![]);
	for raw in value.unwrap_or_default().split(',') {
		let mut parts = raw.trim().split('=');
		let name = parts.next().unwrap_or_default().to_lowercase();
		if name.is_empty() {
			continue;
		}
		if directives.contains_key(&name) {
			duplicates.push(name.clone());
		}
		let joined = parts.collect::<Vec<_>>().join("=");
		let joined = joined.trim();
		let value = (!joined.is_empty())
			.then(|| joined.strip_prefix('"').unwrap_or(joined).strip_suffix('"').unwrap_or(joined.strip_prefix('"').unwrap_or(joined)).to_string());
		directives.insert(name, value);
	}
	(directives, duplicates)
}

fn non_negative_seconds(value: Option<&Option<String>>) -> Option<i64> {
	let value = value?.as_deref()?;
	(!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
		.then(|| value.parse().ok())
		.flatten()
		.filter(|s: &i64| *s <= 9_007_199_254_740_991)
}

/// `Date.parse` of an HTTP date.
fn parse_http_date(value: &str) -> Option<i64> {
	chrono::DateTime::parse_from_rfc2822(value).ok().map(|d| d.timestamp_millis()).or_else(|| better_auth::time::parse_ms(value))
}

/// A duration option: seconds, or a time string such as `"60m"`.
pub fn duration_ms(value: &Value) -> Option<i64> {
	match value {
		Value::Number(n) => n.as_f64().map(|s| (s * 1000.0) as i64),
		Value::String(s) => better_auth::time::duration_secs(s).ok().map(|s| s * 1000),
		_ => None,
	}
}

/// `computeExpiresAt`: when a document stops being fresh, the operator's
/// interval capped by what the origin says (RFC 9111), or `None` when it
/// must not be cached.
fn expires_at(headers: &CacheHeaders, revalidation_interval_ms: i64, now: i64) -> Option<i64> {
	let (directives, duplicates) = parse_cache_control(headers.cache_control.as_deref());
	let varies_by_everything = headers.vary.as_deref().is_some_and(|v| v.split(',').any(|f| f.trim() == "*"));
	if directives.contains_key("no-store") || directives.contains_key("private") || varies_by_everything {
		return None;
	}
	if directives.contains_key("no-cache") {
		return Some(now);
	}
	let age = non_negative_seconds(Some(&headers.age.clone())).unwrap_or(0);
	let response_date = headers.date.as_deref().map(parse_http_date).unwrap_or(Some(now));
	let apparent_age = response_date.map_or(0, |date| (now - date).max(0));
	let current_age = apparent_age.max(age * 1000);
	let has_shared = directives.contains_key("s-maxage");
	let shared = non_negative_seconds(directives.get("s-maxage"));
	let has_max_age = directives.contains_key("max-age");
	let private = non_negative_seconds(directives.get("max-age"));
	let invalid = if has_shared {
		shared.is_none() || duplicates.iter().any(|d| d == "s-maxage")
	} else {
		has_max_age && (private.is_none() || duplicates.iter().any(|d| d == "max-age"))
	};
	let max_age = if has_shared { shared } else { private };
	let origin_lifetime = if invalid {
		Some(0)
	} else if let Some(max_age) = max_age {
		Some((max_age * 1000 - current_age).max(0))
	} else {
		headers.expires.as_deref().and_then(parse_http_date).map(|expires| (expires - response_date.unwrap_or(now) - current_age).max(0))
	};
	Some(now + revalidation_interval_ms.min(origin_lifetime.unwrap_or(revalidation_interval_ms)))
}

fn merge_headers(previous: &CacheHeaders, revalidated: CacheHeaders) -> CacheHeaders {
	CacheHeaders {
		cache_control: revalidated.cache_control.or_else(|| previous.cache_control.clone()),
		vary: revalidated.vary.or_else(|| previous.vary.clone()),
		expires: revalidated.expires.or_else(|| previous.expires.clone()),
		date: revalidated.date.or_else(|| previous.date.clone()),
		age: revalidated.age.or_else(|| previous.age.clone()),
		etag: revalidated.etag.or_else(|| previous.etag.clone()),
		last_modified: revalidated.last_modified.or_else(|| previous.last_modified.clone()),
	}
}

/// The resolver one `cimd(...)` plugin owns.
pub struct Resolver {
	settings: Arc<Settings>,
	state: Arc<Mutex<State>>,
}

impl Resolver {
	pub fn new(settings: Arc<Settings>) -> Self {
		Resolver { settings, state: Arc::default() }
	}

	fn state(&self) -> std::sync::MutexGuard<'_, State> {
		self.state.lock().unwrap_or_else(|e| e.into_inner())
	}

	fn read_cache(&self, client_id: &str) -> Option<Arc<CacheEntry>> {
		let mut state = self.state();
		let entry = state.cache.shift_remove(client_id)?;
		state.cache.insert(client_id.to_string(), entry.clone());
		Some(entry)
	}

	fn record_transient_failure(&self, client_id: &str, failure: &Failure) {
		let max = self.settings.max_cache_entries;
		let mut state = self.state();
		state.transient_failures.shift_remove(client_id);
		while state.transient_failures.len() >= max {
			state.transient_failures.shift_remove_index(0);
		}
		state.transient_failures.insert(client_id.to_string(), (now_ms(), failure.describe()));
	}

	/// Callers record only for a servable stored client, so unknown client
	/// ids cannot fill the records.
	fn record_terminal_failure(&self, client_id: &str) {
		let Some(stale_ms) = self.settings.stale_if_error_ms else { return };
		let max = self.settings.max_cache_entries;
		let now = now_ms();
		let mut state = self.state();
		state.terminal_failures.shift_remove(client_id);
		if state.terminal_failures.len() >= max {
			while state.terminal_failures.first().is_some_and(|(_, at)| now - at > stale_ms) {
				state.terminal_failures.shift_remove_index(0);
			}
		}
		while state.terminal_failures.len() >= max {
			state.terminal_failures.shift_remove_index(0);
			state.terminal_evicted_at = Some(now);
		}
		state.terminal_failures.insert(client_id.to_string(), now);
	}

	fn ensure_client_capacity(&self, state: &mut State, client_id: &str, now: i64) -> std::result::Result<(), Failure> {
		if state.last_fetch_start.contains_key(client_id) {
			return Ok(());
		}
		let interval = self.settings.policy.minimum_fetch_interval_ms;
		while state.last_fetch_start.len() >= self.settings.max_cache_entries {
			let evictable = state
				.last_fetch_start
				.iter()
				.position(|(candidate, started)| !state.in_flight.contains_key(candidate) && !(interval > 0 && now - started < interval));
			match evictable {
				Some(index) => {
					state.last_fetch_start.shift_remove_index(index);
				}
				None => return Err(refusal("metadata fetch client state is at capacity")),
			}
		}
		Ok(())
	}

	fn origin_state<'a>(&self, state: &'a mut State, origin: &str, now: i64) -> std::result::Result<&'a mut OriginState, Failure> {
		if let Some(existing) = state.origins.shift_remove(origin) {
			state.origins.insert(origin.to_string(), existing);
		} else {
			while state.origins.len() >= self.settings.max_cache_entries {
				let evictable = state.origins.iter_mut().position(|(_, candidate)| {
					prune(&mut candidate.starts, now);
					candidate.active == 0 && candidate.starts.is_empty()
				});
				match evictable {
					Some(index) => {
						state.origins.shift_remove_index(index);
					}
					None => return Err(refusal("metadata fetch origin state is at capacity")),
				}
			}
			state.origins.insert(origin.to_string(), OriginState::default());
		}
		let entry = state.origins.get_mut(origin).expect("inserted");
		prune(&mut entry.starts, now);
		Ok(entry)
	}

	/// Retires a fetch whose request may have ended: it leaves the in-flight
	/// map, returns its pacing record and permit, and can no longer record a
	/// failure. Requests waiting on it resolve again.
	fn retire(&self, state: &mut State, client_id: &str, in_flight: &Arc<InFlight>) {
		if state.in_flight.get(client_id).is_some_and(|f| f.id == in_flight.id) {
			state.in_flight.remove(client_id);
			state.last_fetch_start.shift_remove(client_id);
			state.fetch_marks.remove(client_id);
		}
		in_flight.flags.abandoned.store(true, Ordering::SeqCst);
		release(state, &in_flight.flags);
	}

	fn retire_past_lease(&self, state: &mut State, now: i64) {
		let expired: Vec<(String, Arc<InFlight>)> =
			state.in_flight.iter().filter(|(_, f)| now - f.started_at >= FETCH_PERMIT_LEASE_MS).map(|(k, f)| (k.clone(), f.clone())).collect();
		for (client_id, in_flight) in expired {
			self.retire(state, &client_id, &in_flight);
			state.lease_retired.shift_remove(&client_id);
			while state.lease_retired.len() >= self.settings.max_cache_entries {
				state.lease_retired.shift_remove_index(0);
			}
			state.lease_retired.insert(client_id, in_flight);
		}
	}

	/// `acquireMetadataFetchPermit`: a fetch's place in the budget, or the
	/// limit that refuses it. Limits refuse at once rather than queue.
	fn acquire(&self, state: &mut State, client_id: &str, now: i64) -> std::result::Result<Permit, Failure> {
		// Retiring first frees what fetches past their lease hold.
		self.retire_past_lease(state, now);
		let policy = self.settings.policy;
		if policy.minimum_fetch_interval_ms > 0 && state.last_fetch_start.get(client_id).is_some_and(|at| now - at < policy.minimum_fetch_interval_ms)
		{
			return Err(refusal("metadata document fetch is within the per-client minimum interval"));
		}
		self.ensure_client_capacity(state, client_id, now)?;
		let origin = origin_of(client_id);
		let (origin_active, origin_starts) = {
			let entry = self.origin_state(state, &origin, now)?;
			(entry.active, entry.starts.len())
		};
		prune(&mut state.global_starts, now);
		if state.active >= policy.maximum_concurrent_fetches {
			return Err(refusal("global metadata fetch concurrency limit exceeded"));
		}
		if origin_active >= policy.maximum_concurrent_fetches_per_origin {
			return Err(refusal("metadata fetch concurrency limit exceeded for client origin"));
		}
		if state.global_starts.len() >= policy.maximum_fetches_per_minute {
			return Err(refusal("global metadata fetch rate limit exceeded"));
		}
		if origin_starts >= policy.maximum_fetches_per_origin_per_minute {
			return Err(refusal("metadata fetch rate limit exceeded for client origin"));
		}
		state.last_fetch_start.shift_remove(client_id);
		state.last_fetch_start.insert(client_id.to_string(), now);
		state.global_starts.push_back(now);
		state.active += 1;
		let entry = state.origins.get_mut(&origin).expect("created above");
		entry.starts.push_back(now);
		entry.active += 1;
		Ok(Permit { origin })
	}

	fn record_failed_fetch(&self, client_id: &str) {
		let now = now_ms();
		let mut state = self.state();
		if state.fetch_marks.contains_key(client_id) {
			state.last_mark += 1;
			let mark = state.last_mark;
			state.fetch_marks.insert(client_id.to_string(), mark);
		}
		state.last_fetch_start.shift_remove(client_id);
		// The state is full of clients inside their backoff: skip this one's
		// rather than outgrow the bound.
		if self.ensure_client_capacity(&mut state, client_id, now).is_ok() {
			state.last_fetch_start.insert(client_id.to_string(), now);
		}
	}

	/// Resolves to `None` when the request stopped waiting, or the fetch's
	/// outcome is not used.
	async fn join(&self, client_id: &str, in_flight: Arc<InFlight>) -> std::result::Result<Option<FetchedMetadata>, Failure> {
		let wait = better_auth::runtime::sleep(JOINED_FETCH_WAIT_MS);
		match select(in_flight.fetched.clone(), Box::pin(wait)).await {
			Either::Left((Ok(fetched), _)) => Ok((!in_flight.flags.is_discarded()).then_some(fetched)),
			Either::Left((Err(_), _)) if in_flight.flags.is_discarded() => Ok(None),
			Either::Left((Err(failure), _)) => Err(failure),
			Either::Right(_) => {
				self.retire(&mut self.state(), client_id, &in_flight);
				Ok(None)
			}
		}
	}

	/// Starts the fetch for `client_id`, which later requests join.
	/// Resolves to `None` when it was retired before it settled.
	async fn start(&self, ctx: &Ctx, client_id: &str, cached: Option<Arc<CacheEntry>>) -> std::result::Result<Option<FetchedMetadata>, Failure> {
		let started_at = now_ms();
		let flags = Arc::new(FetchFlags::default());
		let (id, previous_start, start_mark) = {
			let mut state = self.state();
			let previous_start = state.last_fetch_start.get(client_id).copied();
			let permit = self.acquire(&mut state, client_id, started_at)?;
			*flags.permit.lock().unwrap() = Some(permit);
			state.last_mark += 1;
			let mark = state.last_mark;
			state.fetch_marks.insert(client_id.to_string(), mark);
			static NEXT: AtomicU64 = AtomicU64::new(1);
			(NEXT.fetch_add(1, Ordering::Relaxed), previous_start, mark)
		};
		let fetch = {
			let (settings, state, flags, client_id, cached) =
				(self.settings.clone(), self.state.clone(), flags.clone(), client_id.to_string(), cached.clone());
			let (ctx_view, logger) = (ctx.view(), ctx.auth.logger.clone());
			boxed(async move {
				let validators = cached.as_ref().map(|c| c.validators.clone());
				let fetched = fetch_document(&settings, ctx_view, &logger, &client_id, validators.as_ref()).await?;
				let (metadata, headers) = match (fetched, &cached) {
					(Fetched::Modified { metadata, headers }, _) => (metadata, headers),
					(Fetched::NotModified { headers }, Some(cached)) => (cached.metadata.clone(), merge_headers(&cached.headers, headers)),
					(Fetched::NotModified { .. }, None) => {
						return Err(invalid_client("Metadata document returned 304 without a validated cached document").into());
					}
				};
				let now = now_ms();
				let next_entry = expires_at(&headers, settings.revalidation_interval_ms, now).map(|expires_at| {
					Arc::new(CacheEntry {
						metadata: metadata.clone(),
						expires_at,
						validators: Validators { etag: headers.etag.clone(), last_modified: headers.last_modified.clone() },
						headers,
						saved: AtomicBool::new(false),
					})
				});
				let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
				// A retired fetch leaves the cache and pacing to its replacement.
				// One the lease retired with no fetch for the client since has
				// the newest document there is, so it is used.
				let abandoned = flags.abandoned.load(Ordering::SeqCst);
				if abandoned
					&& state.lease_retired.get(&client_id).is_some_and(|f| f.id == id)
					&& !state.in_flight.contains_key(&client_id)
					&& match (state.cache.get(&client_id), &cached) {
						(Some(current), Some(cached)) => Arc::ptr_eq(current, cached),
						(None, None) => true,
						_ => false,
					} {
					flags.accepted_late.store(true, Ordering::SeqCst);
				}
				if !abandoned || flags.accepted_late.load(Ordering::SeqCst) {
					state.cache.shift_remove(&client_id);
					if let Some(entry) = &next_entry {
						while state.cache.len() >= settings.max_cache_entries {
							state.cache.shift_remove_index(0);
						}
						state.cache.insert(client_id.clone(), entry.clone());
					}
					// Successful fetches are paced by freshness and the budgets;
					// the per-client interval is only a failed fetch's backoff.
					state.last_fetch_start.shift_remove(&client_id);
					state.transient_failures.shift_remove(&client_id);
					state.terminal_failures.shift_remove(&client_id);
				}
				Ok(FetchedMetadata { metadata, next_entry })
			})
			.shared()
		};
		let in_flight = Arc::new(InFlight { id, fetched: fetch.clone(), started_at, flags: flags.clone() });
		{
			let mut state = self.state();
			state.lease_retired.shift_remove(client_id);
			state.in_flight.insert(client_id.to_string(), in_flight.clone());
		}
		let outcome = fetch.await;
		let result = match outcome {
			Ok(fetched) => Ok((!flags.is_discarded()).then_some(fetched)),
			Err(_) if flags.is_discarded() => Ok(None),
			Err(failure) => {
				if failure.capacity {
					// Nothing reached the host: the refusal undoes only its own
					// start, not a record written since.
					let mut state = self.state();
					if state.fetch_marks.get(client_id) == Some(&start_mark) {
						match previous_start {
							Some(at) => {
								state.last_fetch_start.insert(client_id.to_string(), at);
							}
							None => {
								state.last_fetch_start.shift_remove(client_id);
							}
						}
					}
				} else {
					self.record_failed_fetch(client_id);
				}
				if self.settings.stale_if_error_ms.is_some() && !failure.capacity && !failure.transient {
					self.state().transient_failures.shift_remove(client_id);
				}
				Err(failure)
			}
		};
		let mut state = self.state();
		if state.in_flight.get(client_id).is_some_and(|f| f.id == id) {
			state.in_flight.remove(client_id);
		}
		if state.lease_retired.get(client_id).is_some_and(|f| f.id == id) {
			state.lease_retired.shift_remove(client_id);
		}
		if !state.in_flight.contains_key(client_id) {
			state.fetch_marks.remove(client_id);
		}
		release(&mut state, &flags);
		result
	}

	/// The stored client while it is within the stale bound. Only the stored
	/// row stands in, never a cached document.
	fn stored_within_stale_bound(&self, client_id: &str, existing: Option<&Record>) -> Option<Record> {
		let stale_ms = self.settings.stale_if_error_ms?;
		let existing = existing?;
		let validated_at = existing.get("updatedAt").and_then(better_auth::time::to_ms)?;
		let state = self.state();
		if state.terminal_failures.contains_key(client_id) || state.terminal_evicted_at.is_some_and(|at| validated_at <= at) {
			return None;
		}
		(now_ms() - validated_at <= stale_ms).then(|| existing.clone())
	}

	fn serve_stored(&self, ctx: &Ctx, client_id: &str, stored: Record, reason: &str) -> Record {
		ctx.auth
			.logger
			.warn(&format!("cimd is serving the stored client {client_id} because its metadata document could not be refreshed: {reason}"));
		stored
	}

	/// Saves a document with this request's context. No request waits for
	/// another's save, which may never finish.
	async fn save(
		&self,
		ctx: &mut Ctx,
		provider: &OAuthProvider,
		client_id: &str,
		existing: Option<&Record>,
		fetched: &FetchedMetadata,
	) -> Result<Record> {
		match persist(ctx, provider, &self.settings, client_id, &fetched.metadata, existing.cloned()).await {
			Ok(stored) => {
				if let Some(entry) = &fetched.next_entry {
					entry.saved.store(true, Ordering::SeqCst);
				}
				let state = self.state();
				if let Some(current) = state.cache.get(client_id)
					&& !fetched.next_entry.as_ref().is_some_and(|entry| Arc::ptr_eq(entry, current))
				{
					current.saved.store(false, Ordering::SeqCst);
				}
				Ok(stored)
			}
			Err(error) => {
				{
					let mut state = self.state();
					if let Some(entry) = &fetched.next_entry
						&& state.cache.get(client_id).is_some_and(|current| Arc::ptr_eq(current, entry))
					{
						state.cache.shift_remove(client_id);
					}
				}
				self.record_failed_fetch(client_id);
				// A storage failure says nothing about the document.
				let bad_request = error.as_api().is_some_and(|api| api.status_code() == 400);
				if bad_request && self.stored_within_stale_bound(client_id, existing).is_some() {
					self.record_terminal_failure(client_id);
				}
				Err(error)
			}
		}
	}

	/// The client `client_id` names, fetched, validated and saved as needed.
	pub async fn resolve(&self, ctx: &mut Ctx, client_id: &str, existing: Option<Record>) -> Result<Option<Record>> {
		if !is_client_id_url_candidate(client_id) {
			return Ok(None);
		}
		let auth = ctx.auth.clone();
		let provider = better_auth::plugins::find::<OAuthProvider>(&auth)
			.ok_or_else(|| Error::config("cimd discovery invoked without the oauth-provider plugin installed"))?;
		// A request resolves again only after a fetch it waited on was
		// retired; a fresh entry found then came from a later fetch, so the
		// stored client it started with can be older.
		let mut resolving_again = false;
		loop {
			let cached = self.read_cache(client_id);
			if let Some(cached) = cached.clone().filter(|c| c.expires_at > now_ms()) {
				if let Some(existing) = &existing
					&& cached.saved.load(Ordering::SeqCst)
					&& !resolving_again
				{
					return Ok(Some(existing.clone()));
				}
				let fetched = FetchedMetadata { metadata: cached.metadata.clone(), next_entry: Some(cached) };
				return self.save(ctx, provider, client_id, existing.as_ref(), &fetched).await.map(Some);
			}
			let transient = self.state().transient_failures.get(client_id).cloned();
			if let Some((failed_at, reason)) = &transient
				&& now_ms() - failed_at < STALE_CLIENT_REFETCH_INTERVAL_MS
				&& let Some(stored) = self.stored_within_stale_bound(client_id, existing.as_ref())
			{
				return Ok(Some(self.serve_stored(ctx, client_id, stored, reason)));
			}
			let shared = self.state().in_flight.get(client_id).cloned();
			let outcome = match shared {
				Some(in_flight) => self.join(client_id, in_flight).await,
				None => self.start(ctx, client_id, cached).await,
			};
			let fetched = match outcome {
				Ok(fetched) => fetched,
				Err(failure) => {
					let stored = self.stored_within_stale_bound(client_id, existing.as_ref());
					if let Some(stored) = stored.clone()
						&& failure.transient
					{
						self.record_transient_failure(client_id, &failure);
						return Ok(Some(self.serve_stored(ctx, client_id, stored, &failure.describe())));
					}
					if stored.is_some() && !failure.refusal && !failure.capacity && !failure.transport {
						self.record_terminal_failure(client_id);
					}
					let last = self.state().transient_failures.get(client_id).cloned();
					if let (Some(stored), Some((failed_at, reason))) = (stored, last)
						&& now_ms() - failed_at <= STALE_CLIENT_REFUSAL_WINDOW_MS
						&& (failure.refusal || failure.capacity)
					{
						return Ok(Some(self.serve_stored(ctx, client_id, stored, &reason)));
					}
					return Err(failure.error);
				}
			};
			// Only a fetch whose outcome is used saves its document; a
			// retired one's may be older than its replacement's.
			if let Some(fetched) = fetched {
				return self.save(ctx, provider, client_id, existing.as_ref(), &fetched).await.map(Some);
			}
			resolving_again = true;
		}
	}
}

/// Returns a fetch's permit. Calling it again does nothing.
fn release(state: &mut State, flags: &FetchFlags) {
	let Some(permit) = flags.permit.lock().unwrap().take() else { return };
	state.active = state.active.saturating_sub(1);
	if let Some(origin) = state.origins.get_mut(&permit.origin) {
		origin.active = origin.active.saturating_sub(1);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn headers(cache_control: Option<&str>) -> CacheHeaders {
		CacheHeaders { cache_control: cache_control.map(String::from), ..Default::default() }
	}

	#[test]
	fn freshness_is_the_operator_interval_capped_by_the_origin() {
		let hour = 3_600_000;
		assert_eq!(expires_at(&headers(None), hour, 0), Some(hour));
		assert_eq!(expires_at(&headers(Some("max-age=60")), hour, 0), Some(60_000));
		assert_eq!(expires_at(&headers(Some("max-age=7200")), hour, 0), Some(hour));
		assert_eq!(expires_at(&headers(Some("max-age=60, s-maxage=30")), hour, 0), Some(30_000));
		assert_eq!(expires_at(&headers(Some("max-age=60, max-age=90")), hour, 0), Some(0), "a duplicated directive is invalid");
		assert_eq!(expires_at(&headers(Some("max-age=abc")), hour, 0), Some(0));
		assert_eq!(expires_at(&headers(Some("no-cache")), hour, 5), Some(5));
		assert_eq!(expires_at(&headers(Some("no-store")), hour, 0), None);
		assert_eq!(expires_at(&headers(Some("private, max-age=60")), hour, 0), None);
		let vary = CacheHeaders { vary: Some("Accept, *".into()), ..Default::default() };
		assert_eq!(expires_at(&vary, hour, 0), None);
		let aged = CacheHeaders { cache_control: Some("max-age=60".into()), age: Some("50".into()), ..Default::default() };
		assert_eq!(expires_at(&aged, hour, 0), Some(10_000));
	}
}
