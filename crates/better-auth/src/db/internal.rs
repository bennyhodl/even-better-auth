//! Auth-level queries, `createInternalAdapter` upstream.
//!
//! Every method takes the [`Scope`] it runs in, which carries the current
//! adapter (a transaction's, inside one) and the endpoint context that
//! database hooks receive.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::hooks::Custom;
use super::schema::{Schema, truthy};
use super::secondary::SecondaryStorage;
use super::{Direction, FindMany, Operator, Record, Scope, SortBy, Where, str_field};
use crate::error::{ApiError, Error, Result};
use crate::id::{IdGenerator, generate_id};
use crate::logger::Logger;
use crate::hooks::RawHooks;
use crate::options::{Options, StoreIdentifier};
use crate::runtime::{self, BoxFuture, boxed};
use crate::time;

const VERIFICATION_CLEANUP_INTERVAL_MS: i64 = 60_000;

#[derive(Debug, Clone)]
pub struct SessionWithUser {
	pub session: Record,
	pub user: Record,
}

impl SessionWithUser {
	pub fn to_json(&self) -> Value {
		json!({ "session": self.session, "user": self.user })
	}
}

#[derive(Debug, Clone)]
pub struct FoundUser {
	pub user: Record,
	pub accounts: Vec<Record>,
}

#[derive(Debug, Clone)]
pub enum AccountOwner {
	Owned { user: Record, account: Record },
	Orphaned { account: Record },
}

/// Work to run once preserved sessions end (see `end_preserved_sessions`).
type AfterEnd = Box<crate::dyn_send!(FnOnce() -> BoxFuture<'static, Result<()>>)>;

#[derive(Clone)]
pub struct InternalAdapter(Arc<Inner>);

pub(crate) struct Inner {
	pub(crate) options: Arc<Options>,
	pub(crate) schema: Arc<Schema>,
	pub(crate) secondary: Option<SecondaryStorage>,
	/// Plugins' database hooks, run before the application's.
	pub(crate) plugin_hooks: Vec<Arc<dyn RawHooks>>,
	/// The application's hooks.
	pub(crate) app_hooks: Arc<dyn RawHooks>,
	pub(crate) ids: IdGenerator,
	pub(crate) logger: Logger,
	next_cleanup_at: AtomicI64,
	consume_locks: Mutex<HashMap<String, Arc<futures::lock::Mutex<()>>>>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ActiveSession {
	token: String,
	expires_at: i64,
}

fn ttl_seconds(expires_ms: i64, now: i64) -> i64 {
	((expires_ms - now) as f64 / 1000.0).floor().max(0.0) as i64
}

fn parse_json<T: serde::de::DeserializeOwned>(s: &str) -> Option<T> {
	serde_json::from_str(s).ok()
}

fn date_ms(r: &Record, key: &str) -> Option<i64> {
	r.get(key).and_then(time::to_ms)
}

/// Rewrites date fields that came back from JSON storage to ISO strings.
fn hydrate_dates(r: &mut Record, keys: &[&str]) {
	for k in keys {
		if let Some(v) = r.get(*k).and_then(time::normalize) {
			r.insert((*k).into(), Value::String(v));
		}
	}
}

fn first(mut rows: Vec<Record>) -> Option<Record> {
	(!rows.is_empty()).then(|| rows.remove(0))
}

impl InternalAdapter {
	pub fn new(
		options: Arc<Options>,
		schema: Arc<Schema>,
		secondary: Option<SecondaryStorage>,
		plugin_hooks: Vec<Arc<dyn RawHooks>>,
		app_hooks: Arc<dyn RawHooks>,
		ids: IdGenerator,
		logger: Logger,
	) -> Self {
		InternalAdapter(Arc::new(Inner {
			options,
			schema,
			secondary,
			plugin_hooks,
			app_hooks,
			ids,
			logger,
			next_cleanup_at: AtomicI64::new(0),
			consume_locks: Mutex::new(HashMap::new()),
		}))
	}

	fn session_expiration(&self) -> i64 {
		self.0.options.session.expires_in.filter(|v| *v != 0).unwrap_or(60 * 60 * 24 * 7)
	}

	fn database_session_fallback(&self) -> bool {
		let s = &self.0.options.session;
		self.0.secondary.is_some() && s.store_session_in_database && !s.preserve_session_in_database
	}

	fn store_session_in_db(&self) -> bool {
		self.0.options.session.store_session_in_database
	}

	pub fn schema(&self) -> &Schema {
		&self.0.schema
	}

	pub fn parse_session_output(&self, r: &Record) -> Record {
		self.0.schema.filter_output("session", r)
	}

	pub fn parse_user_output(&self, r: &Record) -> Record {
		self.0.schema.filter_output("user", r)
	}

	// ---- secondary storage bookkeeping -------------------------------------

	async fn active_sessions(&self, user_id: &str) -> Result<Vec<ActiveSession>> {
		let Some(store) = &self.0.secondary else { return Ok(vec![]) };
		Ok(store
			.get(&format!("active-sessions-{user_id}"))
			.await?
			.and_then(|s| parse_json(&s))
			.unwrap_or_default())
	}

	async fn set_active_sessions(&self, user_id: &str, mut refs: Vec<ActiveSession>, now: i64) -> Result<()> {
		let Some(store) = &self.0.secondary else { return Ok(()) };
		refs.sort_by_key(|r| r.expires_at);
		let ttl = ttl_seconds(refs.last().map(|r| r.expires_at).unwrap_or(0), now);
		let key = format!("active-sessions-{user_id}");
		if ttl > 0 {
			store.set(&key, &serde_json::to_string(&refs)?, Some(ttl)).await
		} else {
			store.delete(&key).await
		}
	}

	fn revoked_before_ttl(&self) -> i64 {
		let impersonation = self
			.0
			.options
			.plugins
			.iter()
			.find(|p| p.id == "admin")
			.and_then(|p| p.rest.get("options"))
			.and_then(|o| o.get("impersonationSessionDuration"))
			.and_then(Value::as_f64)
			.unwrap_or(0.0) as i64;
		self.session_expiration().max(60 * 60 * 24).max(impersonation)
	}

	async fn revoked_before(&self, user_id: &str, cache: &mut HashMap<String, i64>) -> Result<i64> {
		if let Some(v) = cache.get(user_id) {
			return Ok(*v);
		}
		let Some(store) = &self.0.secondary else { return Ok(0) };
		let v = store
			.get(&format!("revoked-sessions-before-{user_id}"))
			.await?
			.and_then(|s| s.parse::<f64>().ok())
			.filter(|f| !f.is_nan())
			.unwrap_or(0.0) as i64;
		cache.insert(user_id.into(), v);
		Ok(v)
	}

	async fn is_revoked(&self, session: &Record, cache: &mut HashMap<String, i64>) -> Result<bool> {
		if self.0.secondary.is_none() {
			return Ok(false);
		}
		let user_id = str_field(session, "userId").unwrap_or_default().to_string();
		let before = self.revoked_before(&user_id, cache).await?;
		Ok(date_ms(session, "createdAt").is_some_and(|c| c < before))
	}

	async fn delete_cached_user_sessions(&self, user_id: &str, refs: Vec<ActiveSession>, revoked_at: i64) -> Result<()> {
		let Some(store) = &self.0.secondary else { return Ok(()) };
		let key = format!("revoked-sessions-before-{user_id}");
		let previous = store.get(&key).await?.and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0) as i64;
		store.set(&key, &revoked_at.max(previous).to_string(), Some(self.revoked_before_ttl())).await?;
		let deleted: HashSet<String> = refs.into_iter().map(|r| r.token).collect();
		for token in &deleted {
			store.delete(token).await?;
		}
		let now = runtime::now_ms();
		let remaining = self
			.active_sessions(user_id)
			.await?
			.into_iter()
			.filter(|s| s.expires_at > now && !deleted.contains(&s.token))
			.collect();
		self.set_active_sessions(user_id, remaining, now).await
	}

	async fn queue_cached_user_session_deletion(
		&self,
		scope: &Scope,
		user_id: &str,
		refs: Option<Vec<ActiveSession>>,
	) -> Result<()> {
		if self.0.secondary.is_none() {
			return Ok(());
		}
		let refs = match refs {
			Some(r) => r,
			None => self.active_sessions(user_id).await?,
		};
		let revoked_at = runtime::now_ms();
		let this = self.clone();
		let user_id = user_id.to_string();
		scope
			.after_commit(move || {
				boxed(async move {
					if let Err(e) = this.delete_cached_user_sessions(&user_id, refs, revoked_at).await {
						this.0.logger.error_with("Failed to delete committed user sessions from secondary storage", e);
					}
					Ok(())
				})
			})
			.await
	}

	/// Rewrites the cached user in every live session of `user`.
	pub async fn refresh_user_sessions(&self, user: &Record) -> Result<()> {
		let Some(store) = &self.0.secondary else { return Ok(()) };
		let Some(user_id) = str_field(user, "id") else { return Ok(()) };
		let now = runtime::now_ms();
		for s in self.active_sessions(user_id).await?.into_iter().filter(|s| s.expires_at > now) {
			let Some(cached) = store.get(&s.token).await? else { continue };
			let Some(parsed) = parse_json::<Value>(&cached) else { continue };
			let Some(session) = parsed.get("session").cloned() else { continue };
			let expires = session.get("expiresAt").and_then(time::to_ms).unwrap_or(0);
			store
				.set(&s.token, &json!({ "session": session, "user": user }).to_string(), Some(ttl_seconds(expires, now)))
				.await?;
		}
		Ok(())
	}

	/// Expires live sessions in place instead of deleting them
	/// (`preserveSessionInDatabase`).
	/// Ends live sessions by expiring their rows (`preserveSessionInDatabase`).
	/// `after_end` runs once the rows end, before `delete.after` hooks.
	async fn end_preserved_sessions(&self, scope: &Scope, r#where: Vec<Where>, after_end: Option<AfterEnd>) -> Result<()> {
		let mut live = r#where;
		live.push(Where::op("expiresAt", Operator::Gt, time::now_iso()));
		let scope2 = scope.clone();
		let live2 = live.clone();
		self.0
			.delete_many_with_hooks(
				scope,
				live,
				"session",
				Some(Custom {
					run: Box::new(move |_| {
						boxed(async move {
							let mut update = Record::new();
							update.insert("expiresAt".into(), json!(time::now_iso()));
							scope2.adapter().update_many("session", &live2, update).await?;
							if let Some(f) = after_end {
								f().await?;
							}
							Ok(None)
						})
					}),
					execute_main: false,
				}),
			)
			.await?;
		Ok(())
	}

	// ---- users and accounts ------------------------------------------------

	/// Creates a user and its first account in one transaction.
	pub async fn create_oauth_user(&self, scope: &Scope, user: Record, account: Record) -> Result<(Record, Option<Record>)> {
		let this = self.clone();
		scope
			.transaction(move |scope| async move {
				let mut data = Record::new();
				data.insert("createdAt".into(), json!(time::now_iso()));
				data.insert("updatedAt".into(), json!(time::now_iso()));
				data.extend(user);
				lowercase_email(&mut data);
				let Some(created) = this.0.create_with_hooks(&scope, data, "user", None).await? else {
					return Err(ApiError::msg("BAD_REQUEST", "Failed to create user").into());
				};
				let mut acc = account;
				acc.insert("userId".into(), created["id"].clone());
				acc.insert("createdAt".into(), json!(time::now_iso()));
				acc.insert("updatedAt".into(), json!(time::now_iso()));
				let created_account = this.0.create_with_hooks(&scope, acc, "account", None).await?;
				Ok((created, created_account))
			})
			.await
	}

	/// Creates a user. `source` says how (`{"method": "email-password"}`),
	/// for `user.validateUserInfo`.
	pub async fn create_user(&self, scope: &Scope, user: Record, source: Value) -> Result<Option<Record>> {
		let mut data = Record::new();
		data.insert("createdAt".into(), json!(time::now_iso()));
		data.insert("updatedAt".into(), json!(time::now_iso()));
		data.extend(user);
		lowercase_email(&mut data);
		if self.0.app_hooks.handles(crate::hooks::HookPoint::ValidateUserInfo) {
			let mut source = source;
			source["action"] = json!("create-user");
			crate::validate::assert_valid_source(&source)?;
			if !scope.has_endpoint() {
				self.0.logger.error("Unable to run validateUserInfo: missing endpoint context");
				return Err(ApiError::coded(
					"FORBIDDEN",
					"validation_context_missing",
					"User validation requires an endpoint context",
				)
				.into());
			}
			crate::validate::assert_valid_user_info(&*self.0.app_hooks, scope, &data, &source).await?;
		}
		self.0.create_with_hooks(scope, data, "user", None).await
	}

	pub async fn create_account(&self, scope: &Scope, account: Record) -> Result<Option<Record>> {
		let mut data = Record::new();
		data.insert("createdAt".into(), json!(time::now_iso()));
		data.insert("updatedAt".into(), json!(time::now_iso()));
		data.extend(account);
		self.0.create_with_hooks(scope, data, "account", None).await
	}

	pub async fn link_account(&self, scope: &Scope, account: Record) -> Result<Option<Record>> {
		self.create_account(scope, account).await
	}

	pub async fn list_users(
		&self,
		scope: &Scope,
		limit: Option<i64>,
		offset: Option<i64>,
		sort_by: Option<SortBy>,
		r#where: Vec<Where>,
	) -> Result<Vec<Record>> {
		scope
			.adapter()
			.find_many(FindMany { model: "user".into(), r#where, limit, offset, sort_by, join: None })
			.await
	}

	pub async fn count_total_users(&self, scope: &Scope, r#where: Vec<Where>) -> Result<i64> {
		scope.adapter().count("user", &r#where).await
	}

	pub async fn delete_user(&self, scope: &Scope, user_id: &str) -> Result<()> {
		let refs = self.active_sessions(user_id).await?;
		if self.0.secondary.is_none() || self.store_session_in_db() {
			self.0.delete_many_with_hooks(scope, vec![Where::eq("userId", user_id)], "session", None).await?;
		}
		self.0.delete_many_with_hooks(scope, vec![Where::eq("userId", user_id)], "account", None).await?;
		let deleted = self.0.delete_with_hooks(scope, vec![Where::eq("id", user_id)], "user", None).await?;
		if deleted.is_some() {
			self.queue_cached_user_session_deletion(scope, user_id, Some(refs)).await?;
		}
		Ok(())
	}

	/// Finds a user by email (case-insensitive), with accounts if asked.
	pub async fn find_user_by_email(&self, scope: &Scope, email: &str, include_accounts: bool) -> Result<Option<FoundUser>> {
		let mut join = super::Join::new();
		if include_accounts {
			join.insert("account".into(), json!(true));
		}
		let found = scope
			.adapter()
			.find_one("user", &[Where::eq("email", email.to_lowercase())], Some(&join))
			.await?;
		let Some(mut user) = found else { return Ok(None) };
		let normalize = |s: &str| {
			use unicode_normalization::UnicodeNormalization;
			s.nfc().collect::<String>().to_lowercase()
		};
		if normalize(str_field(&user, "email").unwrap_or_default()) != normalize(email) {
			return Ok(None);
		}
		let accounts = match crate::db::take(&mut user, "account") {
			Some(Value::Array(a)) => a.into_iter().filter_map(|v| v.as_object().cloned()).collect(),
			_ => vec![],
		};
		Ok(Some(FoundUser { user, accounts }))
	}

	pub async fn find_user_by_id(&self, scope: &Scope, user_id: &str) -> Result<Option<Record>> {
		if user_id.is_empty() {
			return Ok(None);
		}
		scope.adapter().find_one("user", &[Where::eq("id", user_id)], None).await
	}

	pub async fn update_user(&self, scope: &Scope, user_id: &str, mut data: Record) -> Result<Option<Record>> {
		lowercase_email(&mut data);
		let user = self.0.update_with_hooks(scope, data, vec![Where::eq("id", user_id)], "user", None).await?;
		self.queue_refresh(scope, user.clone()).await?;
		Ok(user)
	}

	pub async fn update_user_by_email(&self, scope: &Scope, email: &str, mut data: Record) -> Result<Option<Record>> {
		lowercase_email(&mut data);
		let user = self
			.0
			.update_with_hooks(scope, data, vec![Where::eq("email", email.to_lowercase())], "user", None)
			.await?;
		self.queue_refresh(scope, user.clone()).await?;
		Ok(user)
	}

	async fn queue_refresh(&self, scope: &Scope, user: Option<Record>) -> Result<()> {
		let this = self.clone();
		scope
			.after_commit(move || {
				boxed(async move {
					if let Some(u) = user
						&& let Err(e) = this.refresh_user_sessions(&u).await
					{
						this.0.logger.error_with("Failed to refresh committed user sessions in secondary storage", e);
					}
					Ok(())
				})
			})
			.await
	}

	pub async fn update_password(&self, scope: &Scope, user_id: &str, password: &str) -> Result<()> {
		let mut data = Record::new();
		data.insert("password".into(), json!(password));
		self.0
			.update_many_with_hooks(
				scope,
				data,
				vec![
					Where::eq("userId", user_id),
					Where::eq("providerId", "credential"),
					Where::eq("accountId", user_id),
				],
				"account",
			)
			.await?;
		Ok(())
	}

	pub async fn find_accounts(&self, scope: &Scope, user_id: &str) -> Result<Vec<Record>> {
		scope
			.adapter()
			.find_many(FindMany { model: "account".into(), r#where: vec![Where::eq("userId", user_id)], ..Default::default() })
			.await
	}

	pub async fn find_credential_account(&self, scope: &Scope, user_id: &str) -> Result<Option<Record>> {
		scope
			.adapter()
			.find_one(
				"account",
				&[
					Where::eq("userId", user_id),
					Where::eq("providerId", "credential"),
					Where::eq("accountId", user_id),
				],
				None,
			)
			.await
	}

	fn duplicate_accounts(provider_id: &str) -> Error {
		Error::config(format!(
			"Multiple accounts match the same accountId for provider {}. Resolve duplicate account identities before continuing.",
			json!(provider_id)
		))
	}

	pub async fn find_account_by_key(&self, scope: &Scope, provider_id: &str, account_id: &str) -> Result<Option<Record>> {
		let rows = scope
			.adapter()
			.find_many(FindMany {
				model: "account".into(),
				limit: Some(2),
				r#where: vec![Where::eq("providerId", provider_id), Where::eq("accountId", account_id)],
				..Default::default()
			})
			.await?;
		if rows.len() > 1 {
			return Err(Self::duplicate_accounts(provider_id));
		}
		Ok(first(rows))
	}

	pub async fn find_account_owner_by_key(
		&self,
		scope: &Scope,
		provider_id: &str,
		account_id: &str,
	) -> Result<Option<AccountOwner>> {
		let mut join = super::Join::new();
		join.insert("user".into(), json!(true));
		let rows = scope
			.adapter()
			.find_many(FindMany {
				model: "account".into(),
				limit: Some(2),
				r#where: vec![Where::eq("providerId", provider_id), Where::eq("accountId", account_id)],
				join: Some(join),
				..Default::default()
			})
			.await?;
		if rows.len() > 1 {
			return Err(Self::duplicate_accounts(provider_id));
		}
		let Some(mut account) = first(rows) else { return Ok(None) };
		Ok(Some(match crate::db::take(&mut account, "user") {
			Some(Value::Object(user)) => AccountOwner::Owned { user, account },
			_ => AccountOwner::Orphaned { account },
		}))
	}

	pub async fn find_account_by_user_id(&self, scope: &Scope, user_id: &str) -> Result<Vec<Record>> {
		self.find_accounts(scope, user_id).await
	}

	pub async fn update_account(&self, scope: &Scope, id: &str, data: Record) -> Result<Option<Record>> {
		self.0.update_with_hooks(scope, data, vec![Where::eq("id", id)], "account", None).await
	}

	pub async fn delete_accounts(&self, scope: &Scope, user_id: &str) -> Result<()> {
		self.0.delete_many_with_hooks(scope, vec![Where::eq("userId", user_id)], "account", None).await?;
		Ok(())
	}

	pub async fn delete_account(&self, scope: &Scope, id: &str) -> Result<()> {
		self.0.delete_with_hooks(scope, vec![Where::eq("id", id)], "account", None).await?;
		Ok(())
	}

	// ---- sessions ----------------------------------------------------------

	/// Creates a session for `user_id`. `dont_remember` shortens it to a
	/// day. `override_fields` are merged under the computed fields, or over
	/// them with `override_all`. `defer_secondary` delays the secondary
	/// storage mirror until the transaction commits.
	pub async fn create_session(
		&self,
		scope: &Scope,
		user_id: &str,
		dont_remember: bool,
		override_fields: Option<Record>,
		override_all: bool,
		defer_secondary: bool,
	) -> Result<Option<Record>> {
		let headers = scope.headers().cloned();
		let store_in_db = self.store_session_in_db();
		let defer_mirror = defer_secondary && self.database_session_fallback();
		let mut rest = override_fields.unwrap_or_default();
		crate::db::take(&mut rest, "id");

		let mut data = Record::new();
		if self.0.secondary.is_some() && !store_in_db {
			let id = self.0.ids.generate("session", None).await?.unwrap_or_else(|| generate_id(32));
			data.insert("id".into(), json!(id));
		}
		let ip = headers.as_ref().and_then(|h| crate::ip::get_ip(h, &self.0.options)).unwrap_or_default();
		data.insert("ipAddress".into(), json!(ip));
		let ua = headers
			.as_ref()
			.and_then(|h| h.get("user-agent"))
			.and_then(|v| v.to_str().ok())
			.unwrap_or_default();
		data.insert("userAgent".into(), json!(ua));
		data.extend(rest.clone());
		let expires_in = if dont_remember { 60 * 60 * 24 } else { self.session_expiration() };
		let expires_ms = runtime::now_ms() + expires_in * 1000;
		data.insert("expiresAt".into(), json!(time::iso(runtime::from_ms(expires_ms))));
		data.insert("userId".into(), json!(user_id));
		let token = generate_id(32);
		data.insert("token".into(), json!(token));
		let created_at = time::now_iso();
		data.insert("createdAt".into(), json!(created_at));
		data.insert("updatedAt".into(), json!(created_at));
		data.extend(self.0.schema.session_defaults().await?);
		if override_all {
			data.extend(rest);
		}
		// Secondary storage mirrors the session as written, overrides included.
		let expires_ms = date_ms(&data, "expiresAt").unwrap_or(expires_ms);

		let custom = if self.0.secondary.is_some() {
			let this = self.clone();
			let scope2 = scope.clone();
			let user_id = user_id.to_string();
			Some(Custom {
				run: Box::new(move |session: Record| {
					boxed(async move {
						if !defer_mirror {
							this.mirror_session(&scope2, &user_id, &token, expires_ms, &created_at, session.clone()).await?;
							return Ok(Some(Value::Object(session)));
						}
						let this2 = this.clone();
						let scope3 = scope2.committed();
						let s2 = session.clone();
						scope2
							.after_commit(move || {
								boxed(async move {
									if let Err(e) =
										this2.mirror_session(&scope3, &user_id, &token, expires_ms, &created_at, s2).await
									{
										this2.0.logger.error_with("Failed to mirror committed session to secondary storage", e);
									}
									Ok(())
								})
							})
							.await?;
						Ok(Some(Value::Object(session)))
					})
				}),
				execute_main: store_in_db,
			})
		} else {
			None
		};
		self.0.create_with_hooks(scope, data, "session", custom).await
	}

	async fn mirror_session(
		&self,
		scope: &Scope,
		user_id: &str,
		token: &str,
		expires_ms: i64,
		created_at: &str,
		session: Record,
	) -> Result<()> {
		let Some(store) = &self.0.secondary else { return Ok(()) };
		let now = runtime::now_ms();
		let mut list: Vec<ActiveSession> = self
			.active_sessions(user_id)
			.await?
			.into_iter()
			.filter(|s| s.expires_at > now && s.token != token)
			.collect();
		list.push(ActiveSession { token: token.into(), expires_at: expires_ms });
		self.set_active_sessions(user_id, list, now).await?;
		let user = scope.adapter().find_one("user", &[Where::eq("id", user_id)], None).await?;
		let ttl = ttl_seconds(expires_ms, now);
		if ttl > 0 {
			let mut session = session;
			session.insert("createdAt".into(), json!(created_at));
			store.set(token, &json!({ "session": session, "user": user }).to_string(), Some(ttl)).await?;
		}
		Ok(())
	}

	pub async fn find_session(&self, scope: &Scope, token: &str) -> Result<Option<SessionWithUser>> {
		let opts = &self.0.options.session;
		if let Some(store) = &self.0.secondary {
			let cached = store.get(token).await?;
			if cached.is_none() && (!opts.store_session_in_database || opts.preserve_session_in_database) {
				return Ok(None);
			}
			if let Some(cached) = cached {
				let Some(parsed) = parse_json::<Value>(&cached) else { return Ok(None) };
				let (Some(Value::Object(mut session)), Some(Value::Object(mut user))) =
					(parsed.get("session").cloned(), parsed.get("user").cloned())
				else {
					return Ok(None);
				};
				if self.is_revoked(&session, &mut HashMap::new()).await? {
					return Ok(None);
				}
				hydrate_dates(&mut session, &["expiresAt", "createdAt", "updatedAt"]);
				hydrate_dates(&mut user, &["createdAt", "updatedAt"]);
				return Ok(Some(SessionWithUser {
					session: self.parse_session_output(&session),
					user: self.parse_user_output(&user),
				}));
			}
		}
		let mut join = super::Join::new();
		join.insert("user".into(), json!(true));
		let found = scope.adapter().find_one("session", &[Where::eq("token", token)], Some(&join)).await?;
		let Some(mut session) = found else { return Ok(None) };
		let Some(Value::Object(user)) = crate::db::take(&mut session, "user") else { return Ok(None) };
		Ok(Some(SessionWithUser {
			session: self.parse_session_output(&session),
			user: self.parse_user_output(&user),
		}))
	}

	pub async fn find_sessions(&self, scope: &Scope, tokens: &[String], only_active: bool) -> Result<Vec<SessionWithUser>> {
		let mut unique: Vec<String> = vec![];
		for t in tokens {
			if !unique.contains(t) {
				unique.push(t.clone());
			}
		}
		let mut by_token: HashMap<String, SessionWithUser> = HashMap::new();
		let mut missing = vec![];
		let mut revoked_cache = HashMap::new();
		if let Some(store) = &self.0.secondary {
			for token in &unique {
				match store.get(token).await? {
					Some(raw) => {
						let Some(parsed) = parse_json::<Value>(&raw) else { continue };
						let (Some(Value::Object(mut session)), Some(Value::Object(mut user))) =
							(parsed.get("session").cloned(), parsed.get("user").cloned())
						else {
							continue;
						};
						if self.is_revoked(&session, &mut revoked_cache).await? {
							continue;
						}
						if only_active && date_ms(&session, "expiresAt").is_none_or(|e| e <= runtime::now_ms()) {
							continue;
						}
						hydrate_dates(&mut session, &["expiresAt"]);
						hydrate_dates(&mut user, &["createdAt", "updatedAt"]);
						by_token.insert(token.clone(), SessionWithUser { session, user });
					}
					None => missing.push(token.clone()),
				}
			}
		}
		let db_tokens = if self.0.secondary.is_some() { missing } else { unique.clone() };
		if !db_tokens.is_empty() && (self.0.secondary.is_none() || self.database_session_fallback()) {
			let mut r#where = vec![Where::op("token", Operator::In, json!(db_tokens))];
			if only_active {
				r#where.push(Where::op("expiresAt", Operator::Gt, time::now_iso()));
			}
			let mut join = super::Join::new();
			join.insert("user".into(), json!(true));
			let rows = scope
				.adapter()
				.find_many(FindMany {
					model: "session".into(),
					limit: Some(db_tokens.len() as i64),
					r#where,
					join: Some(join),
					..Default::default()
				})
				.await?;
			for mut session in rows {
				if let Some(Value::Object(user)) = crate::db::take(&mut session, "user") {
					let token = str_field(&session, "token").unwrap_or_default().to_string();
					by_token.insert(token, SessionWithUser { session, user });
				}
			}
		}
		Ok(unique.into_iter().filter_map(|t| by_token.remove(&t)).collect())
	}

	pub async fn list_sessions(&self, scope: &Scope, user_id: &str, only_active: bool) -> Result<Vec<Record>> {
		if self.database_session_fallback() {
			let rows = scope
				.adapter()
				.find_many(FindMany {
					model: "session".into(),
					r#where: vec![Where::eq("userId", user_id), Where::op("expiresAt", Operator::Gt, time::now_iso())],
					..Default::default()
				})
				.await?;
			return Ok(rows.iter().map(|s| self.parse_session_output(s)).collect());
		}
		if let Some(store) = &self.0.secondary {
			let now = runtime::now_ms();
			let mut seen = HashSet::new();
			let mut out = vec![];
			let mut cache = HashMap::new();
			for s in self.active_sessions(user_id).await? {
				if s.expires_at <= now || !seen.insert(s.token.clone()) {
					continue;
				}
				let Some(raw) = store.get(&s.token).await? else { continue };
				let Some(parsed) = parse_json::<Value>(&raw) else { continue };
				let Some(Value::Object(mut session)) = parsed.get("session").cloned() else { continue };
				if self.is_revoked(&session, &mut cache).await? {
					continue;
				}
				hydrate_dates(&mut session, &["expiresAt"]);
				out.push(self.parse_session_output(&session));
			}
			return Ok(out);
		}
		let mut r#where = vec![Where::eq("userId", user_id)];
		if only_active {
			r#where.push(Where::op("expiresAt", Operator::Gt, time::now_iso()));
		}
		scope.adapter().find_many(FindMany { model: "session".into(), r#where, ..Default::default() }).await
	}

	pub async fn update_session(&self, scope: &Scope, token: &str, data: Record) -> Result<Option<Record>> {
		let custom = if let Some(store) = self.0.secondary.clone() {
			let this = self.clone();
			let token = token.to_string();
			Some(Custom {
				run: Box::new(move |data: Record| {
					boxed(async move {
						let Some(current) = store.get(&token).await? else { return Ok(None) };
						let Some(parsed) = parse_json::<Value>(&current) else { return Ok(None) };
						let Some(Value::Object(prev)) = parsed.get("session").cloned() else { return Ok(None) };
						let mut merged = prev.clone();
						merged.extend(data.clone());
						let pick = |k: &str| {
							data.get(k).and_then(time::normalize).or_else(|| prev.get(k).and_then(time::normalize))
						};
						if let Some(v) = pick("expiresAt") {
							merged.insert("expiresAt".into(), json!(v));
						}
						if let Some(v) = prev.get("createdAt").and_then(time::normalize) {
							merged.insert("createdAt".into(), json!(v));
						}
						if let Some(v) = pick("updatedAt") {
							merged.insert("updatedAt".into(), json!(v));
						}
						let updated = this.parse_session_output(&merged);
						let now = runtime::now_ms();
						let expires = date_ms(&updated, "expiresAt").unwrap_or(0);
						let ttl = ttl_seconds(expires, now);
						if ttl > 0 {
							store
								.set(&token, &json!({ "session": updated, "user": parsed["user"] }).to_string(), Some(ttl))
								.await?;
							let user_id = str_field(&updated, "userId").unwrap_or_default().to_string();
							let mut list: Vec<ActiveSession> = this
								.active_sessions(&user_id)
								.await?
								.into_iter()
								.filter(|s| s.token != token && s.expires_at > now)
								.collect();
							list.push(ActiveSession { token: token.clone(), expires_at: expires });
							this.set_active_sessions(&user_id, list, now).await?;
						}
						Ok(Some(Value::Object(updated)))
					})
				}),
				execute_main: self.store_session_in_db(),
			})
		} else {
			None
		};
		self.0.update_with_hooks(scope, data, vec![Where::eq("token", token)], "session", custom).await
	}

	pub async fn delete_session(&self, scope: &Scope, token: &str) -> Result<()> {
		if let Some(store) = &self.0.secondary {
			if let Some(raw) = store.get(token).await? {
				let session = parse_json::<Value>(&raw).and_then(|v| v.get("session").cloned());
				let Some(session) = session.filter(|s| s.is_object()) else {
					self.0.logger.error("Session not found in secondary storage");
					return Ok(());
				};
				let user_id = session.get("userId").and_then(Value::as_str).unwrap_or_default().to_string();
				if store.get(&format!("active-sessions-{user_id}")).await?.is_some() {
					let now = runtime::now_ms();
					let list = self
						.active_sessions(&user_id)
						.await?
						.into_iter()
						.filter(|s| s.expires_at > now && s.token != token)
						.collect();
					self.set_active_sessions(&user_id, list, now).await?;
				} else {
					self.0.logger.error("Active sessions list not found in secondary storage");
				}
			}
			store.delete(token).await?;
			if !self.store_session_in_db() {
				return Ok(());
			}
			if self.0.options.session.preserve_session_in_database {
				return self.end_preserved_sessions(scope, vec![Where::eq("token", token)], None).await;
			}
		}
		self.0.delete_with_hooks(scope, vec![Where::eq("token", token)], "session", None).await?;
		Ok(())
	}

	pub async fn delete_user_sessions(&self, scope: &Scope, user_id: &str) -> Result<()> {
		let refs = self.active_sessions(user_id).await?;
		if self.0.secondary.is_none() {
			self.0.delete_many_with_hooks(scope, vec![Where::eq("userId", user_id)], "session", None).await?;
			return Ok(());
		}
		if !self.store_session_in_db() {
			return self.queue_cached_user_session_deletion(scope, user_id, Some(refs)).await;
		}
		if self.0.options.session.preserve_session_in_database {
			// Revoke the cached copies as soon as the rows end, before
			// `delete.after` hooks run, so sessions those hooks create stay.
			let (this, scope2, uid) = (self.clone(), scope.clone(), user_id.to_string());
			let revoke: AfterEnd = Box::new(move || {
				boxed(async move {
					let mut all = refs;
					all.extend(this.active_sessions(&uid).await?);
					this.queue_cached_user_session_deletion(&scope2, &uid, Some(all)).await
				})
			});
			return self.end_preserved_sessions(scope, vec![Where::eq("userId", user_id)], Some(revoke)).await;
		}
		let this = self.clone();
		let scope2 = scope.clone();
		let uid = user_id.to_string();
		self.0
			.delete_many_with_hooks(
				scope,
				vec![Where::eq("userId", user_id)],
				"session",
				Some(Custom {
					run: Box::new(move |r#where: Vec<Where>| {
						boxed(async move {
							let deleted = scope2.adapter().delete_many("session", &r#where).await?;
							let mut all = refs;
							all.extend(this.active_sessions(&uid).await?);
							this.queue_cached_user_session_deletion(&scope2, &uid, Some(all)).await?;
							Ok(Some(json!(deleted)))
						})
					}),
					execute_main: false,
				}),
			)
			.await?;
		Ok(())
	}

	pub async fn delete_sessions(&self, scope: &Scope, tokens: &[String]) -> Result<()> {
		if let Some(store) = &self.0.secondary {
			for t in tokens {
				store.delete(t).await?;
			}
			if !self.store_session_in_db() {
				return Ok(());
			}
			if self.0.options.session.preserve_session_in_database {
				return self.end_preserved_sessions(scope, vec![Where::op("token", Operator::In, json!(tokens))], None).await;
			}
		}
		self.0
			.delete_many_with_hooks(scope, vec![Where::op("token", Operator::In, json!(tokens))], "session", None)
			.await?;
		Ok(())
	}

	// ---- verification values -----------------------------------------------

	/// The identifier as stored, and whether it is transformed (hashed).
	async fn stored_identifier(&self, identifier: &str) -> Result<(bool, String)> {
		let option = storage_option(identifier, self.0.options.verification.store_identifier.as_ref());
		let transformed = match option {
			None => false,
			Some(StoreIdentifier::Mode(m)) => m != "plain",
			Some(_) => true,
		};
		Ok((transformed, process_identifier(identifier, option).await?))
	}

	/// `reserveVerificationValue`: claims `identifier` once, keyed by an id
	/// derived from it. `true` for the first caller, `false` when the claim
	/// exists.
	pub async fn reserve_verification_value(&self, scope: &Scope, identifier: &str, value: &str, expires_at: &str) -> Result<bool> {
		let digest = crate::crypto::sha256(format!("reserve:{identifier}").as_bytes());
		let id = self.0.ids.deterministic(&digest, &self.0.logger);
		let (_, stored) = self.stored_identifier(identifier).await?;
		if self.0.secondary.is_some() && !self.0.options.verification.store_in_database {
			return Err(Error::config(
				"reserveVerificationValue requires database-backed verification storage. Set verification.storeInDatabase to true for flows that reserve verification values.",
			));
		}
		let mut row = Record::new();
		row.insert("id".into(), json!(id));
		row.insert("identifier".into(), json!(stored));
		row.insert("value".into(), json!(value));
		row.insert("expiresAt".into(), json!(expires_at));
		row.insert("createdAt".into(), json!(time::now_iso()));
		row.insert("updatedAt".into(), json!(time::now_iso()));
		if let Err(e) = scope.adapter().create("verification", row.clone(), true).await {
			// A failed insert is a lost race only if the claim exists.
			let existing = scope.adapter().find_one("verification", &[Where::eq("id", id)], None).await?;
			return if existing.is_some() { Ok(false) } else { Err(e) };
		}
		if let Some(store) = &self.0.secondary {
			let ttl = ttl_seconds(time::to_ms(&json!(expires_at)).unwrap_or(0), runtime::now_ms());
			if ttl > 0 {
				row.remove("createdAt");
				row.remove("updatedAt");
				store.set(&format!("verification:{stored}"), &Value::Object(row).to_string(), Some(ttl)).await?;
			}
		}
		Ok(true)
	}

	pub async fn create_verification_value(&self, scope: &Scope, data: Record) -> Result<Option<Record>> {
		let identifier = str_field(&data, "identifier").unwrap_or_default().to_string();
		let (_, stored) = self.stored_identifier(&identifier).await?;
		let mut rec = Record::new();
		rec.insert("createdAt".into(), json!(time::now_iso()));
		rec.insert("updatedAt".into(), json!(time::now_iso()));
		rec.extend(data);
		rec.insert("identifier".into(), json!(stored));
		let custom = self.0.secondary.clone().map(|store| {
			let key = format!("verification:{stored}");
			Custom {
				run: Box::new(move |v: Record| {
					boxed(async move {
						let ttl = ttl_seconds(date_ms(&v, "expiresAt").unwrap_or(0), runtime::now_ms());
						if ttl > 0 {
							store.set(&key, &Value::Object(v.clone()).to_string(), Some(ttl)).await?;
						}
						Ok(Some(Value::Object(v)))
					})
				}),
				execute_main: self.0.options.verification.store_in_database,
			}
		});
		self.0.create_with_hooks(scope, rec, "verification", custom).await
	}

	pub async fn find_verification_value(&self, scope: &Scope, identifier: &str) -> Result<Option<Record>> {
		let (hashed, stored) = self.stored_identifier(identifier).await?;
		if let Some(store) = &self.0.secondary {
			if let Some(v) = store.get(&format!("verification:{stored}")).await?.and_then(|s| parse_json::<Record>(&s)) {
				return Ok(Some(v));
			}
			if hashed
				&& let Some(v) =
					store.get(&format!("verification:{identifier}")).await?.and_then(|s| parse_json::<Record>(&s))
			{
				return Ok(Some(v));
			}
			if !self.0.options.verification.store_in_database {
				return Ok(None);
			}
		}
		let find = |id: String| {
			let adapter = scope.adapter().clone();
			async move {
				adapter
					.find_many(FindMany {
						model: "verification".into(),
						r#where: vec![Where::eq("identifier", id)],
						sort_by: Some(SortBy { field: "createdAt".into(), direction: Direction::Desc }),
						limit: Some(1),
						..Default::default()
					})
					.await
			}
		};
		let mut rows = find(stored).await?;
		if rows.is_empty() && hashed {
			rows = find(identifier.to_string()).await?;
		}
		let found = first(rows);
		let now = runtime::now_ms();
		if self.0.options.verification.disable_cleanup {
			return Ok(found);
		}
		if now >= self.0.next_cleanup_at.load(Ordering::SeqCst) {
			self.0.next_cleanup_at.store(now + VERIFICATION_CLEANUP_INTERVAL_MS, Ordering::SeqCst);
			self.0
				.delete_many_with_hooks(
					scope,
					vec![Where::op("expiresAt", Operator::Lt, time::iso(runtime::from_ms(now)))],
					"verification",
					None,
				)
				.await?;
		} else if let Some(f) = &found
			&& date_ms(f, "expiresAt").is_some_and(|e| e < now)
		{
			self.0
				.delete_many_with_hooks(
					scope,
					vec![
						Where::eq("identifier", f["identifier"].clone()),
						Where::op("expiresAt", Operator::Lt, time::iso(runtime::from_ms(now))),
					],
					"verification",
					None,
				)
				.await?;
		}
		Ok(found)
	}

	pub async fn delete_verification_by_identifier(&self, scope: &Scope, identifier: &str) -> Result<()> {
		let (_, stored) = self.stored_identifier(identifier).await?;
		if let Some(store) = &self.0.secondary {
			store.delete(&format!("verification:{stored}")).await?;
		}
		if self.0.secondary.is_none() || self.0.options.verification.store_in_database {
			self.0.delete_with_hooks(scope, vec![Where::eq("identifier", stored)], "verification", None).await?;
		}
		Ok(())
	}

	/// Atomically reads and deletes the newest verification value for
	/// `identifier`. Expired values come back as `None`.
	pub async fn consume_verification_value(&self, scope: &Scope, identifier: &str) -> Result<Option<Record>> {
		let (hashed, stored) = self.stored_identifier(identifier).await?;
		let mut candidates = vec![stored.clone()];
		if hashed {
			candidates.push(identifier.to_string());
		}
		let mut consumed: Option<Record> = None;
		match &self.0.secondary {
			Some(store) if !self.0.options.verification.store_in_database => {
				for c in &candidates {
					let Some(raw) = store.get_and_delete(&format!("verification:{c}")).await? else { continue };
					let Some(mut v) = parse_json::<Record>(&raw) else { continue };
					let Some(exp) = date_ms(&v, "expiresAt") else { continue };
					v.insert("expiresAt".into(), json!(time::iso(runtime::from_ms(exp))));
					for other in candidates.iter().filter(|o| *o != c) {
						store.delete(&format!("verification:{other}")).await?;
					}
					consumed = Some(v);
					break;
				}
			}
			_ => {
				for c in &candidates {
					consumed = self.consume_by_identifier(scope, c).await?;
					if consumed.is_some() {
						break;
					}
				}
				if consumed.is_some()
					&& let Some(store) = &self.0.secondary
				{
					for c in &candidates {
						store.delete(&format!("verification:{c}")).await?;
					}
				}
			}
		}
		Ok(consumed.filter(|v| date_ms(v, "expiresAt").is_some_and(|e| e >= runtime::now_ms())))
	}

	async fn consume_by_identifier(&self, scope: &Scope, id: &str) -> Result<Option<Record>> {
		// On Workers a lock held by a finished request is never released, so
		// consumes race at the database instead.
		let lock = (!crate::env::is_workerd()).then(|| {
			let mut locks = self.0.consume_locks.lock().unwrap();
			locks.entry(format!("verification:{id}")).or_default().clone()
		});
		let _guard = match &lock {
			Some(l) => Some(l.lock().await),
			None => None,
		};
		let this = self.clone();
		let id = id.to_string();
		scope
			.transaction(move |scope| async move {
				let where_id = vec![Where::eq("identifier", id.clone())];
				let rows = scope
					.adapter()
					.find_many(FindMany {
						model: "verification".into(),
						r#where: where_id.clone(),
						sort_by: Some(SortBy { field: "createdAt".into(), direction: Direction::Desc }),
						limit: Some(1),
						..Default::default()
					})
					.await?;
				let Some(latest) = first(rows) else { return Ok(None) };
				let latest_id = latest["id"].clone();
				let adapter = scope.adapter().clone();
				let mut older = where_id;
				older.push(Where::op("id", Operator::Ne, latest_id.clone()));
				older.push(Where::op("createdAt", Operator::Lte, latest["createdAt"].clone()));
				let target = vec![Where::eq("id", latest_id.clone())];
				let consume = async move {
					adapter.delete_many("verification", &older).await?;
					adapter.consume_one("verification", &[Where::eq("id", latest_id)]).await
				};
				this.0.consume_one_with_hooks(&scope, "verification", target, Some(latest), consume).await
			})
			.await
	}

	pub async fn update_verification_by_identifier(&self, scope: &Scope, identifier: &str, data: Record) -> Result<Option<Record>> {
		let (_, stored) = self.stored_identifier(identifier).await?;
		if let Some(store) = &self.0.secondary
			&& let Some(mut parsed) =
				store.get(&format!("verification:{stored}")).await?.and_then(|s| parse_json::<Record>(&s))
		{
			parsed.extend(data.clone());
			let ttl = ttl_seconds(date_ms(&parsed, "expiresAt").unwrap_or(0), runtime::now_ms());
			if ttl > 0 {
				store.set(&format!("verification:{stored}"), &Value::Object(parsed.clone()).to_string(), Some(ttl)).await?;
			}
			if !self.0.options.verification.store_in_database {
				return Ok(Some(parsed));
			}
		}
		if self.0.secondary.is_none() || self.0.options.verification.store_in_database {
			return self.0.update_with_hooks(scope, data, vec![Where::eq("identifier", stored)], "verification", None).await;
		}
		Ok(Some(data))
	}
}

fn lowercase_email(data: &mut Record) {
	let lower = match data.get("email") {
		Some(v @ Value::String(e)) if truthy(v) => e.to_lowercase(),
		_ => return,
	};
	data.insert("email".into(), Value::String(lower));
}

/// `getStorageOption`: the storage mode that applies to `identifier`.
fn storage_option<'a>(identifier: &str, config: Option<&'a StoreIdentifier>) -> Option<&'a StoreIdentifier> {
	match config? {
		StoreIdentifier::PerPrefix { default, overrides } => Some(
			overrides
				.iter()
				.find(|(prefix, _)| identifier.starts_with(prefix.as_str()))
				.map(|(_, o)| o)
				.unwrap_or(default),
		),
		other => Some(other),
	}
}

/// `processIdentifier`: the identifier as stored.
async fn process_identifier(identifier: &str, option: Option<&StoreIdentifier>) -> Result<String> {
	match option {
		Some(StoreIdentifier::Mode(m)) if m == "hashed" => {
			let digest = Sha256::digest(identifier.as_bytes());
			Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest))
		}
		Some(StoreIdentifier::Hash { hash }) => match hash.call(vec![json!(identifier)]).await? {
			Value::String(s) => Ok(s),
			other => Ok(other.to_string()),
		},
		_ => Ok(identifier.to_string()),
	}
}
