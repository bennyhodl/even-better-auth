//! [`Builder`]: a server from options, a database, and typed callbacks.

use std::marker::PhantomData;
use std::sync::Arc;

use crate::BetterAuth;
use crate::db::Adapter;
use crate::error::{Error, Result};
use crate::hooks::{self, Auth, CallbackHooks, Emails, HookRequest, IdRequest, PasswordHasher, SecondaryStorage};
use crate::http_client::{HttpClient, SharedHttp};
use crate::models::{FieldMap, Fields};
use crate::options::Options;
use crate::runtime::{MaybeSend, MaybeSync};

/// Where better-auth stores its tables. It is given the final options,
/// since they decide the schema (extra columns, table names).
pub trait Database {
	fn into_adapter(self, options: &Options) -> Arc<dyn Adapter>;
}

impl Database for Arc<dyn Adapter> {
	fn into_adapter(self, _: &Options) -> Arc<dyn Adapter> {
		self
	}
}

impl Database for Arc<dyn crate::db::sql::SqlExecutor> {
	fn into_adapter(self, options: &Options) -> Arc<dyn Adapter> {
		Arc::new(crate::db::sql::SqlAdapter::new(self, options))
	}
}

#[cfg(any(feature = "sqlx-sqlite", feature = "sqlx-postgres", feature = "sqlx-mysql"))]
impl<DB> Database for sqlx::Pool<DB>
where
	DB: crate::db::sql::sqlx::Driver,
	crate::db::sql::sqlx::SqlxExecutor<DB>: crate::db::sql::SqlExecutor + 'static,
{
	fn into_adapter(self, options: &Options) -> Arc<dyn Adapter> {
		let exec: Arc<dyn crate::db::sql::SqlExecutor> = Arc::new(crate::db::sql::sqlx::SqlxExecutor::new(self));
		exec.into_adapter(options)
	}
}

type MakeAdapter = Box<dyn FnOnce(&Options) -> Arc<dyn Adapter>>;

/// Configures a [`BetterAuth`] for the application `A`.
pub struct Builder<A: Auth> {
	options: Options,
	app: A,
	database: Option<MakeAdapter>,
	http: Option<SharedHttp>,
	/// The email OTP plugin's sender, from [`emails`](Self::emails).
	otp_sender: Option<crate::Callback>,
	_schema: PhantomData<fn() -> A>,
}

impl<A: Auth> Builder<A> {
	/// `app` is your [`Auth`] impl: its hooks run, its types type the
	/// models.
	pub fn new(options: Options, app: A) -> Self {
		Builder { options, app, database: None, http: None, otp_sender: None, _schema: PhantomData }
	}

	/// The database: a sqlx pool, a [`SqlExecutor`](crate::db::sql::SqlExecutor),
	/// or any [`Adapter`].
	pub fn database(mut self, database: impl Database + 'static) -> Self {
		self.database = Some(Box::new(move |options: &Options| database.into_adapter(options)));
		self
	}

	/// The HTTP client for OAuth calls. Defaults to reqwest with the
	/// `reqwest` feature, and to none (social sign-in unavailable) without.
	pub fn http(mut self, client: impl HttpClient + 'static) -> Self {
		self.http = Some(Arc::new(client));
		self
	}

	/// Sends better-auth's emails; each kind it sends turns its flow on.
	pub fn emails(mut self, emails: impl Emails<A::User>) -> Self {
		self.otp_sender = Some(hooks::install_emails(&mut self.options, emails));
		self
	}

	/// Enables a plugin: `multi_session::Options`, `email_otp::Options`, ...
	/// (`plugins: [...]` upstream).
	pub fn plugin(mut self, plugin: impl Into<crate::options::PluginOptions>) -> Self {
		self.options.plugins.push(plugin.into());
		self
	}

	/// Origins trusted for a request, computed per request (`trustedOrigins`
	/// as a function), in place of a fixed list.
	pub fn trusted_origins<F, Fut>(mut self, f: F) -> Self
	where
		F: Fn(Option<HookRequest>) -> Fut + MaybeSend + MaybeSync + 'static,
		Fut: std::future::Future<Output = Result<Vec<String>>> + MaybeSend + 'static,
	{
		self.options.trusted_origins = Some(crate::options::StringsOrFn::Fn(hooks::callback(f)));
		self
	}

	/// Providers whose accounts link to an existing user by email, computed
	/// per request (`account.accountLinking.trustedProviders` as a function).
	pub fn trusted_providers<F, Fut>(mut self, f: F) -> Self
	where
		F: Fn(Option<HookRequest>) -> Fut + MaybeSend + MaybeSync + 'static,
		Fut: std::future::Future<Output = Result<Vec<String>>> + MaybeSend + 'static,
	{
		self.options.account.account_linking.trusted_providers = Some(crate::options::StringsOrFn::Fn(hooks::callback(f)));
		self
	}

	/// Replaces the password hashing (scrypt by default).
	pub fn password_hasher(mut self, hasher: impl PasswordHasher) -> Self {
		hooks::install_password_hasher(&mut self.options, hasher);
		self
	}

	/// A key-value store for sessions and rate limits, such as Redis.
	pub fn secondary_storage(mut self, storage: impl SecondaryStorage) -> Self {
		hooks::install_secondary_storage(&mut self.options, storage);
		self
	}

	/// Generates row ids (`advanced.database.generateId`).
	pub fn generate_id(mut self, f: impl Fn(IdRequest) -> String + MaybeSend + MaybeSync + 'static) -> Self {
		hooks::install_id_generator(&mut self.options, f);
		self
	}

	/// Enables a social provider (`"github"`, `"google"`, ...).
	pub fn social_provider(mut self, id: impl Into<String>, options: crate::social::ProviderOptions) -> Self {
		self.options.social_providers.insert(id.into(), Some(crate::social::ProviderConfig::Options(Box::new(options))));
		self
	}

	/// Changes options in place, for settings without a builder method.
	pub fn configure(mut self, f: impl FnOnce(&mut Options)) -> Self {
		f(&mut self.options);
		self
	}

	pub async fn build(self) -> Result<BetterAuth<A>> {
		let mut options = self.options;
		if let Some(send) = self.otp_sender {
			for p in options.plugins.iter_mut().filter(|p| p.id == "email-otp") {
				p.set_callback(&["options", "sendVerificationOTP"], send.clone());
			}
		}
		let from_plugins =
			|model: &str| -> FieldMap { options.plugins.iter().filter_map(|p| p.schema.get(model)).flat_map(|t| t.fields.clone()).collect() };
		let (plugin_user, plugin_session) = (from_plugins("user"), from_plugins("session"));
		declare(&mut options.user.table.additional_fields, A::User::fields(), &plugin_user, "user")?;
		declare(&mut options.session.table.additional_fields, A::Session::fields(), &plugin_session, "session")?;
		if !CallbackHooks::from_options(&options).is_empty() {
			return Err(Error::config("Hook functions are set in the options; implement them on your `Auth` type instead."));
		}
		let make = self.database.ok_or_else(|| Error::config("No database: call `.database(...)` on the builder."))?;
		let adapter = make(&options);
		let hooks = Arc::new(hooks::Typed(Arc::new(self.app)));
		let ctx = crate::AuthContext::new(options, adapter, self.http.unwrap_or_else(default_http), true, hooks).await?;
		Ok(BetterAuth::from_context(ctx))
	}
}

/// Adds a model's typed extra columns to its `additionalFields`. A column
/// declared both ways is a mistake: one would silently win.
/// Adds the fields of a model type to its `additionalFields`. A field a
/// plugin declares (the organization's `activeOrganizationId`) keeps the
/// plugin's declaration; the type only reads it.
fn declare(target: &mut FieldMap, fields: FieldMap, from_plugins: &FieldMap, model: &str) -> Result<()> {
	for (name, attr) in fields {
		if let Some(declared) = from_plugins.get(&name) {
			if declared.kind != attr.kind {
				return Err(Error::config(format!(
					"The {model} field \"{name}\" is {:?} on the schema's {model} type, but a plugin declares it {:?}.",
					attr.kind, declared.kind
				)));
			}
			continue;
		}
		if target.contains_key(&name) {
			return Err(Error::config(format!(
				"The {model} field \"{name}\" is declared both in `additionalFields` and on the schema's {model} type. Declare it once."
			)));
		}
		target.insert(name, attr);
	}
	Ok(())
}

fn default_http() -> SharedHttp {
	#[cfg(feature = "reqwest")]
	{
		Arc::new(crate::http_client::ReqwestClient::new())
	}
	#[cfg(not(feature = "reqwest"))]
	{
		Arc::new(crate::http_client::NoHttp)
	}
}
