//! The hooks as the server calls them: rows as JSON records, requests and
//! endpoint contexts as the views a JavaScript hook receives.
//!
//! Two implementations: [`CallbackHooks`], the functions in the options
//! (what a JavaScript host supplies), and the adapter of a typed
//! [`Auth`](super::Auth) impl.

use std::sync::Arc;

use serde_json::Value;

use super::Auth;
use crate::callback::Callback;
use crate::db::{Record, Scope};
use crate::error::Result;
use crate::options::{DatabaseHooks, HookPair, Options};
use crate::runtime::{BoxFuture, MaybeSend, MaybeSync, boxed};

/// A core model with database hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
	User,
	Session,
	Account,
	Verification,
}

impl Model {
	/// The model behind a schema key; `None` for models without hooks.
	pub fn parse(model: &str) -> Option<Model> {
		Some(match model {
			"user" => Model::User,
			"session" => Model::Session,
			"account" => Model::Account,
			"verification" => Model::Verification,
			_ => return None,
		})
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
	Create,
	Update,
	Delete,
}

/// User lifecycle events outside the database hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserEvent {
	/// `emailVerification.beforeEmailVerification(user, request)`.
	BeforeEmailVerification,
	/// `emailVerification.afterEmailVerification(user, request)`.
	AfterEmailVerification,
	/// `emailAndPassword.onPasswordReset({ user }, request)`.
	PasswordReset,
	/// `emailAndPassword.onExistingUserSignUp({ user }, request)`.
	ExistingUserSignUp,
	/// `user.deleteUser.beforeDelete(user, request)`.
	BeforeDelete,
	/// `user.deleteUser.afterDelete(user, request)`.
	AfterDelete,
}

/// A point where the server calls a hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookPoint {
	Before(Model, Op),
	After(Model, Op),
	Event(UserEvent),
	ValidateUserInfo,
}

/// What a `before` hook decided.
#[derive(Debug, Clone, PartialEq)]
pub enum Write {
	Continue,
	Cancel,
	/// Merge these fields into the write.
	Change(Record),
}

/// The server's view of hooks. Methods are only called at points
/// [`handles`](RawHooks::handles) accepts, as upstream calls a hook only
/// when one is configured; work done only for a hook (the row a delete hook
/// is shown, for one) is skipped when none handles it.
pub trait RawHooks: MaybeSend + MaybeSync {
	fn handles(&self, point: HookPoint) -> bool;
	/// `data` is the row to write, or for a delete the row being deleted;
	/// `scope` the write's: its endpoint and transaction.
	fn before_write(&self, model: Model, op: Op, data: Record, scope: &Scope) -> BoxFuture<'static, Result<Write>>;
	/// `value` is the written row (or, for `updateMany`, the count); `scope`
	/// the endpoint's, once its transaction committed.
	fn after_write(&self, model: Model, op: Op, value: Value, scope: &Scope) -> BoxFuture<'static, Result<()>>;
	/// `arg` and `request` as the JavaScript callback receives them.
	fn user_event(&self, event: UserEvent, arg: Value, request: Value) -> BoxFuture<'static, Result<()>>;
	/// `user.validateUserInfo`: `{ error, errorDescription }` refuses.
	fn validate_user_info(&self, user: Value, source: Value, scope: &Scope) -> BoxFuture<'static, Result<Value>>;
}

/// The hook functions in the options: a JavaScript host's callbacks, or a
/// plugin's `databaseHooks`.
#[derive(Debug, Clone, Default)]
pub struct CallbackHooks {
	database: DatabaseHooks,
	before_email_verification: Option<Callback>,
	after_email_verification: Option<Callback>,
	on_password_reset: Option<Callback>,
	on_existing_user_sign_up: Option<Callback>,
	before_delete: Option<Callback>,
	after_delete: Option<Callback>,
	validate_user_info: Option<Callback>,
}

impl CallbackHooks {
	/// The hooks configured in `options`.
	pub fn from_options(options: &Options) -> Self {
		CallbackHooks {
			database: options.database_hooks.clone(),
			before_email_verification: options.email_verification.before_email_verification.clone(),
			after_email_verification: options.email_verification.after_email_verification.clone(),
			on_password_reset: options.email_and_password.on_password_reset.clone(),
			on_existing_user_sign_up: options.email_and_password.on_existing_user_sign_up.clone(),
			before_delete: options.user.delete_user.before_delete.clone(),
			after_delete: options.user.delete_user.after_delete.clone(),
			validate_user_info: options.user.validate_user_info.clone(),
		}
	}

	/// Whether no hook function is set.
	pub fn is_empty(&self) -> bool {
		let models = [Model::User, Model::Session, Model::Account, Model::Verification];
		let ops = [Op::Create, Op::Update, Op::Delete];
		let events = [
			UserEvent::BeforeEmailVerification,
			UserEvent::AfterEmailVerification,
			UserEvent::PasswordReset,
			UserEvent::ExistingUserSignUp,
			UserEvent::BeforeDelete,
			UserEvent::AfterDelete,
		];
		let points = models
			.iter()
			.flat_map(|m| ops.iter().flat_map(move |o| [HookPoint::Before(*m, *o), HookPoint::After(*m, *o)]))
			.chain(events.map(HookPoint::Event))
			.chain([HookPoint::ValidateUserInfo]);
		!points.into_iter().any(|p| self.handles(p))
	}

	/// Only database hooks, as a plugin declares them.
	pub fn database(database: DatabaseHooks) -> Self {
		CallbackHooks { database, ..Default::default() }
	}

	fn pair(&self, model: Model, op: Op) -> &HookPair {
		let m = match model {
			Model::User => &self.database.user,
			Model::Session => &self.database.session,
			Model::Account => &self.database.account,
			Model::Verification => &self.database.verification,
		};
		match op {
			Op::Create => &m.create,
			Op::Update => &m.update,
			Op::Delete => &m.delete,
		}
	}

	fn event(&self, event: UserEvent) -> Option<&Callback> {
		match event {
			UserEvent::BeforeEmailVerification => self.before_email_verification.as_ref(),
			UserEvent::AfterEmailVerification => self.after_email_verification.as_ref(),
			UserEvent::PasswordReset => self.on_password_reset.as_ref(),
			UserEvent::ExistingUserSignUp => self.on_existing_user_sign_up.as_ref(),
			UserEvent::BeforeDelete => self.before_delete.as_ref(),
			UserEvent::AfterDelete => self.after_delete.as_ref(),
		}
	}

	fn callback(&self, point: HookPoint) -> Option<&Callback> {
		match point {
			HookPoint::Before(m, op) => self.pair(m, op).before.as_ref(),
			HookPoint::After(m, op) => self.pair(m, op).after.as_ref(),
			HookPoint::Event(e) => self.event(e),
			HookPoint::ValidateUserInfo => self.validate_user_info.as_ref(),
		}
	}

	fn call(&self, point: HookPoint, args: Vec<Value>) -> BoxFuture<'static, Result<Value>> {
		match self.callback(point) {
			Some(f) => f.call(args),
			None => boxed(async { Ok(Value::Null) }),
		}
	}
}

impl RawHooks for CallbackHooks {
	fn handles(&self, point: HookPoint) -> bool {
		self.callback(point).is_some()
	}

	fn before_write(&self, model: Model, op: Op, data: Record, scope: &Scope) -> BoxFuture<'static, Result<Write>> {
		let result = self.call(HookPoint::Before(model, op), vec![Value::Object(data), scope.endpoint()]);
		boxed(async move {
			Ok(match result.await? {
				Value::Bool(false) => Write::Cancel,
				v => match v.get("data") {
					Some(Value::Object(data)) => Write::Change(data.clone()),
					_ => Write::Continue,
				},
			})
		})
	}

	fn after_write(&self, model: Model, op: Op, value: Value, scope: &Scope) -> BoxFuture<'static, Result<()>> {
		let result = self.call(HookPoint::After(model, op), vec![value, scope.endpoint()]);
		boxed(async move { result.await.map(drop) })
	}

	fn user_event(&self, event: UserEvent, arg: Value, request: Value) -> BoxFuture<'static, Result<()>> {
		let result = self.call(HookPoint::Event(event), vec![arg, request]);
		boxed(async move { result.await.map(drop) })
	}

	fn validate_user_info(&self, user: Value, source: Value, scope: &Scope) -> BoxFuture<'static, Result<Value>> {
		self.call(HookPoint::ValidateUserInfo, vec![serde_json::json!({ "user": user, "source": source }), scope.endpoint()])
	}
}

/// A typed [`Auth`] impl as the server's hooks. It handles every point:
/// whether a method was overridden is not knowable, and the defaults
/// change nothing.
pub(crate) struct Typed<A: Auth>(pub Arc<A>);

impl<A: Auth> RawHooks for Typed<A> {
	fn handles(&self, _: HookPoint) -> bool {
		true
	}

	fn before_write(&self, model: Model, op: Op, data: Record, scope: &Scope) -> BoxFuture<'static, Result<Write>> {
		let (app, scope) = (self.0.clone(), scope.clone());
		boxed(async move { super::dispatch::before_write(&*app, model, op, data, &scope).await })
	}

	fn after_write(&self, model: Model, op: Op, value: Value, scope: &Scope) -> BoxFuture<'static, Result<()>> {
		let (app, scope) = (self.0.clone(), scope.clone());
		boxed(async move { super::dispatch::after_write(&*app, model, op, value, &scope).await })
	}

	fn user_event(&self, event: UserEvent, arg: Value, request: Value) -> BoxFuture<'static, Result<()>> {
		let app = self.0.clone();
		boxed(async move { super::dispatch::user_event(&*app, event, arg, request).await })
	}

	fn validate_user_info(&self, user: Value, source: Value, scope: &Scope) -> BoxFuture<'static, Result<Value>> {
		let (app, scope) = (self.0.clone(), scope.clone());
		boxed(async move { super::dispatch::validate_user_info(&*app, user, source, &scope).await })
	}
}
