//! A typed [`Auth`] impl called with the server's JSON: decode the
//! arguments, call the method, encode its answer.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::{Auth, Before, Gate, HookContext, HookRequest, Model, Op, UserEvent, Write};
use crate::db::{Record, Scope};
use crate::error::{Error, Result};

fn decode<T: DeserializeOwned>(v: Value, what: &str) -> Result<T> {
	serde_json::from_value(v).map_err(|e| Error::internal(format!("hook argument ({what}) did not decode: {e}")))
}

/// JS `undefined` (the host's `{"$undefined": true}`) as `null`.
fn defined(v: Value) -> Value {
	if v.get("$undefined").is_some() { Value::Null } else { v }
}

fn request(request: Value) -> Result<Option<HookRequest>> {
	decode(defined(request), "request")
}

fn change<T: Serialize>(before: Before<T>) -> Result<Write> {
	Ok(match before {
		Before::Continue => Write::Continue,
		Before::Cancel => Write::Cancel,
		Before::Change(data) => match serde_json::to_value(data)? {
			Value::Object(m) => Write::Change(m),
			_ => Write::Continue,
		},
	})
}

fn gate(g: Gate) -> Write {
	match g {
		Gate::Continue => Write::Continue,
		Gate::Cancel => Write::Cancel,
	}
}

pub(super) async fn before_write<A: Auth>(app: &A, model: Model, op: Op, data: Record, scope: &Scope) -> Result<Write> {
	let ctx = HookContext::of(scope);
	let ctx = ctx.as_ref();
	let data = Value::Object(data);
	match (model, op) {
		(Model::User, Op::Create) => change(app.before_user_create(decode(data, "user")?, ctx).await?),
		(Model::User, Op::Update) => change(app.before_user_update(decode(data, "user update")?, ctx).await?),
		(Model::User, Op::Delete) => Ok(gate(app.before_user_delete(decode(data, "user")?, ctx).await?)),
		(Model::Session, Op::Create) => change(app.before_session_create(decode(data, "session")?, ctx).await?),
		(Model::Session, Op::Update) => change(app.before_session_update(decode(data, "session update")?, ctx).await?),
		(Model::Session, Op::Delete) => Ok(gate(app.before_session_delete(decode(data, "session")?, ctx).await?)),
		(Model::Account, Op::Create) => change(app.before_account_create(decode(data, "account")?, ctx).await?),
		(Model::Account, Op::Update) => change(app.before_account_update(decode(data, "account update")?, ctx).await?),
		(Model::Account, Op::Delete) => Ok(gate(app.before_account_delete(decode(data, "account")?, ctx).await?)),
		(Model::Verification, Op::Create) => change(app.before_verification_create(decode(data, "verification")?, ctx).await?),
		(Model::Verification, Op::Update) => change(app.before_verification_update(decode(data, "verification update")?, ctx).await?),
		(Model::Verification, Op::Delete) => Ok(gate(app.before_verification_delete(decode(data, "verification")?, ctx).await?)),
	}
}

pub(super) async fn after_write<A: Auth>(app: &A, model: Model, op: Op, value: Value, scope: &Scope) -> Result<()> {
	// A custom write may produce no row, and `updateMany` a count: there is
	// no model to hand over.
	if !value.is_object() {
		return Ok(());
	}
	let ctx = HookContext::of(scope);
	let ctx = ctx.as_ref();
	match (model, op) {
		(Model::User, Op::Create) => app.after_user_create(decode(value, "user")?, ctx).await,
		(Model::User, Op::Update) => app.after_user_update(decode(value, "user")?, ctx).await,
		(Model::User, Op::Delete) => app.after_user_delete(decode(value, "user")?, ctx).await,
		(Model::Session, Op::Create) => app.after_session_create(decode(value, "session")?, ctx).await,
		(Model::Session, Op::Update) => app.after_session_update(decode(value, "session")?, ctx).await,
		(Model::Session, Op::Delete) => app.after_session_delete(decode(value, "session")?, ctx).await,
		(Model::Account, Op::Create) => app.after_account_create(decode(value, "account")?, ctx).await,
		(Model::Account, Op::Update) => app.after_account_update(decode(value, "account")?, ctx).await,
		(Model::Account, Op::Delete) => app.after_account_delete(decode(value, "account")?, ctx).await,
		(Model::Verification, Op::Create) => app.after_verification_create(decode(value, "verification")?, ctx).await,
		(Model::Verification, Op::Update) => app.after_verification_update(decode(value, "verification")?, ctx).await,
		(Model::Verification, Op::Delete) => app.after_verification_delete(decode(value, "verification")?, ctx).await,
	}
}

pub(super) async fn user_event<A: Auth>(app: &A, event: UserEvent, arg: Value, req: Value) -> Result<()> {
	let req = request(req)?;
	// `{ user }` for some events, the user itself for others.
	let user = match event {
		UserEvent::PasswordReset | UserEvent::ExistingUserSignUp => arg.get("user").cloned().unwrap_or(Value::Null),
		_ => arg,
	};
	if user.is_null() {
		return Ok(());
	}
	let user = decode(user, "user")?;
	match event {
		UserEvent::BeforeEmailVerification => app.before_email_verification(user, req).await,
		UserEvent::AfterEmailVerification => app.after_email_verification(user, req).await,
		UserEvent::PasswordReset => app.on_password_reset(user, req).await,
		UserEvent::ExistingUserSignUp => app.on_existing_user_sign_up(user, req).await,
		UserEvent::BeforeDelete => app.before_delete_user(user, req).await,
		UserEvent::AfterDelete => app.after_delete_user(user, req).await,
	}
}

pub(super) async fn validate_user_info<A: Auth>(app: &A, user: Value, source: Value, scope: &Scope) -> Result<Value> {
	let ctx = HookContext::of(scope);
	let verdict = app.validate_user_info(decode(user, "user info")?, decode(source, "user info source")?, ctx.as_ref()).await?;
	Ok(serde_json::to_value(verdict)?)
}
