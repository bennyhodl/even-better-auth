//! Database hooks, `getWithHooks` upstream: `databaseHooks.<model>.<op>`
//! `before` hooks may cancel (return `false`) or amend (return `{ data }`) a
//! write; `after` hooks run once the surrounding transaction commits.

use std::sync::Arc;

use serde_json::{Value, json};

use super::internal::Inner;
use super::{FindMany, Record, Scope, Where};
use crate::error::Result;
use crate::hooks::{HookPoint, Model, Op, RawHooks, Write};
use crate::runtime::BoxFuture;

/// A replacement for (or addition to) the adapter write, the
/// `customCreateFn` / `customUpdateFn` of upstream.
pub(crate) struct Custom<I> {
	pub run: Box<crate::dyn_send!(FnOnce(I) -> BoxFuture<'static, Result<Option<Value>>>)>,
	/// Also run the adapter write.
	pub execute_main: bool,
}

impl Inner {
	/// The hooks acting at `point` of `model`, plugins' first.
	fn hooks(&self, model: &str, point: impl Fn(Model) -> HookPoint) -> Vec<(Model, Arc<dyn RawHooks>)> {
		let Some(m) = Model::parse(model) else { return vec![] };
		self.plugin_hooks.iter().chain(std::iter::once(&self.app_hooks)).filter(|h| h.handles(point(m))).map(|h| (m, h.clone())).collect()
	}

	fn befores(&self, model: &str, op: Op) -> Vec<(Model, Arc<dyn RawHooks>)> {
		self.hooks(model, |m| HookPoint::Before(m, op))
	}

	/// Runs `before` hooks. `None` means a hook cancelled the write.
	async fn run_before(&self, scope: &Scope, model: &str, op: Op, data: Record) -> Result<Option<Record>> {
		let mut actual = data.clone();
		for (m, hook) in self.befores(model, op) {
			// Update hooks see the original data, create hooks the amended one.
			let arg = match op {
				Op::Update => data.clone(),
				_ => actual.clone(),
			};
			match hook.before_write(m, op, arg, scope).await? {
				Write::Cancel => return Ok(None),
				Write::Change(extra) => actual.extend(extra),
				Write::Continue => {}
			}
		}
		Ok(Some(actual))
	}

	/// Whether a `before` delete hook cancels deleting `row`.
	async fn delete_cancelled(&self, scope: &Scope, befores: &[(Model, Arc<dyn RawHooks>)], row: &Record) -> Result<bool> {
		for (m, hook) in befores {
			if hook.before_write(*m, Op::Delete, row.clone(), scope).await? == Write::Cancel {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// Queues `after` hooks to run once the transaction commits.
	async fn queue_after(&self, scope: &Scope, model: &str, op: Op, value: Value) -> Result<()> {
		for (m, hook) in self.hooks(model, |m| HookPoint::After(m, op)) {
			let (value, committed) = (value.clone(), scope.committed());
			scope.after_commit(move || hook.after_write(m, op, value, &committed)).await?;
		}
		Ok(())
	}

	pub(crate) async fn create_with_hooks(
		&self,
		scope: &Scope,
		data: Record,
		model: &str,
		custom: Option<Custom<Record>>,
	) -> Result<Option<Record>> {
		let Some(actual) = self.run_before(scope, model, Op::Create, data).await? else {
			return Ok(None);
		};
		let mut created: Option<Record> = None;
		let execute_main = custom.as_ref().is_none_or(|c| c.execute_main);
		if execute_main {
			created = Some(scope.adapter().create(model, actual.clone(), true).await?);
		}
		if let Some(c) = custom {
			let input = created.clone().unwrap_or(actual);
			created = (c.run)(input).await?.and_then(as_record);
		}
		let value = created.clone().map(Value::Object).unwrap_or(Value::Null);
		self.queue_after(scope, model, Op::Create, value).await?;
		Ok(created)
	}

	pub(crate) async fn update_with_hooks(
		&self,
		scope: &Scope,
		data: Record,
		r#where: Vec<Where>,
		model: &str,
		custom: Option<Custom<Record>>,
	) -> Result<Option<Record>> {
		let Some(actual) = self.run_before(scope, model, Op::Update, data).await? else {
			return Ok(None);
		};
		let execute_main = custom.as_ref().is_none_or(|c| c.execute_main);
		let custom_updated = match custom {
			Some(c) => (c.run)(actual.clone()).await?.and_then(as_record),
			None => None,
		};
		let updated = if execute_main {
			scope.adapter().update(model, &r#where, actual).await?
		} else {
			custom_updated
		};
		let value = updated.clone().map(Value::Object).unwrap_or(Value::Null);
		self.queue_after(scope, model, Op::Update, value).await?;
		Ok(updated)
	}

	/// Returns the adapter's count, or `None` when a hook cancelled.
	pub(crate) async fn update_many_with_hooks(
		&self,
		scope: &Scope,
		data: Record,
		r#where: Vec<Where>,
		model: &str,
	) -> Result<Option<i64>> {
		let Some(actual) = self.run_before(scope, model, Op::Update, data).await? else {
			return Ok(None);
		};
		let updated = scope.adapter().update_many(model, &r#where, actual).await?;
		self.queue_after(scope, model, Op::Update, json!(updated)).await?;
		Ok(Some(updated))
	}

	pub(crate) async fn delete_with_hooks(
		&self,
		scope: &Scope,
		r#where: Vec<Where>,
		model: &str,
		custom: Option<Custom<Vec<Where>>>,
	) -> Result<Option<()>> {
		let entity = scope
			.adapter()
			.find_many(FindMany { model: model.into(), r#where: r#where.clone(), limit: Some(1), ..Default::default() })
			.await
			.ok()
			.and_then(|mut rows| (!rows.is_empty()).then(|| rows.remove(0)));
		if let Some(e) = &entity
			&& self.delete_cancelled(scope, &self.befores(model, Op::Delete), e).await?
		{
			return Ok(None);
		}
		let execute_main = custom.as_ref().is_none_or(|c| c.execute_main);
		if let Some(c) = custom {
			(c.run)(r#where.clone()).await?;
		}
		if execute_main && entity.is_some() {
			scope.adapter().delete(model, &r#where).await?;
		}
		if let Some(e) = entity {
			self.queue_after(scope, model, Op::Delete, Value::Object(e)).await?;
		}
		Ok(Some(()))
	}

	pub(crate) async fn delete_many_with_hooks(
		&self,
		scope: &Scope,
		r#where: Vec<Where>,
		model: &str,
		custom: Option<Custom<Vec<Where>>>,
	) -> Result<Option<i64>> {
		let entities = scope
			.adapter()
			.find_many(FindMany { model: model.into(), r#where: r#where.clone(), ..Default::default() })
			.await
			.unwrap_or_default();
		let befores = self.befores(model, Op::Delete);
		for e in &entities {
			if self.delete_cancelled(scope, &befores, e).await? {
				return Ok(None);
			}
		}
		let execute_main = custom.as_ref().is_none_or(|c| c.execute_main);
		let mut deleted = None;
		if let Some(c) = custom {
			deleted = (c.run)(r#where.clone()).await?.and_then(|v| v.as_i64());
		}
		if execute_main {
			deleted = Some(scope.adapter().delete_many(model, &r#where).await?);
		}
		for e in entities {
			self.queue_after(scope, model, Op::Delete, Value::Object(e)).await?;
		}
		Ok(Some(deleted.unwrap_or(0)))
	}

	/// Consumes one row with delete hooks around it.
	pub(crate) async fn consume_one_with_hooks(
		&self,
		scope: &Scope,
		model: &str,
		hook_where: Vec<Where>,
		snapshot: Option<Record>,
		consume: impl std::future::Future<Output = Result<Option<Record>>>,
	) -> Result<Option<Record>> {
		let befores = self.befores(model, Op::Delete);
		if !befores.is_empty() {
			let snapshot = match snapshot {
				Some(s) => Some(s),
				None => scope
					.adapter()
					.find_many(FindMany { model: model.into(), r#where: hook_where, limit: Some(1), ..Default::default() })
					.await
					.ok()
					.and_then(|mut r| (!r.is_empty()).then(|| r.remove(0))),
			};
			if let Some(s) = snapshot
				&& self.delete_cancelled(scope, &befores, &s).await?
			{
				return Ok(None);
			}
		}
		let Some(consumed) = consume.await? else { return Ok(None) };
		self.queue_after(scope, model, Op::Delete, Value::Object(consumed.clone())).await?;
		Ok(Some(consumed))
	}
}

fn as_record(v: Value) -> Option<Record> {
	match v {
		Value::Object(m) => Some(m),
		_ => None,
	}
}
