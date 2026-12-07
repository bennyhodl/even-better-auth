//! The database scope of one operation: which adapter to use (the
//! transaction's, inside one), the hooks waiting for the transaction to
//! commit, and the endpoint that started it.
//!
//! Upstream keeps this in `AsyncLocalStorage`; here it is a value passed down
//! explicitly. It is cheap to clone.

use std::sync::{Arc, Mutex};

use serde_json::Value;

use super::Adapter;
use crate::context::AuthContext;
use crate::error::Result;
use crate::runtime::{BoxFuture, MaybeSend, boxed};

type AfterHook = Box<crate::dyn_send!(FnOnce() -> BoxFuture<'static, Result<()>>)>;

#[derive(Clone)]
pub struct Scope {
	adapter: Arc<dyn Adapter>,
	/// The adapter outside any transaction this scope entered.
	root: Arc<dyn Adapter>,
	in_transaction: bool,
	pending: Arc<Mutex<Vec<AfterHook>>>,
	endpoint: Option<Arc<Value>>,
	headers: Option<Arc<http::HeaderMap>>,
	/// The server running the endpoint, for hooks that call back into it.
	server: Option<Arc<AuthContext>>,
}

impl Scope {
	/// A scope with no endpoint and no transaction.
	pub fn new(adapter: Arc<dyn Adapter>) -> Self {
		Scope { root: adapter.clone(), adapter, in_transaction: false, pending: Default::default(), endpoint: None, headers: None, server: None }
	}

	/// This scope outside its transaction, for work that runs after commit.
	pub fn committed(&self) -> Scope {
		Scope {
			adapter: self.root.clone(),
			root: self.root.clone(),
			in_transaction: false,
			pending: Default::default(),
			endpoint: self.endpoint.clone(),
			headers: self.headers.clone(),
			server: self.server.clone(),
		}
	}

	/// Attaches the endpoint running this operation: a JSON view handed to
	/// database hooks as their `context` argument, and its request headers.
	pub fn with_endpoint(mut self, view: Value, headers: Option<http::HeaderMap>, server: Arc<AuthContext>) -> Self {
		self.endpoint = Some(Arc::new(view));
		self.headers = headers.map(Arc::new);
		self.server = Some(server);
		self
	}

	/// The server running this scope's endpoint.
	pub fn server(&self) -> Option<&Arc<AuthContext>> {
		self.server.as_ref()
	}

	/// The transaction this scope runs in, as a handle calls can join.
	pub fn current_transaction(&self) -> Option<Transaction> {
		self.in_transaction.then(|| Transaction { adapter: self.adapter.clone(), root: self.root.clone(), pending: self.pending.clone() })
	}

	pub fn adapter(&self) -> &Arc<dyn Adapter> {
		&self.adapter
	}

	/// The endpoint view, `null` outside an endpoint. Inside a transaction it
	/// names it (`$tx`), so host code a hook calls back into the server with
	/// runs in the same transaction.
	pub fn endpoint(&self) -> Value {
		let mut view = self.endpoint.as_deref().cloned().unwrap_or(Value::Null);
		if let (Some(tx), Some(ctx)) = (self.transaction_ref(), view.get_mut("$ctx")) {
			ctx["$tx"] = tx;
		}
		view
	}

	/// The adapter's reference to the transaction this scope runs in.
	pub fn transaction_ref(&self) -> Option<Value> {
		self.in_transaction.then(|| self.adapter.transaction_ref()).flatten()
	}

	pub fn has_endpoint(&self) -> bool {
		self.endpoint.is_some()
	}

	pub fn headers(&self) -> Option<&http::HeaderMap> {
		self.headers.as_deref()
	}

	/// Runs `work` in a transaction, then the hooks queued during it.
	/// Inside a transaction already, runs `work` directly.
	pub async fn transaction<'a, T, F, Fut>(&'a self, work: F) -> Result<T>
	where
		T: MaybeSend + 'a,
		F: FnOnce(Scope) -> Fut + MaybeSend + 'a,
		Fut: std::future::Future<Output = Result<T>> + MaybeSend + 'a,
	{
		if self.in_transaction {
			return work(self.clone()).await;
		}
		let pending: Arc<Mutex<Vec<AfterHook>>> = Default::default();
		let slot: Arc<Mutex<Option<T>>> = Default::default();
		let inner = Scope {
			adapter: self.adapter.clone(),
			root: self.root.clone(),
			in_transaction: true,
			pending: pending.clone(),
			endpoint: self.endpoint.clone(),
			headers: self.headers.clone(),
			server: self.server.clone(),
		};
		let out = slot.clone();
		let result = self
			.adapter
			.transaction(Box::new(move |trx| {
				boxed(async move {
					let scope = Scope { adapter: trx, ..inner };
					let value = work(scope).await?;
					*out.lock().unwrap() = Some(value);
					Ok(())
				})
			}))
			.await;
		let hooks = std::mem::take(&mut *pending.lock().unwrap());
		if let Err(e) = result {
			// Without real transactions the writes stay, so their hooks run.
			if !self.adapter.supports_transactions() {
				for hook in hooks {
					let _ = hook().await;
				}
			}
			return Err(e);
		}
		for hook in hooks {
			hook().await?;
		}
		let value = slot.lock().unwrap().take();
		Ok(value.expect("transaction work produced a value"))
	}

	/// A scope inside a transaction the caller opened: work deferred until
	/// commit collects in `tx`, for the caller to run once it commits.
	pub fn within(tx: &Transaction) -> Self {
		Scope {
			adapter: tx.adapter.clone(),
			root: tx.root.clone(),
			in_transaction: true,
			pending: tx.pending.clone(),
			endpoint: None,
			headers: None,
			server: None,
		}
	}

	/// Runs `hook` after the current transaction commits, or now outside one.
	pub async fn after_commit<F>(&self, hook: F) -> Result<()>
	where
		F: FnOnce() -> BoxFuture<'static, Result<()>> + MaybeSend + 'static,
	{
		if self.in_transaction {
			self.pending.lock().unwrap().push(Box::new(hook));
			return Ok(());
		}
		hook().await
	}
}

/// A transaction the caller opened (`runWithTransaction` around an
/// `auth.api` call upstream). The server works through its adapter and
/// leaves what must wait for the commit here; the caller runs it with
/// [`committed`](Transaction::committed) once the transaction commits, and
/// drops it on rollback.
#[derive(Clone)]
pub struct Transaction {
	adapter: Arc<dyn Adapter>,
	root: Arc<dyn Adapter>,
	pending: Arc<Mutex<Vec<AfterHook>>>,
}

impl Transaction {
	/// `adapter` is bound to the open transaction; `root` is the adapter
	/// outside it, for work after the commit.
	pub fn new(adapter: Arc<dyn Adapter>, root: Arc<dyn Adapter>) -> Self {
		Transaction { adapter, root, pending: Default::default() }
	}

	/// The adapter bound to the open transaction.
	pub fn adapter(&self) -> &Arc<dyn Adapter> {
		&self.adapter
	}

	/// Whether work waits for the commit.
	pub fn has_pending(&self) -> bool {
		!self.pending.lock().unwrap().is_empty()
	}

	/// Runs the work deferred until commit.
	pub async fn committed(&self) -> Result<()> {
		let hooks = std::mem::take(&mut *self.pending.lock().unwrap());
		for hook in hooks {
			hook().await?;
		}
		Ok(())
	}
}

impl std::fmt::Debug for Transaction {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("Transaction")
	}
}
