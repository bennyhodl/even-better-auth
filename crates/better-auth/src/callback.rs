//! User-supplied functions in [`Options`](crate::Options).
//!
//! better-auth options are full of callbacks (`sendVerificationEmail`,
//! `databaseHooks`, ...). A [`Callback`] takes positional JSON arguments and
//! returns JSON, matching the JS shapes, so one type serves every hook.
//!
//! Natively you build one with [`Callback::new`]. When options are
//! deserialized (the WASM build reads the JS options object), a callback
//! appears as `{"$fn": <id>}` and the host's resolver turns the id into a
//! [`Callback`]; see [`with_resolver`].

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::error::Result;
use crate::runtime::{BoxFuture, MaybeSend, MaybeSync};

type Func = crate::dyn_send_sync!(Fn(Vec<Value>) -> BoxFuture<'static, Result<Value>>);

#[derive(Clone)]
pub struct Callback(Arc<Func>);

impl Callback {
	pub fn new(f: impl Fn(Vec<Value>) -> BoxFuture<'static, Result<Value>> + MaybeSend + MaybeSync + 'static) -> Self {
		Callback(Arc::new(f))
	}

	/// Calls the function. `undefined` comes back as `Value::Null`.
	///
	/// The function itself runs now; the returned future resolves to its
	/// result. JS-backed callbacks rely on this to run synchronous user code
	/// even when the caller never awaits.
	pub fn call(&self, args: Vec<Value>) -> BoxFuture<'static, Result<Value>> {
		(self.0)(args)
	}
}

impl fmt::Debug for Callback {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("Callback")
	}
}

type Resolver = dyn Fn(u64) -> Callback;

thread_local! {
	static RESOLVER: RefCell<Option<Box<Resolver>>> = const { RefCell::new(None) };
}

/// Runs `f` (typically a `serde_json::from_value` of options) with `resolver`
/// turning `{"$fn": id}` handles into callbacks.
pub fn with_resolver<T>(resolver: impl Fn(u64) -> Callback + 'static, f: impl FnOnce() -> T) -> T {
	let previous = RESOLVER.with(|r| r.borrow_mut().replace(Box::new(resolver)));
	let out = f();
	RESOLVER.with(|r| *r.borrow_mut() = previous);
	out
}

impl<'de> Deserialize<'de> for Callback {
	fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
		let v = Value::deserialize(d)?;
		let id = v.get("$fn").and_then(Value::as_u64).ok_or_else(|| D::Error::custom("expected a function"))?;
		RESOLVER.with(|r| match r.borrow().as_ref() {
			Some(resolve) => Ok(resolve(id)),
			None => Err(D::Error::custom("no callback resolver installed")),
		})
	}
}

/// True when a JSON value is a function handle. Options that accept either a
/// value or a function use this to tell them apart.
pub fn is_fn(v: &Value) -> bool {
	v.get("$fn").is_some()
}

/// Resolves every `{"$fn": id}` handle inside `v` with the active resolver.
/// Used while deserializing options whose shape is open (plugins), so the
/// handles stay usable afterwards.
pub fn resolve_all(v: &Value) -> std::collections::HashMap<u64, Callback> {
	let mut out = std::collections::HashMap::new();
	fn walk(v: &Value, out: &mut std::collections::HashMap<u64, Callback>) {
		match v {
			Value::Object(m) => {
				if let Some(id) = m.get("$fn").and_then(Value::as_u64) {
					RESOLVER.with(|r| {
						if let Some(resolve) = r.borrow().as_ref() {
							out.insert(id, resolve(id));
						}
					});
				}
				for x in m.values() {
					walk(x, out);
				}
			}
			Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
			_ => {}
		}
	}
	walk(v, &mut out);
	out
}

/// A Rust function lent to the host for as long as this value lives: in
/// JSON a host callback receives it as `{"$lent": id}`, which the host calls
/// back through [`call_lent`]. A grant handler written in JavaScript reaches
/// the provider's issuance this way.
pub struct Lent {
	id: u64,
}

thread_local! {
	/// Lent functions, on the thread of the host they are lent to.
	static LENT: RefCell<std::collections::HashMap<u64, Callback>> = RefCell::new(std::collections::HashMap::new());
}

impl Lent {
	pub fn new(f: Callback) -> Lent {
		static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
		let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
		LENT.with(|lent| lent.borrow_mut().insert(id, f));
		Lent { id }
	}

	/// The value a host callback receives in its place.
	pub fn handle(&self) -> Value {
		serde_json::json!({ "$lent": self.id })
	}
}

impl Drop for Lent {
	fn drop(&mut self) {
		let _ = LENT.try_with(|lent| lent.borrow_mut().remove(&self.id));
	}
}

/// Calls the function lent as `id`, while it is lent.
pub fn call_lent(id: u64, args: Vec<Value>) -> Option<BoxFuture<'static, Result<Value>>> {
	let f = LENT.with(|lent| lent.borrow().get(&id).cloned())?;
	Some(f.call(args))
}
