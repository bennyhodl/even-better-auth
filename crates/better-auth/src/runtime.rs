//! The few things that differ between a native server and the WASM build.
//!
//! WASM is single-threaded and JS values are `!Send`, while native servers
//! (axum, hyper) need `Send` futures. Every boxed future and shared trait
//! object in this crate uses the aliases here, so the rest of the code is the
//! same on both targets.

use std::future::Future;
use std::pin::Pin;

use chrono::{DateTime, TimeZone, Utc};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;

#[cfg(not(target_arch = "wasm32"))]
mod bounds {
	pub trait MaybeSend: Send {}
	impl<T: Send + ?Sized> MaybeSend for T {}
	pub trait MaybeSync: Sync {}
	impl<T: Sync + ?Sized> MaybeSync for T {}
}

#[cfg(target_arch = "wasm32")]
mod bounds {
	pub trait MaybeSend {}
	impl<T: ?Sized> MaybeSend for T {}
	pub trait MaybeSync {}
	impl<T: ?Sized> MaybeSync for T {}
}

pub use bounds::{MaybeSend, MaybeSync};

#[cfg(not(target_arch = "wasm32"))]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Boxes a future with the bound this target needs.
#[cfg(not(target_arch = "wasm32"))]
pub fn boxed<'a, T>(f: impl Future<Output = T> + Send + 'a) -> BoxFuture<'a, T> {
	Box::pin(f)
}
#[cfg(target_arch = "wasm32")]
pub fn boxed<'a, T>(f: impl Future<Output = T> + 'a) -> BoxFuture<'a, T> {
	Box::pin(f)
}

/// Milliseconds since the Unix epoch.
///
/// In WASM this reads JS `Date.now()`, so test fake timers apply to us too.
pub fn now_ms() -> i64 {
	#[cfg(target_arch = "wasm32")]
	{
		js_sys::Date::now() as i64
	}
	#[cfg(not(target_arch = "wasm32"))]
	{
		Utc::now().timestamp_millis()
	}
}

/// The current time at millisecond precision, the precision JS dates have.
pub fn now() -> DateTime<Utc> {
	from_ms(now_ms())
}

pub fn from_ms(ms: i64) -> DateTime<Utc> {
	Utc.timestamp_millis_opt(ms).single().unwrap_or_default()
}

/// `dyn Trait` plus `Send + Sync` on native targets only.
#[cfg(not(target_arch = "wasm32"))]
#[macro_export]
macro_rules! dyn_send_sync {
	($($t:tt)*) => { dyn $($t)* + Send + Sync };
}
#[cfg(target_arch = "wasm32")]
#[macro_export]
macro_rules! dyn_send_sync {
	($($t:tt)*) => { dyn $($t)* };
}

/// `dyn Trait` plus `Send` on native targets only.
#[cfg(not(target_arch = "wasm32"))]
#[macro_export]
macro_rules! dyn_send {
	($($t:tt)*) => { dyn $($t)* + Send };
}
#[cfg(target_arch = "wasm32")]
#[macro_export]
macro_rules! dyn_send {
	($($t:tt)*) => { dyn $($t)* };
}

/// Waits `ms` milliseconds. In WASM this is a JS `setTimeout`, so test fake
/// timers control it.
pub async fn sleep(ms: i64) {
	if ms <= 0 {
		return;
	}
	#[cfg(target_arch = "wasm32")]
	{
		let promise = js_sys::Promise::new(&mut |resolve, _| {
			let global = js_sys::global();
			if let Ok(set_timeout) = js_sys::Reflect::get(&global, &"setTimeout".into())
				&& let Ok(f) = set_timeout.dyn_into::<js_sys::Function>()
			{
				let _ = f.call2(&global, &resolve, &(ms as f64).into());
			}
		});
		let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
	}
	#[cfg(not(target_arch = "wasm32"))]
	{
		let (tx, rx) = futures::channel::oneshot::channel::<()>();
		std::thread::spawn(move || {
			std::thread::sleep(std::time::Duration::from_millis(ms as u64));
			let _ = tx.send(());
		});
		let _ = rx.await;
	}
}

/// Lets the host run what it has queued before the caller goes on. In WASM
/// this awaits WebCrypto, the wait `jose` has while it checks a signature,
/// so promises that settled meanwhile are seen in the order upstream sees
/// them; fake timers leave it alone. A native server runs requests in
/// parallel and has nothing to wait for.
pub async fn yield_to_host() {
	#[cfg(target_arch = "wasm32")]
	{
		let get = |target: &wasm_bindgen::JsValue, key: &str| js_sys::Reflect::get(target, &key.into()).ok();
		let digest = get(&js_sys::global(), "crypto").and_then(|crypto| get(&crypto, "subtle")).and_then(|subtle| {
			let digest = get(&subtle, "digest")?.dyn_into::<js_sys::Function>().ok()?;
			digest.call2(&subtle, &"SHA-256".into(), &js_sys::Uint8Array::new_with_length(0)).ok()
		});
		let promise = js_sys::Promise::resolve(&digest.unwrap_or(wasm_bindgen::JsValue::UNDEFINED));
		let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
	}
}
