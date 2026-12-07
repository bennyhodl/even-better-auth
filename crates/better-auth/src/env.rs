//! Environment variables. In WASM these are read live from the host's
//! `process.env`, so test stubs apply.

pub fn var(key: &str) -> Option<String> {
	#[cfg(target_arch = "wasm32")]
	{
		use js_sys::{Reflect, global};
		let process = Reflect::get(&global(), &"process".into()).ok()?;
		let env = Reflect::get(&process, &"env".into()).ok()?;
		Reflect::get(&env, &key.into()).ok()?.as_string()
	}
	#[cfg(not(target_arch = "wasm32"))]
	{
		std::env::var(key).ok()
	}
}

fn node_env() -> String {
	var("NODE_ENV").unwrap_or_default()
}

pub fn is_production() -> bool {
	node_env() == "production"
}

pub fn is_development() -> bool {
	matches!(node_env().as_str(), "dev" | "development")
}

pub fn is_test() -> bool {
	node_env() == "test" || var("TEST").is_some_and(|v| !v.is_empty() && v != "false")
}

/// `isWorkerd`: running on Cloudflare Workers, where I/O a finished request
/// started never settles.
pub fn is_workerd() -> bool {
	#[cfg(target_arch = "wasm32")]
	{
		use js_sys::{Reflect, global};
		let user_agent = Reflect::get(&global(), &"navigator".into())
			.ok()
			.filter(|n| !n.is_undefined() && !n.is_null())
			.and_then(|n| Reflect::get(&n, &"userAgent".into()).ok())
			.and_then(|u| u.as_string());
		user_agent.as_deref() == Some("Cloudflare-Workers")
	}
	#[cfg(not(target_arch = "wasm32"))]
	{
		false
	}
}
