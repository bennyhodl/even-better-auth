//! Upstream's `metadata.openapi` of the endpoints ported so far.
//!
//! The metadata is data, not behavior: `openapi.json` holds it exactly as
//! upstream wrote it, copied by `parity/gen/openapi_metadata.test.ts`. An
//! endpoint names its entry with [`OpenApi::upstream`](super::OpenApi::upstream).

use std::sync::LazyLock;

use serde_json::Value;

static TABLE: LazyLock<Value> = LazyLock::new(|| serde_json::from_str(include_str!("openapi.json")).expect("openapi.json is JSON"));

/// `metadata.openapi` of upstream's endpoint `key`, which `owner` has:
/// `core`, or a plugin's id.
pub fn metadata(owner: &str, key: &str) -> Value {
	TABLE[owner][key].clone()
}

#[cfg(test)]
mod tests {
	use crate::options::PluginOptions;
	use crate::plugins::{Plugin, api_key, email_otp, jwt, multi_session};

	/// A misspelled owner or key would document nothing, silently.
	#[test]
	fn every_endpoint_that_names_metadata_has_it() {
		let options = PluginOptions::default();
		let mut endpoints = super::super::routes::core_endpoints();
		endpoints.extend(email_otp::EmailOtp::new(&options).endpoints());
		endpoints.extend(jwt::Jwt::new(&options).endpoints());
		endpoints.extend(multi_session::MultiSession::new(&options).endpoints());
		endpoints.extend(api_key::ApiKeyPlugin::new(&options).endpoints());
		let documented: Vec<_> = endpoints.iter().filter_map(|e| Some((e.key.as_ref(), e.openapi.clone()?))).collect();
		assert!(documented.len() > 40, "only {} endpoints carry metadata", documented.len());
		for (key, openapi) in documented {
			assert!(openapi.get().is_object(), "{key} names metadata that openapi.json lacks");
		}
	}
}
