//! The signed authorization query the login and consent pages hand back,
//! `signed-query.ts` upstream, and the `URLSearchParams` it travels as.

use serde_json::{Map, Value};

/// `signedQueryIssuedAtParam`: when the query was signed, in ms.
pub const ISSUED_AT_PARAM: &str = "ba_iat";
/// `postLoginClearedParam`: the session a consent redirect cleared the
/// post-login gate for.
pub const POST_LOGIN_CLEARED_PARAM: &str = "ba_pl";
/// The names of the signed parameters, so ones added after signing are
/// told apart.
const PARAMETER_NAME_PARAM: &str = "ba_param";

/// `toBase64Url`: a standard base64 string in the base64url alphabet, so a
/// `sig` matches in either.
pub fn to_base64url(value: &str) -> String {
	value.trim_end_matches('=').replace('+', "-").replace('/', "_")
}

/// `canonicalizeOAuthQueryParams(...).toString()`: the pairs sorted by name,
/// then value, form-encoded.
pub fn canonicalize(params: &[(String, String)]) -> String {
	let mut sorted = params.to_vec();
	sorted.sort();
	encode(&sorted)
}

/// `URLSearchParams.toString()`.
pub fn encode(params: &[(String, String)]) -> String {
	let mut out = url::form_urlencoded::Serializer::new(String::new());
	for (k, v) in params {
		out.append_pair(k, v);
	}
	out.finish()
}

/// `URLSearchParams`: ordered pairs, a name may repeat.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params(pub Vec<(String, String)>);

impl Params {
	pub fn parse(query: &str) -> Params {
		Params(url::form_urlencoded::parse(query.trim_start_matches('?').as_bytes()).into_owned().collect())
	}

	pub fn get(&self, name: &str) -> Option<&str> {
		self.0.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
	}

	pub fn get_all(&self, name: &str) -> Vec<String> {
		self.0.iter().filter(|(k, _)| k == name).map(|(_, v)| v.clone()).collect()
	}

	/// The first pair of `name` takes `value`, the others go; appended when
	/// there is none.
	pub fn set(&mut self, name: &str, value: &str) {
		match self.0.iter().position(|(k, _)| k == name) {
			Some(first) => {
				self.0[first].1 = value.to_string();
				let mut i = 0;
				self.0.retain(|(k, _)| {
					let keep = k != name || i == first;
					i += 1;
					keep
				});
			}
			None => self.append(name, value),
		}
	}

	pub fn append(&mut self, name: &str, value: &str) {
		self.0.push((name.to_string(), value.to_string()));
	}

	pub fn delete(&mut self, name: &str) {
		self.0.retain(|(k, _)| k != name);
	}

	pub fn to_query(&self) -> String {
		encode(&self.0)
	}

	/// `searchParamsToQuery`: a name that repeats becomes an array.
	pub fn to_map(&self) -> Map<String, Value> {
		let mut out = Map::new();
		for (name, _) in &self.0 {
			if out.contains_key(name) {
				continue;
			}
			let values = self.get_all(name);
			let value = match values.as_slice() {
				[one] => Value::String(one.clone()),
				_ => Value::Array(values.into_iter().map(Value::String).collect()),
			};
			out.insert(name.clone(), value);
		}
		out
	}

	/// `serializeAuthorizationQuery`: arrays repeat their name, a `claims`
	/// object is JSON, `null` is left out.
	pub fn from_map(query: &Map<String, Value>) -> Params {
		let mut params = Params::default();
		for (key, value) in query {
			match value {
				Value::Null => {}
				Value::Array(values) => {
					for v in values {
						params.append(key, &better_auth::js::string(v));
					}
				}
				Value::Object(_) if key == "claims" => params.set(key, &value.to_string()),
				other => params.set(key, &better_auth::js::string(other)),
			}
		}
		params
	}

	/// `removePromptFromQuery`: `prompt` without the first `prompt` token,
	/// gone when none is left.
	pub fn without_prompt(&self, prompt: &str) -> Params {
		let mut next = self.clone();
		let Some(current) = next.get("prompt").map(String::from) else { return next };
		let mut prompts: Vec<&str> = current.split(' ').collect();
		if let Some(found) = prompts.iter().position(|p| *p == prompt) {
			prompts.remove(found);
			if prompts.is_empty() {
				next.delete("prompt");
			} else {
				next.set("prompt", &prompts.join(" "));
			}
		}
		next
	}

	/// `setSignedOAuthQueryParameterNames`: names every parameter signed.
	pub fn name_signed_parameters(&mut self) {
		self.delete(PARAMETER_NAME_PARAM);
		let mut names: Vec<String> = self.0.iter().map(|(k, _)| k.clone()).chain([PARAMETER_NAME_PARAM.to_string()]).collect();
		names.sort();
		names.dedup();
		for name in names {
			self.append(PARAMETER_NAME_PARAM, &name);
		}
	}
}

/// `getSignedQueryIssuedAt`: when `oauth_query` was signed, in ms.
pub fn signed_query_issued_at(oauth_query: &str) -> Option<i64> {
	let raw = Params::parse(oauth_query).get(ISSUED_AT_PARAM)?.to_string();
	let issued_at = raw.trim().parse::<f64>().ok().filter(|n| n.is_finite() && *n > 0.0)?;
	Some(issued_at as i64)
}
