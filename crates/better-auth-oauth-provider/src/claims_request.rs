//! The OIDC `claims` request parameter (OIDC Core §5.5),
//! `claims-request.ts` upstream.

use serde_json::{Map, Value};

/// A claim request member: an object, or `null` for "requested, no
/// constraints".
fn is_member(value: &Value) -> bool {
	value.is_object() || value.is_null()
}

fn is_acr_member(value: &Value) -> bool {
	match value {
		Value::Null => true,
		Value::Object(acr) => {
			acr.get("essential").is_none_or(Value::is_boolean)
				&& acr.get("value").is_none_or(Value::is_string)
				&& acr.get("values").is_none_or(|v| v.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
		}
		_ => false,
	}
}

/// `parseOidcClaimsRequestObject`: the Claims request object `value` holds
/// (as JSON text or as an object), when it is one.
pub fn parse(value: Option<&Value>) -> Option<Map<String, Value>> {
	let parsed = match value? {
		Value::String(text) => serde_json::from_str::<Value>(text).ok()?,
		other => other.clone(),
	};
	let Value::Object(request) = parsed else { return None };
	if let Some(userinfo) = request.get("userinfo") {
		let members = userinfo.as_object()?;
		if !members.values().all(is_member) {
			return None;
		}
	}
	if let Some(id_token) = request.get("id_token") {
		let members = id_token.as_object()?;
		let valid = members.iter().all(|(name, member)| if name == "acr" { is_acr_member(member) } else { is_member(member) });
		if !valid {
			return None;
		}
	}
	Some(request)
}

/// `isValidOidcClaimsRequest`: absent, or a Claims request object.
pub fn is_valid(value: Option<&Value>) -> bool {
	value.is_none() || parse(value).is_some()
}

/// `getRequestedUserInfoClaims`: the claims `claims.userinfo` names, the
/// supported ones only when `supported` is given.
pub fn requested_user_info_claims(value: Option<&Value>, supported: Option<&[String]>) -> Vec<String> {
	let Some(request) = parse(value) else { return vec![] };
	let Some(userinfo) = request.get("userinfo").and_then(Value::as_object) else { return vec![] };
	userinfo.keys().filter(|name| supported.is_none_or(|s| s.contains(name))).cloned().collect()
}

/// `canSatisfyEssentialAcrRequest`: an essential `acr` request is met only
/// by a value it allows.
pub fn can_satisfy_essential_acr(value: Option<&Value>, current_acr: &str) -> bool {
	let Some(request) = parse(value) else { return value.is_none() };
	let Some(acr) = request.get("id_token").and_then(|t| t.get("acr")).and_then(Value::as_object) else { return true };
	if acr.get("essential") != Some(&Value::Bool(true)) {
		return true;
	}
	let value_matches = acr.get("value").is_none_or(|v| v.as_str() == Some(current_acr));
	let values_match = acr.get("values").is_none_or(|v| v.as_array().is_some_and(|a| a.iter().any(|x| x.as_str() == Some(current_acr))));
	value_matches && values_match
}

/// `filterClaimsRequestUserInfoClaims`: the request with only `allowed`
/// UserInfo claims, `None` when nothing is left.
pub fn filter_user_info_claims(value: Option<&Value>, allowed: &[String]) -> Option<Map<String, Value>> {
	let request = parse(value)?;
	let userinfo: Map<String, Value> = request
		.get("userinfo")
		.and_then(Value::as_object)
		.into_iter()
		.flatten()
		.filter(|(claim, _)| allowed.contains(claim))
		.map(|(k, v)| (k.clone(), v.clone()))
		.collect();
	let filtered: Map<String, Value> = if userinfo.is_empty() {
		request.into_iter().filter(|(k, _)| k != "userinfo").collect()
	} else {
		let mut request = request;
		request.insert("userinfo".into(), Value::Object(userinfo));
		request
	};
	(!filtered.is_empty()).then_some(filtered)
}
