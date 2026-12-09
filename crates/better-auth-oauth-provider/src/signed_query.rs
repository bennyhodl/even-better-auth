//! The signed authorization query the login and consent pages hand back,
//! `signed-query.ts` upstream.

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
