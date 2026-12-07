//! `private_key_jwt` client authentication (RFC 7523), `core/oauth2/
//! client-assertion` upstream: the client proves itself to the token
//! endpoint with a JWT signed by its private key.

use serde_json::{Map, Value, json};

use super::TokenEndpointAuth;
use crate::callback::Callback;
use crate::error::{Error, Result};
use crate::runtime::boxed;

/// The asymmetric algorithms an assertion may be signed with. Symmetric
/// ones (`HS256`) and `none` are not allowed.
pub const PRIVATE_KEY_JWT_SIGNING_ALGORITHMS: &[&str] = &["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"];

pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

fn supported(algorithm: &str) -> Result<()> {
	if PRIVATE_KEY_JWT_SIGNING_ALGORITHMS.contains(&algorithm) {
		return Ok(());
	}
	Err(Error::internal(format!(
		"Unsupported private_key_jwt signing algorithm: {algorithm}. Use one of {}.",
		PRIVATE_KEY_JWT_SIGNING_ALGORITHMS.join(", ")
	)))
}

/// The key a client signs its assertions with:
/// `PrivateKeyJwtClientAssertionGetterOptions`.
#[derive(Debug, Clone, Default)]
pub struct PrivateKeyJwt {
	/// The private key as a JWK. Used when both forms are given.
	pub private_key_jwk: Option<Value>,
	/// The private key as PKCS#8 PEM.
	pub private_key_pem: Option<String>,
	/// The `kid` header; the JWK's own `kid` without it.
	pub kid: Option<String>,
	/// The signing algorithm; the JWK's `alg`, else `RS256`, without it.
	pub algorithm: Option<String>,
	/// The assertion's lifetime in seconds, 120 by default.
	pub expires_in: Option<i64>,
}

impl PrivateKeyJwt {
	/// The algorithm assertions are signed with, once the options hold
	/// together: there is a key, the algorithm named here and the one in the
	/// JWK are both supported, and they agree.
	pub fn algorithm(&self) -> Result<&str> {
		let has = |v: Option<&Value>| v.is_some_and(crate::db::schema::truthy);
		if !has(self.private_key_jwk.as_ref()) && self.private_key_pem.as_deref().is_none_or(str::is_empty) {
			return Err(Error::internal("private_key_jwt requires either privateKeyJwk or privateKeyPem"));
		}
		let configured = self.algorithm.as_deref().filter(|a| !a.is_empty());
		if let Some(algorithm) = configured {
			supported(algorithm)?;
		}
		let jwk_alg = self.private_key_jwk.as_ref().and_then(|jwk| jwk.get("alg")).and_then(Value::as_str);
		if let Some(alg) = jwk_alg {
			supported(alg)?;
		}
		if let (Some(algorithm), Some(alg)) = (configured, jwk_alg)
			&& algorithm != alg
		{
			return Err(Error::internal(format!(
				"JWK alg \"{alg}\" does not match configured algorithm \"{algorithm}\". Remove the JWK alg field, or pass an algorithm that matches the JWK."
			)));
		}
		Ok(configured.or(jwk_alg).unwrap_or("RS256"))
	}

	/// `signPrivateKeyJwtClientAssertion`: a fresh assertion for one token
	/// request, with `iss` and `sub` the client, `aud` the token endpoint,
	/// and a `jti` of its own.
	pub fn sign(&self, client_id: &str, token_endpoint: &str) -> Result<String> {
		let algorithm = self.algorithm()?;
		let jwk = self.private_key_jwk.as_ref().filter(|jwk| crate::db::schema::truthy(jwk));
		let kid = self.kid.as_deref().or_else(|| jwk?.get("kid")?.as_str()).filter(|kid| !kid.is_empty());
		let imported;
		let key = match jwk {
			Some(jwk) => jwk,
			None => {
				imported = crate::jose::private_jwk_from_pkcs8_pem(self.private_key_pem.as_deref().unwrap_or_default(), algorithm)?;
				&imported
			}
		};
		let mut header = Map::new();
		header.insert("alg".into(), json!(algorithm));
		header.insert("typ".into(), json!("JWT"));
		if let Some(kid) = kid {
			header.insert("kid".into(), json!(kid));
		}
		let now = crate::runtime::now_ms() / 1000;
		let claims = json!({
			"iss": client_id,
			"sub": client_id,
			"aud": token_endpoint,
			"iat": now,
			"exp": now + self.expires_in.unwrap_or(120),
			"jti": crate::id::uuid_v4(),
		});
		crate::jose::sign_compact(header, &claims, algorithm, key)
	}

	/// `createPrivateKeyJwtClientAssertionGetter`, as the token endpoint
	/// authentication it is for. The options are checked here, so a
	/// misconfiguration shows when the client is set up rather than on its
	/// first token request.
	pub fn token_endpoint_auth(self) -> Result<TokenEndpointAuth> {
		self.algorithm()?;
		Ok(TokenEndpointAuth::PrivateKeyJwt(Callback::new(move |args| {
			let context = args.into_iter().next().unwrap_or_default();
			let field = |name: &str| context.get(name).and_then(Value::as_str).unwrap_or_default();
			let assertion = self.sign(field("clientId"), field("tokenEndpoint"));
			boxed(async move { assertion.map(Value::String) })
		})))
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::oauth2::jwks::{VerifyOptions, verify_with_jwks};

	const CLIENT: &str = "client-1";
	const ENDPOINT: &str = "https://as.example/token";

	fn checks(alg: &str) -> VerifyOptions {
		VerifyOptions {
			issuer: vec![CLIENT.into()],
			subject: Some(CLIENT.into()),
			audience: vec![ENDPOINT.into()],
			algorithms: vec![alg.into()],
			..Default::default()
		}
	}

	#[test]
	fn every_algorithm_signs_an_assertion_its_public_key_verifies() {
		for alg in PRIVATE_KEY_JWT_SIGNING_ALGORITHMS {
			let pair = crate::jose::generate(alg, None).unwrap();
			let options = PrivateKeyJwt {
				private_key_jwk: Some(pair.private),
				algorithm: Some(alg.to_string()),
				kid: Some("key-1".into()),
				..Default::default()
			};
			let assertion = options.sign(CLIENT, ENDPOINT).unwrap();
			let mut public = pair.public;
			public["kid"] = json!("key-1");
			let verified = verify_with_jwks(&assertion, &json!({ "keys": [public] }), &checks(alg)).unwrap_or_else(|e| panic!("{alg}: {e}"));
			assert_eq!(verified.protected_header.get("typ"), Some(&json!("JWT")), "{alg}");
			let claim = |name: &str| verified.payload[name].as_i64().unwrap();
			assert_eq!(claim("exp") - claim("iat"), 120, "{alg}");
		}
	}

	/// Keys written by `openssl genpkey`, with the public halves Node
	/// derives from them.
	#[test]
	fn a_pkcs8_pem_key_signs_what_its_public_jwk_verifies() {
		let keys = [
			(
				"PS256",
				include_str!("../../tests/fixtures/pkcs8-rsa.pem"),
				json!({ "kty": "RSA", "e": "AQAB", "n": "yh6yKQjQfcL5KKCb8zgT6ZDCA0e1TdgRpjNpuKJXr4-1sKG3Z75pILuUGR0wcvcpxm_nLydSWL6V2qc_tlBevsUPTFcM2gpFN3A0FFQPI2JJoj7dXrNTA7ZDYbVQCnqe0WgogbU1TXKO7ckc1X2UJ6h46h_GyvVDHT5kvKJrwSc4myGUsvSCG2XbwuH7q9PyJO15wCbZb1Wq1GmnO19VcrkpcfP2n_c7GNLSFA4fOFtEzrCtzG6mjI5q0NGBqIZyHa6KWEUchX4vXyYPUbV3ZzQGIsVsnT5-SmRsNGPrpAIo8T1jjHjOGi7kM_HrnKBWQj2lLWNtmAj2bDtMGFxHOw" }),
			),
			(
				"ES256",
				include_str!("../../tests/fixtures/pkcs8-es256.pem"),
				json!({ "kty": "EC", "crv": "P-256", "x": "yE5o2IPuoe1EFYLLL005DaFDSwbYFbHh5BHOoO_--Os", "y": "UIwUj5fX_Gn7CpYkfZB4ocOhtdVXoXBzvr5XJiGkXWo" }),
			),
			(
				"ES512",
				include_str!("../../tests/fixtures/pkcs8-es512.pem"),
				json!({
					"kty": "EC",
					"crv": "P-521",
					"x": "ADknaheSCXIjzyHcaDkGifV-zPcysMM0geDpP-a6YAb4gRdwK6EggZxAh6vU9qYDssbISFKifOfTxfm9SQBuptoF",
					"y": "AEHD8KzHxePZUV_-UOGJhdzjJsbqMBw15eBUduObbppTiiGuPEnJNR0Canoyukm7H4SxpdxoSuS8DY67tLphHVJR",
				}),
			),
			(
				"EdDSA",
				include_str!("../../tests/fixtures/pkcs8-ed25519.pem"),
				json!({ "kty": "OKP", "crv": "Ed25519", "x": "4b_TEQQwh0jCKZTbZjC0o_C6wATMoT7SJh3vD9gj8gk" }),
			),
		];
		for (alg, pem, public) in keys {
			let options = PrivateKeyJwt { private_key_pem: Some(pem.into()), algorithm: Some(alg.into()), ..Default::default() };
			let assertion = options.sign(CLIENT, ENDPOINT).unwrap();
			verify_with_jwks(&assertion, &json!({ "keys": [public] }), &checks(alg)).unwrap_or_else(|e| panic!("{alg}: {e}"));
		}
	}
}
