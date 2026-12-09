//! The plugin's tables, `schema.ts` upstream. Kept identical to upstream's
//! declaration so a database the TypeScript server migrated needs no
//! migration here.

use better_auth::options::{PluginTable, TableOptions};
use indexmap::IndexMap;
use serde_json::json;

pub const CLIENT: &str = "oauthClient";
pub const RESOURCE: &str = "oauthResource";
pub const CLIENT_RESOURCE: &str = "oauthClientResource";
pub const REFRESH_TOKEN: &str = "oauthRefreshToken";
pub const ACCESS_TOKEN: &str = "oauthAccessToken";
pub const CONSENT: &str = "oauthConsent";
pub const CLIENT_ASSERTION: &str = "oauthClientAssertion";

/// The tables as upstream declares them, before `options.schema`.
pub fn base() -> IndexMap<String, PluginTable> {
	let optional = |kind: &str| json!({ "type": kind, "required": false });
	let required = |kind: &str| json!({ "type": kind, "required": true });
	let reference = |kind: &str, required: bool, model: &str, field: &str, on_delete: Option<&str>| {
		let mut references = json!({ "model": model, "field": field });
		if let Some(on_delete) = on_delete {
			references["onDelete"] = json!(on_delete);
		}
		json!({ "type": kind, "required": required, "references": references, "index": true })
	};
	serde_json::from_value(json!({
		CLIENT: {
			"modelName": CLIENT,
			"fields": {
				"clientId": { "type": "string", "unique": true, "required": true },
				"clientSecret": optional("string"),
				"clientDiscoveryId": optional("string"),
				"disabled": { "type": "boolean", "defaultValue": false, "required": false },
				"skipConsent": optional("boolean"),
				"enableEndSession": optional("boolean"),
				"subjectType": optional("string"),
				"scopes": optional("string[]"),
				"clientCredentialsScopes": { "type": "string[]", "required": false, "defaultValue": [] },
				"userId": reference("string", false, "user", "id", None),
				"createdAt": optional("date"),
				"updatedAt": optional("date"),
				"name": optional("string"),
				"uri": optional("string"),
				"icon": optional("string"),
				"contacts": optional("string[]"),
				"tos": optional("string"),
				"policy": optional("string"),
				"softwareId": optional("string"),
				"softwareVersion": optional("string"),
				"softwareStatement": optional("string"),
				"redirectUris": required("string[]"),
				"postLogoutRedirectUris": optional("string[]"),
				"backchannelLogoutUri": optional("string"),
				"backchannelLogoutSessionRequired": optional("boolean"),
				"tokenEndpointAuthMethod": optional("string"),
				"applicationType": optional("string"),
				"jwks": optional("string"),
				"jwksUri": optional("string"),
				"grantTypes": optional("string[]"),
				"responseTypes": optional("string[]"),
				"requirePKCE": optional("boolean"),
				"dpopBoundAccessTokens": { "type": "boolean", "required": false, "defaultValue": false },
				"referenceId": optional("string"),
				"metadata": optional("json"),
			},
		},
		RESOURCE: {
			"modelName": RESOURCE,
			"fields": {
				"identifier": { "type": "string", "required": true, "unique": true },
				"name": required("string"),
				"accessTokenTtl": optional("number"),
				"refreshTokenTtl": optional("number"),
				"signingAlgorithm": optional("string"),
				"signingKeyId": optional("string"),
				"allowedScopes": optional("string[]"),
				"customClaims": optional("json"),
				"dpopBoundAccessTokensRequired": { "type": "boolean", "required": false, "defaultValue": false },
				"disabled": { "type": "boolean", "required": false, "defaultValue": false },
				"createdAt": optional("date"),
				"updatedAt": optional("date"),
				"policyVersion": { "type": "number", "required": false, "defaultValue": 1 },
				"metadata": optional("json"),
			},
		},
		CLIENT_RESOURCE: {
			"modelName": CLIENT_RESOURCE,
			"fields": {
				"clientId": reference("string", true, CLIENT, "clientId", Some("cascade")),
				"resourceId": reference("string", true, RESOURCE, "identifier", Some("cascade")),
				"metadata": optional("json"),
				"createdAt": optional("date"),
			},
			"indexes": [{ "fields": ["clientId", "resourceId"], "unique": true }],
		},
		REFRESH_TOKEN: {
			"fields": {
				"token": { "type": "string", "required": true, "unique": true },
				"clientId": reference("string", true, CLIENT, "clientId", None),
				"sessionId": reference("string", false, "session", "id", Some("set null")),
				"userId": reference("string", true, "user", "id", None),
				"referenceId": optional("string"),
				"authorizationCodeId": { "type": "string", "required": false, "index": true },
				"resources": optional("string[]"),
				"requestedUserInfoClaims": optional("string[]"),
				"expiresAt": { "type": "date" },
				"createdAt": { "type": "date" },
				"revoked": optional("date"),
				"rotatedAt": optional("date"),
				"rotationReplayResponse": optional("string"),
				"rotationReplayExpiresAt": optional("date"),
				"authTime": optional("date"),
				"confirmation": optional("json"),
				"scopes": required("string[]"),
			},
		},
		ACCESS_TOKEN: {
			"modelName": ACCESS_TOKEN,
			"fields": {
				"token": { "type": "string", "unique": true },
				"clientId": reference("string", true, CLIENT, "clientId", None),
				"sessionId": reference("string", false, "session", "id", Some("set null")),
				"userId": reference("string", false, "user", "id", None),
				"referenceId": optional("string"),
				"authorizationCodeId": { "type": "string", "required": false, "index": true },
				"resources": optional("string[]"),
				"requestedUserInfoClaims": optional("string[]"),
				"refreshId": reference("string", false, REFRESH_TOKEN, "id", None),
				"expiresAt": { "type": "date" },
				"createdAt": { "type": "date" },
				"revoked": optional("date"),
				"confirmation": optional("json"),
				"scopes": required("string[]"),
			},
		},
		CONSENT: {
			"modelName": CONSENT,
			"fields": {
				"clientId": reference("string", true, CLIENT, "clientId", None),
				"userId": reference("string", false, "user", "id", None),
				"referenceId": optional("string"),
				"resources": optional("string[]"),
				"requestedUserInfoClaims": optional("string[]"),
				"scopes": required("string[]"),
				"createdAt": { "type": "date" },
				"updatedAt": { "type": "date" },
			},
		},
		CLIENT_ASSERTION: {
			"modelName": CLIENT_ASSERTION,
			"fields": {
				"expiresAt": required("date"),
			},
		},
	}))
	.expect("the oauth-provider schema parses")
}

/// The tables with `options.schema` laid over them, `mergeSchema` upstream.
pub fn schema(overrides: &IndexMap<String, TableOptions>) -> IndexMap<String, PluginTable> {
	better_auth::options::merge_schema(base(), overrides)
}
