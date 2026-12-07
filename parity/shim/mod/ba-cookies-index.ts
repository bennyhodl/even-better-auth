export * from "../../../upstream/better-auth/packages/better-auth/src/cookies/index.ts?upstream";
import { rust } from "../helpers";

/** `getSessionCookie`: the session token in a request's cookies, read by Rust. */
export const getSessionCookie = (
	request: Request | Headers,
	config?: { cookiePrefix?: string; cookieName?: string; path?: string },
): string | null => {
	const headers = request instanceof Headers || !("headers" in request) ? request : request.headers;
	const cookies = headers.get("cookie");
	if (!cookies) return null;
	const { cookieName = "session_token", cookiePrefix = "better-auth" } = config || {};
	return rust("getSessionCookie", cookies, cookiePrefix, cookieName);
};
