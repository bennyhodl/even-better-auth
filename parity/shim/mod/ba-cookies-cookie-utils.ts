export * from "../../../upstream/better-auth/packages/better-auth/src/cookies/cookie-utils.ts?upstream";
import { rust } from "../helpers";

/** Rust's attributes as upstream's: `expires` a Date, a non-numeric `max-age` NaN. */
function attributes(attrs: Record<string, any>) {
	const out = { ...attrs };
	if ("expires" in out) out.expires = new Date(out.expires === "Invalid Date" ? Number.NaN : out.expires);
	if (out["max-age"] === null) out["max-age"] = Number.NaN;
	return out;
}

export const parseSetCookieHeader = (setCookie: string) =>
	new Map<string, any>((rust("parseSetCookieHeader", setCookie) as [string, any][]).map(([k, v]) => [k, attributes(v)]));
export const parseCookies = (cookie: string): Map<string, string> => new Map(rust("parseCookies", cookie));
export const splitSetCookieHeader = (setCookie: string): string[] => rust("splitSetCookieHeader", setCookie);
export const stripSecureCookiePrefix = (name: string): string => rust("stripSecureCookiePrefix", name);
export function setRequestCookie(headers: Headers, name: string, value: string): void {
	headers.set("cookie", rust("setRequestCookie", headers.get("cookie"), name, value));
}
export function applySetCookies(target: Headers, setCookieValues: Iterable<string>): void {
	target.set("cookie", rust("applySetCookies", target.get("cookie"), [...setCookieValues]));
}
export function setCookieToHeader(headers: Headers) {
	return (context: { response: Response }) => {
		const setCookieHeader = context.response.headers.get("set-cookie");
		if (!setCookieHeader) return;
		applySetCookies(headers, [setCookieHeader]);
	};
}
