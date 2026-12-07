// The official better-auth client (upstream's build) against the native
// Rust server in `serve.rs`, over real HTTP.
//
//   node crates/better-auth/examples/client.mjs
//
// Needs upstream built (`upstream/better-auth/packages/better-auth/dist`).
import { execFileSync, spawn } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../../..");
const { createAuthClient } = await import(resolve(root, "upstream/better-auth/packages/better-auth/dist/client/index.mjs"));

const port = 3000 + Math.floor(Math.random() * 1000) + 1000;
const base = `http://localhost:${port}`;
// Build, then run the binary itself, so the PID we stop is the server's.
const features = ["--example", "serve", "--features", "sqlx-sqlite,tower,reqwest"];
const built = execFileSync("cargo", ["build", "-q", "--message-format=json", ...features], { cwd: resolve(here, ".."), encoding: "utf8" })
	.split("\n")
	.filter(Boolean)
	.map((l) => JSON.parse(l))
	.find((m) => m.reason === "compiler-artifact" && m.target?.name === "serve" && m.executable);
const server = spawn(built.executable, [], {
	env: { ...process.env, PORT: String(port) },
	stdio: ["ignore", "pipe", "inherit"],
});
const stop = () => server.pid && process.kill(server.pid);
process.on("exit", stop);
await new Promise((ok, fail) => {
	server.stdout.on("data", (d) => String(d).includes("listening") && ok());
	server.on("exit", (code) => fail(new Error(`server exited (${code})`)));
});
const jar = new Map();
// A browser keeps cookies and sends Origin; Node's fetch does neither.
const fetchWithJar = async (input, init = {}) => {
	const headers = new Headers(init.headers);
	headers.set("origin", base);
	if (jar.size) headers.set("cookie", [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
	const res = await fetch(input, { ...init, headers });
	for (const c of res.headers.getSetCookie()) {
		const [pair, ...attrs] = c.split(";");
		const [name, value] = [pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1)];
		if (attrs.some((a) => /max-age=0/i.test(a.trim())) || value === "") jar.delete(name);
		else jar.set(name, value);
	}
	return res;
};

const client = createAuthClient({ baseURL: base, fetchOptions: { customFetchImpl: fetchWithJar } });
let failures = 0;
const check = (label, ok, detail) => {
	console.log(`${ok ? "ok  " : "FAIL"} ${label}${ok ? "" : ` ${JSON.stringify(detail)}`}`);
	if (!ok) failures++;
};

const email = `client-${Date.now()}@example.com`;
let r = await client.signUp.email({ email, password: "password1234", name: "Client" });
check("sign up", r.data?.user?.email === email && r.data.user.role === "member", r);

r = await client.getSession();
check("session after sign up", r.data?.user?.email === email, r);

r = await client.signOut();
check("sign out", r.data?.success === true, r);
r = await client.getSession();
check("no session after sign out", r.data === null, r);

r = await client.signIn.email({ email, password: "wrong-password" });
check("wrong password is refused", r.error?.status === 401 && r.error.code === "INVALID_EMAIL_OR_PASSWORD", r);

r = await client.signIn.email({ email, password: "password1234" });
check("sign in", r.data?.user?.email === email && typeof r.data.token === "string", r);

r = await client.updateUser({ name: "Renamed", image: "https://example.com/a.png" });
check("update user", r.data?.status === true, r);
r = await client.getSession();
check("updated profile in session", r.data?.user?.name === "Renamed" && r.data.user.image === "https://example.com/a.png", r);

r = await client.listSessions();
check("list sessions (sign-out ended the first)", Array.isArray(r.data) && r.data.length === 1, r);

r = await client.changePassword({ currentPassword: "password1234", newPassword: "password5678", revokeOtherSessions: true });
check("change password", typeof r.data?.token === "string", r);
r = await client.signIn.email({ email, password: "password5678" });
check("sign in with new password", r.data?.user?.email === email, r);

r = await client.requestPasswordReset({ email, redirectTo: "/reset" });
check("request password reset", r.data?.status === true, r);

r = await client.signUp.email({ email: "not-an-email", password: "password1234", name: "X" });
check("invalid email is a 400", r.error?.status === 400, r);

console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
