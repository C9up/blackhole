/**
 * What crosses into the engine per request: nothing when the engine has
 * nothing left to decide, and exactly what it decides otherwise. The verdicts
 * are the engine's own either way.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { createBlackhole } from "../../src/index.js";
import { isShieldClear } from "../../src/shieldClear.js";
import {
	hasFunctions,
	loadNativeBinary,
} from "../../src/vendor/nativeBinary.js";

interface NativeEngine {
	check(...args: unknown[]): unknown;
}
interface NativeModule {
	Blackhole: {
		new (...args: unknown[]): NativeEngine;
		prototype: NativeEngine;
	};
}

// The binary of the platform the tests run on: the same instance `src` loads,
// so a spy on its prototype sees the calls `createBlackhole` makes.
const attempt = loadNativeBinary((value): value is NativeModule =>
	hasFunctions(value, ["Blackhole"]),
);
if (!attempt.loaded) throw new Error("the engine binary is not built");
const native = attempt.binary;

afterEach(() => {
	vi.restoreAllMocks();
});

/** The engine as it is built for `createBlackhole({ csrf: false })`. */
function engine(max?: number): NativeEngine {
	return new native.Blackhole(
		false,
		max,
		max === undefined ? undefined : 60,
		true,
		true,
		[],
		[],
		undefined,
		[],
		[],
		undefined,
		undefined,
	);
}

describe("blackhole > what the shield recognises as clear", () => {
	it("clears a plain path and a query of distinct plain keys", () => {
		expect(isShieldClear("/json", undefined)).toBe(true);
		expect(isShieldClear("/json", "")).toBe(true);
		expect(isShieldClear("/posts/42", "page=2&sort=asc")).toBe(true);
		expect(isShieldClear("/posts", "?page=2&sort=asc")).toBe(true);
		expect(isShieldClear("/x", "flag&other=1&=skipped")).toBe(true);
	});

	it("leaves every doubt to the engine", () => {
		for (const path of [
			"/a/../b",
			"/a/%2e%2e/b",
			"/a/%2E./b",
			"/a/.%2e/b",
			"/a/%252e%252e/b",
			"/caf%C3%A9",
		]) {
			expect(isShieldClear(path, ""), path).toBe(false);
		}
		for (const query of [
			"role=user&role=admin",
			"?role=user&role=admin",
			"a&a",
			"a=1&b=2&a=3",
			"a[]=1&a=2",
			"a.b=1&a[b]=2",
			"a+b=1&a%20b=2",
			"tags[]=a&tags[]=b",
			"a%5Bb%5D=1",
		]) {
			expect(isShieldClear("/", query), query).toBe(false);
		}
	});

	it("agrees with the engine on every case it clears or doubts", () => {
		const reference = engine();
		const paths = ["/json", "/a/../b", "/a/%2e./b", "/a/%252e%252e", "/ok%20x"];
		const queries = [
			"",
			"a=1",
			"a=1&b=2",
			"a=1&a=2",
			"?a=1&a=2",
			"a[]=1&a[]=2",
			"a[0]=1&a[1]=2",
			"a.b=1&a[b]=2",
			"a+b=1&a%20b=2",
			"x&y&x",
			"=1&=2",
		];
		for (const path of paths) {
			for (const query of queries) {
				const verdict = reference.check(
					"GET",
					path,
					query,
					"{}",
					"",
					"1.2.3.4",
					undefined,
					["shield"],
				);
				if (isShieldClear(path, query)) {
					expect(verdict, `${path} ?${query}`).toMatchObject({ allowed: true });
				}
			}
		}
	});
});

describe("blackhole > the engine is asked only what it decides", () => {
	it("does not cross for a request the shield clears and no limiter counts", () => {
		const spy = vi.spyOn(native.Blackhole.prototype, "check");
		const bh = createBlackhole({ csrf: false });
		const result = bh.check({
			method: "GET",
			path: "/json",
			query: "",
			headers: { host: "app.test" },
			remoteAddr: "1.2.3.4",
			checks: ["rateLimit", "shield"],
		});
		expect(result).toEqual({ allowed: true, csrfEnforced: false });
		expect(spy).not.toHaveBeenCalled();
	});

	it("still asks the engine to judge a doubtful request, and refuses it", () => {
		const spy = vi.spyOn(native.Blackhole.prototype, "check");
		const bh = createBlackhole({ csrf: false });
		const traversal = bh.check({
			method: "GET",
			path: "/a/%2e%2e/b",
			headers: {},
			checks: ["rateLimit", "shield"],
		});
		const pollution = bh.check({
			method: "GET",
			path: "/",
			query: "role=user&role=admin",
			headers: {},
			checks: ["rateLimit", "shield"],
		});
		expect(spy).toHaveBeenCalledTimes(2);
		expect(traversal).toMatchObject({ allowed: false, status: 400 });
		expect(traversal.body).toContain("E_BLACKHOLE_PATH_TRAVERSAL");
		expect(pollution).toMatchObject({ allowed: false, status: 400 });
		expect(pollution.body).toContain("E_BLACKHOLE_PARAMETER_POLLUTION");
	});

	it("keeps a refusal the engine would give with the guards turned off", () => {
		const bh = createBlackhole({
			csrf: false,
			pathTraversal: false,
			paramPollution: false,
		});
		const spy = vi.spyOn(native.Blackhole.prototype, "check");
		const result = bh.check({
			method: "GET",
			path: "/a/../b",
			query: "a=1&a=2",
			headers: {},
			checks: ["shield"],
		});
		expect(result.allowed).toBe(true);
		expect(spy).not.toHaveBeenCalled();
	});

	it("crosses once for the in-process limiter, without serialising headers", () => {
		const spy = vi.spyOn(native.Blackhole.prototype, "check");
		const bh = createBlackhole({
			csrf: false,
			rateLimit: { max: 3, windowSeconds: 60 },
		});
		const result = bh.check({
			method: "GET",
			path: "/json",
			query: "",
			headers: { host: "app.test", cookie: "a=b" },
			remoteAddr: "1.2.3.4",
			checks: ["rateLimit", "shield"],
		});
		expect(result.allowed).toBe(true);
		expect(result.rateLimit).toMatchObject({ limit: 3, remaining: 2 });
		expect(spy).toHaveBeenCalledTimes(1);
		const args = spy.mock.calls[0] ?? [];
		expect(args[3]).toBe("{}");
		expect(args[7]).toEqual(["rateLimit"]);
	});

	it("does not ask the engine to count when the store counts in JS", () => {
		const spy = vi.spyOn(native.Blackhole.prototype, "check");
		const bh = createBlackhole({
			csrf: false,
			rateLimit: {
				max: 1,
				windowSeconds: 60,
				store: { increment: async () => ({ count: 1, resetSeconds: 60 }) },
			},
		});
		const result = bh.check({
			method: "GET",
			path: "/json",
			headers: {},
			remoteAddr: "1.2.3.4",
			checks: ["rateLimit", "shield"],
		});
		expect(result.allowed).toBe(true);
		expect(spy).not.toHaveBeenCalled();
	});

	it("serialises the headers when CSRF is asked, and still enforces it", () => {
		const spy = vi.spyOn(native.Blackhole.prototype, "check");
		const bh = createBlackhole({ secret: "test-app-key-32-bytes-long-aaaaaa" });
		const result = bh.check({
			method: "POST",
			path: "/pay",
			headers: { host: "app.test", origin: "https://evil.test" },
			remoteAddr: "1.2.3.4",
		});
		expect(result).toMatchObject({ allowed: false, status: 403 });
		expect(spy).toHaveBeenCalledTimes(1);
		const args = spy.mock.calls[0] ?? [];
		expect(args[3]).toContain("evil.test");
		expect(args[7]).toEqual(["csrf"]);
	});
});

describe("blackhole > the in-process limiter, through the lean call", () => {
	it("admits exactly `max` of concurrent requests, then refuses with the backoff headers", async () => {
		const bh = createBlackhole({
			csrf: false,
			rateLimit: { max: 5, windowSeconds: 60 },
		});
		const results = await Promise.all(
			Array.from({ length: 20 }, async () =>
				bh.check({
					method: "GET",
					path: "/json",
					headers: {},
					remoteAddr: "9.9.9.9",
					checks: ["rateLimit", "shield"],
				}),
			),
		);
		const allowed = results.filter((r) => r.allowed);
		const refused = results.filter((r) => !r.allowed);
		expect(allowed).toHaveLength(5);
		expect(refused).toHaveLength(15);
		expect(refused[0]).toMatchObject({ status: 429 });
		expect(refused[0]?.headers).toMatchObject({
			"X-RateLimit-Limit": "5",
			"X-RateLimit-Remaining": "0",
		});
		expect(refused[0]?.headers?.["Retry-After"]).toBeDefined();
	});

	it("counts each client under its own key", () => {
		const bh = createBlackhole({
			csrf: false,
			rateLimit: { max: 1, windowSeconds: 60 },
		});
		const ask = (addr: string) =>
			bh.check({
				method: "GET",
				path: "/",
				headers: {},
				remoteAddr: addr,
				checks: ["rateLimit"],
			}).allowed;
		expect(ask("1.1.1.1")).toBe(true);
		expect(ask("1.1.1.1")).toBe(false);
		expect(ask("2.2.2.2")).toBe(true);
	});

	it("still refuses a request that has no address, as the engine does", () => {
		const bh = createBlackhole({
			csrf: false,
			rateLimit: { max: 1, windowSeconds: 60 },
		});
		const result = bh.check({
			method: "GET",
			path: "/",
			headers: {},
			checks: ["rateLimit"],
		});
		expect(result).toMatchObject({ allowed: false, status: 400 });
		expect(result.body).toContain("E_BLACKHOLE_MISSING_IP");
	});
});
