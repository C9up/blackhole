/**
 * The two middlewares, the provider and the configure hook inside AdonisJS,
 * where it differs from Ream. What every adapter shares runs in the
 * `ADAPTERS` loops of the other files.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import BlackholeProvider from "../../src/BlackholeProvider.js";
import { configure } from "../../src/configure.js";
import * as root from "../../src/index.js";
import { type BlackholeOptions, createBlackhole } from "../../src/index.js";
import {
	blackholeMiddleware,
	blackholeServerMiddleware,
} from "../../src/middleware.js";
import { stubsRoot } from "../../src/stubs.js";
import { type AdonisResponse, adonisContext } from "./support/adonis.js";
import { FakeSession } from "./support/ream.js";

const SECRET = "an-application-key-of-at-least-32-characters";
const DIRTY = '<p onclick="x()">hi<script>1</script></p>';

async function respond(
	route: (response: AdonisResponse) => void,
	options: BlackholeOptions = { csrf: false, xss: true },
): Promise<AdonisResponse> {
	const { ctx, response } = adonisContext({ bh: createBlackhole(options) });
	await blackholeMiddleware(ctx, () => route(response));
	return response;
}

describe("blackhole > AdonisJS > html bodies", () => {
	it("cleans an HTML string whose type is not decided yet", async () => {
		const response = await respond((res) => res.send(`\n ${DIRTY}`));
		expect(response.getBody()).toContain("hi");
		expect(response.getBody()).not.toMatch(/script|onclick/);
	});

	it("keeps the ETag switch the route chose", async () => {
		const response = await respond((res) => res.send(DIRTY, true));
		expect(response.content?.[1]).toBe(true);
	});

	it("cleans text the route declared as HTML, whatever it opens with", async () => {
		const response = await respond((res) =>
			res.header("Content-Type", "text/html").send(`x${DIRTY}`),
		);
		expect(response.getBody()).not.toMatch(/script|onclick/);
	});

	it("leaves everything that is not markup as it was sent", async () => {
		const json = { html: DIRTY };
		const buffer = Buffer.from(DIRTY);
		expect((await respond((res) => res.json(json))).getBody()).toBe(json);
		expect((await respond((res) => res.send(buffer))).getBody()).toBe(buffer);
		expect((await respond(() => {})).getBody()).toBeNull();
		const plain = await respond((res) =>
			res.header("content-type", "text/plain").send(DIRTY),
		);
		expect(plain.getBody()).toBe(DIRTY);
		const jsonp = await respond((res) => res.jsonp(DIRTY, "cb"));
		expect(jsonp.content).toEqual([DIRTY, false, "cb"]);
	});
});

describe("blackhole > AdonisJS > the request", () => {
	it("accepts a header Node hands over as an array", async () => {
		const { ctx, response } = adonisContext({
			bh: createBlackhole({ csrf: false }),
			headers: { "set-cookie": ["a=1", "b=2"] },
		});
		let ran = false;
		await blackholeMiddleware(ctx, () => {
			ran = true;
		});
		expect(ran).toBe(true);
		expect(response.statusCode).toBe(200);
	});

	it("sees the traversal the decoded url() hides, on the server tier", async () => {
		const { ctx, response } = adonisContext({
			bh: createBlackhole({ csrf: false }),
			target: "/files/%252e%252e/%252e%252e/etc/passwd",
		});
		let ran = false;
		await blackholeServerMiddleware(ctx, () => {
			ran = true;
		});
		expect(ran).toBe(false);
		expect(response.statusCode).toBe(400);
	});

	it("counts a request once when both middlewares run", async () => {
		const bh = createBlackhole({
			csrf: false,
			rateLimit: { max: 10, windowSeconds: 60 },
		});
		const { ctx, response } = adonisContext({ bh });
		await blackholeServerMiddleware(ctx, () =>
			blackholeMiddleware(ctx, () => {}),
		);
		expect(response.getHeader("x-ratelimit-remaining")).toBe("9");
	});
});

describe("blackhole > AdonisJS > the templates", () => {
	async function render(target = {}) {
		const viewLocals: Record<string, unknown> = {};
		const { ctx } = adonisContext({
			bh: createBlackhole({ secret: SECRET, csp: { enabled: true } }),
			session: new FakeSession(),
			viewLocals,
			...target,
		});
		await blackholeMiddleware(ctx, () => {});
		return { ctx, viewLocals };
	}
	/** Calls a shared helper as Edge does: on the template's state. */
	function callHelper(state: object, name: string): unknown {
		const helper: unknown = Reflect.get(state, name);
		if (typeof helper !== "function") throw new Error(`${name} is not shared`);
		return Reflect.apply(helper, state, []);
	}

	it("shares csrfToken, csrfField(), csrfMeta() and cspNonce", async () => {
		const { ctx, viewLocals } = await render();
		const html = { safe: (value: string) => ({ safe: value }) };
		const state = { ...viewLocals, html };
		const token = ctx.request.csrfToken;
		expect(token).toBeTruthy();
		expect(viewLocals.csrfToken).toBe(token);
		expect(viewLocals.cspNonce).toBe(ctx.response.nonce);
		expect(callHelper(state, "csrfField")).toEqual({
			safe: `<input type="hidden" name="_csrf" value="${token}">`,
		});
		expect(callHelper(state, "csrfMeta")).toEqual({
			safe: `<meta name="csrf-token" content="${token}">`,
		});
	});

	it("shares the new token after the session was regenerated", async () => {
		const session = new FakeSession();
		const viewLocals: Record<string, unknown> = {};
		const { ctx } = adonisContext({
			bh: createBlackhole({ secret: SECRET }),
			session,
			viewLocals,
		});
		let before: string | undefined;
		await blackholeMiddleware(ctx, () => {
			before = ctx.request.csrfToken;
			session.regenerate();
		});
		expect(ctx.request.csrfToken).not.toBe(before);
		expect(viewLocals.csrfToken).toBe(ctx.request.csrfToken);
	});
});

describe("blackhole > AdonisJS > the provider", () => {
	it("reports refused requests on the emitter AdonisJS binds", async () => {
		const events: string[] = [];
		const bindings = new Map<unknown, () => unknown>();
		const provider = new BlackholeProvider({
			container: {
				singleton: (token, factory) => bindings.set(token, factory),
				hasBinding: (token: string) => token === "emitter",
				make: async () => ({ emit: (event: string) => events.push(event) }),
			},
			config: { get: () => undefined },
		});
		provider.register();
		await provider.boot();
		const manager = bindings.get("blackhole.limiter")?.();
		expect(manager).toBeInstanceOf(root.LimiterManager);
		if (!(manager instanceof root.LimiterManager)) return;
		const tight = manager.define("tight", () =>
			manager.allowRequests(1).every("1 minute"),
		);
		const { ctx } = adonisContext({ bh: createBlackhole({ csrf: false }) });
		const run = () => Reflect.apply(tight, undefined, [ctx, async () => {}]);
		await run();
		await expect(run()).rejects.toThrow();
		expect(events).toEqual(["limit:exceeded"]);
		provider.shutdown();
	});
});

describe("blackhole > AdonisJS > node ace configure", () => {
	it("finds the hook at the root of the package", () => {
		expect(root.configure).toBe(configure);
		expect(root.stubsRoot).toBe(stubsRoot);
	});

	it("writes the config, the provider and both middlewares", async () => {
		const calls: unknown[] = [];
		await configure({
			createCodemods: async () => ({
				async makeUsingStub(_root, path) {
					calls.push(path);
				},
				async updateRcFile(update) {
					update({ addProvider: (path) => calls.push(path) });
				},
				async registerMiddleware(stack, middleware) {
					calls.push([stack, middleware]);
				},
			}),
		});
		expect(calls).toEqual([
			"config/blackhole_adonisjs.stub",
			"@c9up/blackhole/provider",
			["server", [{ path: "@c9up/blackhole/server_middleware" }]],
			["router", [{ path: "@c9up/blackhole/middleware" }]],
		]);
	});

	it("writes the same settings as Ream's stub, in a form its engine reads", () => {
		const settings = (name: string) =>
			readFileSync(join(stubsRoot, "config", name), "utf8")
				.split("export default")[1]
				?.split("\n")
				.filter((line) => !line.trim().startsWith("//"));
		const adonis = readFileSync(
			join(stubsRoot, "config/blackhole_adonisjs.stub"),
			"utf8",
		);
		expect(settings("blackhole_adonisjs.stub")).toEqual(
			settings("blackhole.stub"),
		);
		// A backtick ends the template literal the stub is compiled into.
		expect(adonis).not.toContain("`");
		expect(adonis).toContain("app.configPath('blackhole.ts')");
	});
});
