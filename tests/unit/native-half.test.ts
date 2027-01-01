/**
 * The shield run by Ream's native server must refuse what the middleware
 * refuses, with the same answer: one application is started twice, with and
 * without the native half, and both are sent the same requests.
 */

import { request as httpRequest } from "node:http";
import { type HyperServerLike, Ignitor } from "@c9up/ream";
import { createHyperServerFactory } from "@c9up/ream/bootstrap";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cspKeywords, nonceResolver } from "../../src/cspKeywords.js";
import { type BlackholeOptions, createBlackhole } from "../../src/index.js";
import BlackholeServerMiddleware from "../../src/server_middleware.js";

const secret = "a-secret-long-enough-for-the-engine-to-take-it";

interface Answer {
	status: number | undefined;
	headers: Record<string, unknown>;
	body: string;
}

/** Sent as written: `fetch` would resolve the `..` and `//` under test. */
function send(
	port: number,
	path: string,
	method = "GET",
	headers: Record<string, string> = {},
): Promise<Answer> {
	return new Promise((resolve, reject) => {
		const req = httpRequest(
			{ host: "127.0.0.1", port, path, method, headers, agent: false },
			(res) => {
				let body = "";
				res.setEncoding("utf8");
				res.on("data", (chunk) => {
					body += chunk;
				});
				res.on("end", () => {
					const { date: _date, ...rest } = res.headers;
					resolve({ status: res.statusCode, headers: rest, body });
				});
			},
		);
		req.on("error", reject);
		req.end();
	});
}

const running: Ignitor[] = [];
afterEach(async () => {
	vi.restoreAllMocks();
	await Promise.all(running.splice(0).map((ignitor) => ignitor.stop()));
});

async function start(options: BlackholeOptions, native: boolean) {
	const factory = createHyperServerFactory();
	let loaded = false;
	const serverFactory = (port: number, host: string): HyperServerLike => {
		const server = factory(port, host);
		const load = server.loadModule?.bind(server);
		server.loadModule =
			native && load
				? (file, config) => {
						load(file, config);
						loaded = true;
					}
				: undefined;
		return server;
	};
	const ignitor = new Ignitor({
		port: 0,
		host: "127.0.0.1",
		gracefulShutdown: false,
		serverFactory,
	});
	running.push(ignitor);
	const blackhole = createBlackhole({ secret, ...options });
	ignitor.routes((router) => {
		router.any("/*", ({ response }) => response.send("reached"));
	});
	ignitor.httpServer();
	ignitor
		.getServer()
		.use([async () => ({ default: BlackholeServerMiddleware })]);
	ignitor.getApp().container.singleton("blackhole", () => blackhole);
	await ignitor.start();
	return { port: await ignitor.port(), loaded };
}

/** A published Ream older than the native half runs the middleware alone. */
const supported =
	typeof createHyperServerFactory()(0).loadModule === "function";

describe.skipIf(!supported)("the native half of the server middleware", () => {
	const targets = [
		"/",
		"/a?b=1&c=2",
		"/a?tags[]=1&tags[]=2",
		"/a/../etc/passwd",
		"/a/%2e%2E/b",
		"/a/%2e./b",
		"/a/%252e%252e/b",
		"/a%zz/b",
		"/a?x=1&x=2",
		"/a?x=1&x[]=2",
		"/a?x.y=1&x[y]=2",
		"/a?%78=1&x=2",
		"/a?na+me=1&na%20me=2",
		"/a?caf%C3%A9=1&caf%C3%A9=2",
		"/a?%22=1&%22=2",
		"/a?%5C=1&%5C=2",
		"/a?l%0Ai=1&l%0Ai=2",
		"/a?%FF=1&%FF=2",
		"//?x=1&x=2",
		"/a?&&=&x",
	];

	const requests: [string, Record<string, string>][] = [
		["GET", {}],
		["GET", { "x-request-id": "an id, caf\u00e9" }],
		["HEAD", { "x-correlation-id": "another-id" }],
		["POST", { origin: "https://app.test", "x-request-id": "id" }],
		[
			"OPTIONS",
			{
				origin: "https://app.test",
				"access-control-request-method": "PUT",
			},
		],
	];

	const configs: [string, BlackholeOptions][] = [
		["the defaults", {}],
		["no CSP", { csp: { enabled: false } }],
		["no path check", { pathTraversal: false }],
		["no parameter check", { paramPollution: false }],
		["CORS", { cors: { origin: ["https://app.test"], credentials: true } }],
	];

	it.each(configs)(
		"answers as the middleware does: %s",
		async (_name, options) => {
			const handled = vi.spyOn(BlackholeServerMiddleware.prototype, "handle");
			const js = await start(options, false);
			const native = await start(options, true);
			expect([js.loaded, native.loaded]).toEqual([false, true]);

			for (const target of targets) {
				for (const [method, headers] of requests) {
					handled.mockClear();
					const expected = await send(js.port, target, method, headers);
					expect(handled).toHaveBeenCalledTimes(1);
					handled.mockClear();
					const answer = await send(native.port, target, method, headers);
					expect({ target, method, ...answer }).toEqual({
						target,
						method,
						...expected,
					});
					const refused = expected.status === 400;
					expect(handled).toHaveBeenCalledTimes(
						refused && method !== "OPTIONS" ? 0 : 1,
					);
				}
			}
		},
	);

	it("is not used when JavaScript has a part in the refusal", async () => {
		const limited = { rateLimit: { max: 5, windowSeconds: 60 } };
		expect((await start(limited, true)).loaded).toBe(false);
		const off = { pathTraversal: false, paramPollution: false };
		expect((await start(off, true)).loaded).toBe(false);

		cspKeywords.register("@assets", () => "https://cdn.test");
		const csp = { directives: { scriptSrc: ["'self'", "@assets"] } };
		expect((await start({ csp }, true)).loaded).toBe(false);
		cspKeywords.register("@nonce", () => "https://own.test");
		try {
			expect((await start({}, true)).loaded).toBe(false);
		} finally {
			cspKeywords.register("@nonce", nonceResolver);
		}
	});
});
