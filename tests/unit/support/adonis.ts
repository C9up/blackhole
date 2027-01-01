/**
 * An AdonisJS HTTP context as `@adonisjs/http-server` 9.4 builds it, for what
 * the middlewares touch. What sets it apart from Ream's:
 *
 * - `request.url()` is decoded and there is no `path()`: the target as the
 *   client sent it is only on Node's request;
 * - `headers()` is Node's own record, arrays included;
 * - there is no `ctx.store`;
 * - the body stays the value the route sent, there is no `setBody()`, and the
 *   content type is only decided when the response is written.
 */
import { BLACKHOLE_KEY } from "../../../src/BlackholeProvider.js";
import type { Blackhole } from "../../../src/index.js";
import type { ReamContext } from "../../../src/middleware.js";
import type { FakeSession } from "./ream.js";

export interface AdonisOptions {
	bh: Blackhole;
	method?: string;
	intended?: string;
	/** Path and query, as on the request line. */
	target?: string;
	headers?: Record<string, string | string[]>;
	body?: unknown;
	protocol?: string;
	host?: string | null;
	route?: { pattern: string };
	session?: FakeSession;
	/** What `ctx.view.share()` was given is merged in here. */
	viewLocals?: Record<string, unknown>;
}

type Content = [body: unknown, generateEtag: boolean, jsonpCallback?: string];

export class AdonisResponse {
	nonce?: string;
	statusCode = 200;
	content?: Content;
	readonly headers: Record<string, string | string[]> = {};

	getBody(): unknown {
		return this.content ? this.content[0] : null;
	}
	send(body: unknown, generateEtag = false): void {
		this.content = [body, generateEtag];
	}
	json(body: unknown, generateEtag = false): void {
		this.content = [body, generateEtag];
	}
	jsonp(body: unknown, callback: string): void {
		this.content = [body, false, callback];
	}
	status(code: number): this {
		this.statusCode = code;
		return this;
	}
	getHeader(name: string): string | string[] | undefined {
		return this.headers[name.toLowerCase()];
	}
	header(name: string, value: string): this {
		this.headers[name.toLowerCase()] = value;
		return this;
	}
	cookie(name: string, value: string): this {
		return this.plainCookie(name, value);
	}
	plainCookie(name: string, value: string): this {
		const set = this.headers["set-cookie"] ?? [];
		this.headers["set-cookie"] = [
			...(Array.isArray(set) ? set : [set]),
			`${name}=${value}`,
		];
		return this;
	}
}

export function adonisContext(options: AdonisOptions): {
	ctx: ReamContext;
	response: AdonisResponse;
} {
	const target = options.target ?? "/";
	const at = target.indexOf("?");
	const pathname = at === -1 ? target : target.slice(0, at);
	const query = at === -1 ? "" : target.slice(at + 1);
	const headers = options.headers ?? {};
	const response = new AdonisResponse();
	const locals = options.viewLocals;
	const ctx: ReamContext & { session?: FakeSession; view?: object } = {
		containerResolver: {
			async make(token: string) {
				if (token === BLACKHOLE_KEY) return options.bh;
				throw new Error(`No binding for ${token}`);
			},
		},
		route: options.route,
		session: options.session,
		view: locals && {
			share: (values: object) => Object.assign(locals, values),
		},
		request: {
			request: { url: target },
			method: () => options.method ?? "GET",
			intended: () => options.intended ?? options.method ?? "GET",
			url(withQuery?: boolean) {
				const decoded = decodeURI(pathname);
				return withQuery && query ? `${decoded}?${query}` : decoded;
			},
			header(name: string) {
				const value = headers[name.toLowerCase()];
				return Array.isArray(value) ? value.join(",") : value;
			},
			headers: () => headers,
			body: () => options.body ?? {},
			ip: () => "203.0.113.7",
			protocol: () => options.protocol ?? "http",
			host: () =>
				options.host === undefined
					? typeof headers.host === "string"
						? headers.host
						: null
					: options.host,
		},
		response,
	};
	return { ctx, response };
}
