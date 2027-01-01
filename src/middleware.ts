/**
 * Blackhole middleware — Ream and AdonisJS adapter.
 *
 * Both hand a middleware the same `HttpContext`, a few members apart; each is
 * read by the shape that is there, and neither framework is imported.
 *
 * Resolves the `Blackhole` instance from the IoC container (registered by
 * `BlackholeProvider` from `config/blackhole.ts`). No inline config —
 * same pattern as Warden, Atlas, etc. The security pipeline itself lives in
 * `./core` and is shared with the Express / Fastify adapters.
 *
 * @example
 *   // config/blackhole.ts
 *   import { defineConfig } from '@c9up/blackhole'
 *   export default defineConfig({ csrf: true, rateLimit: { max: 100, windowSeconds: 60 } })
 *
 *   // start/kernel.ts — after the session middleware: tokens are bound to it
 *   router.use([
 *     () => import('@c9up/ream/session_middleware'),
 *     () => import('@c9up/blackhole/middleware'),
 *   ])
 */

import { randomBytes } from "node:crypto";
import { BLACKHOLE_KEY } from "./BlackholeProvider.js";
import {
	appendVaryValue,
	type CoreRequest,
	type CsrfOutcomeCookie,
	csrfBodyString,
	flattenHeaders,
	rawPathOf,
	runCsrfPhase,
	runGuardPhase,
	runResponsePhase,
	runStoreRateLimit,
	TRUSTED_HTML_FLAG,
} from "./core.js";
import { E_BAD_CSRF_TOKEN, E_BLACKHOLE_NOT_REGISTERED } from "./errors.js";
import {
	type Blackhole,
	type BlackholeOptions,
	createBlackhole,
	type EngineCheck,
} from "./index.js";

/**
 * Per-request IoC resolver Ream exposes as `ctx.containerResolver` (Adonis
 * idiom). Blackhole resolves its `Blackhole` instance through this — reading
 * from the context it is HANDED — so the package never imports `@c9up/ream` at
 * runtime and stays framework-agnostic. A host that provides none (non-Ream, or
 * a misconfigured kernel) yields no resolution and the middleware throws.
 */
export interface ContainerResolver {
	make(token: string): Promise<unknown>;
}

/** The per-request store (Ream's `ctx.store`). */
export interface RequestStore {
	set(key: string, value: unknown): unknown;
	get?(key: string): unknown;
}

/**
 * Structural subset of the `HttpContext` of Ream, and of AdonisJS, that the
 * adapter needs. Kept narrow + permissive (readonly headers, broad return
 * types) so the real classes satisfy this shape without further casting. What
 * only one of the two has is optional.
 *
 * The Blackhole instance is resolved from `ctx.containerResolver` (Ream's
 * per-request IoC resolver), NOT by importing the app singleton — that keeps
 * blackhole agnostic of `@c9up/ream` at runtime.
 */
export interface ReamContext {
	/**
	 * Per-request IoC resolver (Ream's `ctx.containerResolver`). Blackhole
	 * resolves its `Blackhole` instance through it — agnostic, no `@c9up/ream`
	 * import.
	 */
	containerResolver?: ContainerResolver;
	/**
	 * The matched route (Ream's `ctx.route`). `csrf.exceptRoutes` entries are
	 * compared with its pattern.
	 */
	route?: { pattern: string } | null;
	request: {
		method(): string;
		/**
		 * The method on the request line, whatever `_method` says (Ream's
		 * `request.intended()`). The CSRF decision is taken on it.
		 */
		intended?(): string;
		url(full?: boolean): string;
		/** The path as the client sent it. Absent on AdonisJS. */
		path?(): string;
		/**
		 * Node's request (AdonisJS's `request.request`), whose `url` is the target
		 * as the client sent it. Read where there is no `path()`: `url()` is
		 * decoded there, which hides what the path-traversal check looks for.
		 */
		request?: { url?: string };
		header(name: string): string | undefined;
		headers(): Readonly<Record<string, string | string[] | undefined>>;
		body(): unknown;
		ip(): string;
		/** `http` / `https`, trusted-proxy aware (Ream's `request.protocol()`). */
		protocol?(): string;
		/**
		 * `host[:port]`, trusted-proxy aware (Ream's `request.host()`) — the
		 * same resolution as `protocol()`, so the CSRF origin check compares an
		 * Origin with one consistent view of the request.
		 */
		host?(): string | null;
		/** CSRF token for this request (Adonis idiom: `request.csrfToken`). Seeded by the middleware. */
		csrfToken?: string;
		/**
		 * `true` only when CSRF was enforced+validated for this request. Consumers
		 * that must fail-close on CSRF (e.g. an admin write route) read this — a
		 * seeded `csrfToken` is NOT proof of verification.
		 */
		csrfProtected?: boolean;
	};
	/**
	 * Per-request store — the CSRF token is published here for templating
	 * (inker `csrfField()`), and `trustedHtml: true` read back: the response's
	 * HTML is the application's own page, which the `xss` pass leaves alone.
	 * AdonisJS has none: the middleware gives the context one.
	 */
	store?: RequestStore;
	response: {
		/** CSP nonce for this request (Adonis idiom: `response.nonce`). Seeded by the middleware when CSP uses `@nonce`. */
		nonce?: string;
		status(code: number): unknown;
		json(data: unknown): void;
		send(data: unknown, generateEtag?: boolean): void;
		header(name: string, value: string): unknown;
		cookie(
			name: string,
			value: string,
			options?: Record<string, unknown>,
		): unknown;
		/**
		 * Unsigned cookie (Ream `plainCookie`). The XSRF-TOKEN is already an HMAC
		 * signed double-submit token, so it must NOT be re-signed by the host's
		 * default `cookie()` — the browser must read the raw value back for the
		 * double-submit check.
		 */
		plainCookie(
			name: string,
			value: string,
			options?: Record<string, unknown>,
		): unknown;
		/** The body as it stands: serialised on Ream, the value sent on AdonisJS. */
		getBody(): unknown;
		getHeader(name: string): string | string[] | number | undefined;
		/** Replaces the serialised body. Absent on AdonisJS. */
		setBody?(body: string): void;
		/** What AdonisJS will write: the value, its ETag switch, the JSONP callback. */
		content?: readonly [
			body: unknown,
			generateEtag: boolean,
			jsonpCallback?: string,
		];
	};
}

type ReamNext = () => Promise<void> | void;

function isBlackhole(value: unknown): value is Blackhole {
	return (
		typeof value === "object" &&
		value !== null &&
		"check" in value &&
		typeof value.check === "function"
	);
}

/** The contexts that came without a store of their own. */
const storeless = new WeakSet<object>();

/** The request's store; a context that has none (AdonisJS) is given one. */
function storeOf(ctx: ReamContext): RequestStore {
	if (ctx.store === undefined) {
		ctx.store = new Map<string, unknown>();
		storeless.add(ctx);
	}
	return ctx.store;
}

/** A response header as one string, `""` when it is not set. */
function responseHeader(ctx: ReamContext, name: string): string {
	const value = ctx.response.getHeader(name);
	if (value === undefined) return "";
	return Array.isArray(value) ? value.join(", ") : String(value);
}

/**
 * The protective headers (CSP, HSTS, nosniff…) on whatever this response turns
 * out to be. Set on the refusals too — a 403 or a 429 is still a page a
 * browser renders — and before the handler runs, so a response the exception
 * handler builds after a throw carries them as well.
 *
 * The set also goes in the request store (`securityHeaders`): a view layer
 * with headers of its own (photon) reads there that this set was decided, so
 * a header left out (`frameOptions: false`) is not one it should add back.
 */
function applySecurityHeaders(
	ctx: ReamContext,
	bh: Blackhole,
	nonce?: string,
): void {
	const headers = bh.securityHeaders(nonce, {
		request: ctx.request,
		response: ctx.response,
	});
	for (const [name, value] of Object.entries(headers)) {
		ctx.response.header(name, value);
	}
	storeOf(ctx).set("securityHeaders", headers);
}

/** Append `value` to the context's `Vary` header (dedup, via the shared helper). */
function appendVary(ctx: ReamContext, value: string): void {
	const next = appendVaryValue(responseHeader(ctx, "vary"), value);
	ctx.response.header("vary", next);
}

/** The `Blackhole` the provider registered, from the request's own resolver. */
export async function resolveBlackhole(
	container: ContainerResolver | undefined,
): Promise<Blackhole> {
	// Resolve the Blackhole instance from the request's IoC resolver
	// (`ctx.containerResolver`, Adonis idiom) — reading from the context Ream
	// hands us, NOT by importing `@c9up/ream/services/app`. That keeps blackhole
	// framework-agnostic at runtime while still builds standalone.
	const resolved = await container?.make(BLACKHOLE_KEY);
	if (!isBlackhole(resolved)) {
		throw new E_BLACKHOLE_NOT_REGISTERED();
	}
	return resolved;
}

/**
 * Requests the server-tier middleware already guarded, so the router-tier one
 * runs only what is left — and the limiter counts each request once.
 */
const guardedByServer = new WeakMap<object, Blackhole>();

/**
 * The guard phase on a Ream context: the rate limit (the distributed store in
 * JS, or the engine's counter) when `checks` has it, the shield, and CORS.
 * Answers a refusal or a preflight itself and returns `true`; otherwise sets
 * the CORS, budget and protective headers and returns `false`.
 */
async function guard(
	ctx: ReamContext,
	bh: Blackhole,
	checks: EngineCheck[],
): Promise<boolean> {
	// Rate-limit key: the configured `keyFor(ctx)` (per-user / per-route) or the
	// client IP by default. Used both as the distributed-store key and as the
	// key the in-process Rust counter buckets on (passed as `remoteAddr`).
	const countHere = checks.includes("rateLimit");
	const rateLimitKey = countHere ? bh.rateLimitKey(ctx) : "";

	// Distributed store path: count + decide in JS (Redis, etc.) so the limit is
	// shared across instances — the Rust in-process counter is off in this mode.
	if (countHere && bh.hasRateLimitStore()) {
		const counted = await runStoreRateLimit(bh, rateLimitKey);
		if (counted.kind === "reject") {
			for (const [name, value] of Object.entries(counted.headers ?? {})) {
				ctx.response.header(name, value);
			}
			applySecurityHeaders(ctx, bh);
			ctx.response.status(counted.status);
			ctx.response.json(counted.body);
			return true;
		}
		// Allowed: surface the budget on the successful response below.
		for (const [name, value] of Object.entries(counted.headers)) {
			ctx.response.header(name, value);
		}
	}

	const outcome = runGuardPhase(bh, coreRequest(ctx, rateLimitKey), checks);
	if (outcome.kind === "reject") {
		// Rate-limit rejections carry Retry-After / X-RateLimit-* so clients back off.
		for (const [name, value] of Object.entries(outcome.headers ?? {})) {
			ctx.response.header(name, value);
		}
		applySecurityHeaders(ctx, bh);
		// Two-step: `.status(...).json(...)` chaining relies on a self-typed
		// return the structural interface can't express. Splitting is equivalent.
		ctx.response.status(outcome.status);
		ctx.response.json(outcome.body);
		return true;
	}
	if (outcome.varyOrigin) appendVary(ctx, "Origin");
	if (outcome.kind === "preflight") {
		for (const [name, value] of Object.entries(outcome.headers)) {
			ctx.response.header(name, value);
		}
		applySecurityHeaders(ctx, bh);
		ctx.response.status(outcome.status);
		ctx.response.send("");
		return true;
	}
	for (const [name, value] of Object.entries(outcome.corsHeaders)) {
		ctx.response.header(name, value);
	}
	// Success-path X-RateLimit-* from the in-process limiter (store path already
	// set them above). Parity with @adonisjs/limiter (budget on every response).
	for (const [name, value] of Object.entries(outcome.rateLimitHeaders ?? {})) {
		ctx.response.header(name, value);
	}
	applySecurityHeaders(ctx, bh);
	return false;
}

/** Where the session keeps the secret its CSRF tokens are bound to. */
const CSRF_SECRET_SESSION_KEY = "csrf-secret";

/** The request's session, as far as its CSRF secret is concerned. */
interface CsrfSession {
	/** The secret the session's tokens are bound to, created on first use. */
	secret(): string;
	/** A new secret: every token bound to the previous one is refused from now on. */
	rotate(): string;
	/** The session's id, which changes when the host regenerates the session. */
	id(): unknown;
}

/**
 * The request's session (`ctx.session`, read structurally), or `undefined`
 * when the request has none — no session middleware, or one registered after
 * this one. Whether that is acceptable is `csrf.session`'s call, made in the
 * CSRF phase.
 *
 * Binding the token to the session is what makes a leaked token worthless
 * elsewhere: issued under one session's secret, it is refused under any
 * other, and it dies with the session that holds the secret.
 */
function csrfSessionOf(ctx: ReamContext): CsrfSession | undefined {
	const session: unknown = Reflect.get(Object(ctx), "session");
	if (typeof session !== "object" || session === null) return undefined;
	const get: unknown = Reflect.get(session, "get");
	const put: unknown = Reflect.get(session, "put");
	if (typeof get !== "function" || typeof put !== "function") return undefined;
	const rotate = (): string => {
		const secret = randomBytes(32).toString("base64url");
		Reflect.apply(put, session, [CSRF_SECRET_SESSION_KEY, secret]);
		return secret;
	};
	return {
		secret() {
			const stored: unknown = Reflect.apply(get, session, [
				CSRF_SECRET_SESSION_KEY,
			]);
			return typeof stored === "string" && stored.length > 0
				? stored
				: rotate();
		},
		rotate,
		id: () => Reflect.get(session, "sessionId"),
	};
}

/** Add `locals` to the request's view (`ctx.view`), when the host has one. */
function shareWithView(ctx: ReamContext, locals: Record<string, unknown>) {
	const view: unknown = Reflect.get(Object(ctx), "view");
	const share: unknown = Reflect.get(Object(view), "share");
	if (typeof share === "function") Reflect.apply(share, view, [locals]);
}

/**
 * Markup a template prints as it is: wrapped by the template's own
 * `html.safe` (Edge), found on the state a helper is called on.
 */
function safeMarkup(state: unknown, markup: string): unknown {
	const html: unknown = Reflect.get(Object(state), "html");
	const safe: unknown = Reflect.get(Object(html), "safe");
	return typeof safe === "function"
		? Reflect.apply(safe, html, [markup])
		: markup;
}

/**
 * `csrfToken`, `csrfField()` and `csrfMeta()` in the templates, as AdonisJS's
 * shield shares them. Only for a host without a request store: with one
 * (Ream), the view layer has its own helpers and reads the token there.
 */
function shareCsrfHelpers(ctx: ReamContext, csrfToken: string): void {
	if (!storeless.has(ctx)) return;
	shareWithView(ctx, {
		csrfToken,
		csrfField(this: unknown) {
			return safeMarkup(
				this,
				`<input type="hidden" name="_csrf" value="${csrfToken}">`,
			);
		},
		csrfMeta(this: unknown) {
			return safeMarkup(
				this,
				`<meta name="csrf-token" content="${csrfToken}">`,
			);
		},
	});
}

/**
 * Hand the request its CSRF token: `request.csrfToken`, the store (for
 * templating), and the readable cookie when one is to be set.
 */
function seedCsrfToken(
	ctx: ReamContext,
	token: string,
	cookie: CsrfOutcomeCookie | undefined,
): void {
	ctx.request.csrfToken = token;
	storeOf(ctx).set("csrfToken", token);
	shareCsrfHelpers(ctx, token);
	if (cookie === undefined) return;
	// plainCookie: the XSRF token is already HMAC-signed by blackhole; the
	// browser must read the raw value for the double-submit check, so it must
	// not be re-signed by the host's default (signing) `cookie()`.
	ctx.response.plainCookie(
		cookie.name,
		cookie.value,
		// `encode: false`: the browser reads this cookie and echoes it in a
		// header for the double-submit check, so both sides must see the SAME
		// bytes. A packed envelope would be echoed packed and never match.
		{ ...cookie.options, encode: false },
	);
}

/**
 * The session was regenerated while the request ran — a login or a logout.
 * Its data survives a regeneration, the CSRF secret included, so without this
 * a token issued before the boundary stayed valid after it. The secret is
 * replaced, and the response carries a token bound to the new one.
 *
 * NAMED DEVIATION: the upstream guard keeps one secret for the life of the
 * session; blackhole turns it over at every regeneration.
 */
function rotateCsrfSecret(
	ctx: ReamContext,
	bh: Blackhole,
	session: CsrfSession,
): void {
	const token = bh.generateCsrfToken(session.rotate());
	const { name, options } = bh.csrfCookie();
	seedCsrfToken(
		ctx,
		token,
		bh.xsrfCookieEnabled() ? { name, value: token, options } : undefined,
	);
}

/** The path and the full target of the request, as the client sent them. */
function targetOf(request: ReamContext["request"]): {
	path: string;
	url: string;
} {
	const url = request.url(true);
	if (request.path !== undefined) return { path: request.path(), url };
	const sent = request.request?.url ?? url;
	return { path: rawPathOf(sent), url: sent };
}

/**
 * The engine's view of the request. `csrf` carries what only the CSRF check
 * reads — the session binding and the body's `_csrf` field; the guard phase,
 * and a request under `csrf: false`, are described without the body.
 */
function coreRequest(
	ctx: ReamContext,
	remoteAddr: string,
	csrf?: { binding: string | undefined },
): CoreRequest {
	return {
		method: ctx.request.method(),
		wireMethod: ctx.request.intended?.(),
		...targetOf(ctx.request),
		headers: flattenHeaders(ctx.request.headers()),
		// The host's body parser has already run, so a server-rendered form arrives
		// as an object — the raw urlencoded string the engine would scan for
		// `_csrf` no longer exists. Rebuild the field, as the other adapters do.
		body: csrf ? csrfBodyString(ctx.request.body()) : undefined,
		remoteAddr,
		protocol: ctx.request.protocol?.(),
		host: ctx.request.host?.() ?? undefined,
		csrfBinding: csrf?.binding,
		routePattern: ctx.route?.pattern,
		context: ctx,
	};
}

/** The body the response phase works on, and how to put another in its place. */
interface ResponseText {
	body: string;
	contentType: string;
	replace(body: string): void;
}

/**
 * The response's text and its type, as they will go out.
 *
 * On AdonisJS the body is still the value the route sent, and the type is
 * only decided when it is written — so an HTML string has no content type
 * yet. It is decided here the same way: text that opens with `<` is HTML.
 * A body that is not text (an object, a buffer, a stream) is not markup to
 * sanitize, and neither is a JSONP answer, served as a script.
 */
function responseTextOf(ctx: ReamContext): ResponseText {
	const { response } = ctx;
	const body = response.getBody();
	const declared = responseHeader(ctx, "content-type");
	if (response.setBody !== undefined) {
		return {
			body: typeof body === "string" ? body : "",
			contentType: declared,
			replace: (next) => response.setBody?.(next),
		};
	}
	const [, generateEtag, jsonpCallback] = response.content ?? [];
	if (typeof body !== "string" || jsonpCallback !== undefined) {
		return { body: "", contentType: declared, replace() {} };
	}
	return {
		body,
		contentType:
			declared ||
			(body.trimStart().startsWith("<") ? "text/html" : "text/plain"),
		replace: (next) => response.send(next, generateEtag),
	};
}

/**
 * The server-tier half: the rate limit, the shield and CORS, for every
 * request — a route that does not exist included, whose 404 is raised before
 * any router middleware runs. The rate limit waits for the router-tier half
 * when `rateLimit.keyFor` is set: it may read what a router middleware sets,
 * such as the authenticated user.
 */
export async function blackholeServerMiddleware(
	ctx: ReamContext,
	next: ReamNext,
): Promise<void> {
	const bh = await resolveBlackhole(ctx.containerResolver);
	const checks: EngineCheck[] = bh.rateLimitKeyedByRequest()
		? ["shield"]
		: ["rateLimit", "shield"];
	if (await guard(ctx, bh, checks)) return;
	guardedByServer.set(ctx, bh);
	await next();
}

export async function blackholeMiddleware(ctx: ReamContext, next: ReamNext) {
	// The instance the server tier resolved for this very request, when it ran:
	// asking the container again returned the same one.
	const guardedWith = guardedByServer.get(ctx);
	const bh = guardedWith ?? (await resolveBlackhole(ctx.containerResolver));

	// Alone, this middleware runs every check. After the server-tier one, only
	// what that one left: CSRF, and the rate limit when it is keyed per request.
	const afterServer = guardedWith !== undefined;
	const countHere = !afterServer || bh.rateLimitKeyedByRequest();
	if (!afterServer) {
		if (await guard(ctx, bh, ["rateLimit", "shield"])) return;
	} else if (countHere) {
		if (await guard(ctx, bh, ["rateLimit"])) return;
	}

	// With CSRF off the session is left alone: no secret is written into it.
	const session = bh.csrfEnabled() ? csrfSessionOf(ctx) : undefined;
	const sessionId = session?.id();
	const outcome = runCsrfPhase(
		bh,
		coreRequest(
			ctx,
			"",
			bh.csrfEnabled() ? { binding: session?.secret() } : undefined,
		),
	);
	if (outcome.kind === "reject") {
		applySecurityHeaders(ctx, bh);
		if (isBadCsrfBody(outcome.body)) {
			// As upstream: the exception handler renders it, inside the chain,
			// so the session middleware still commits the flash the redirect
			// back carries. An application can catch or customise it there.
			throw new E_BAD_CSRF_TOKEN();
		}
		ctx.response.status(outcome.status);
		ctx.response.json(outcome.body);
		return;
	}

	// Pass: seed the CSRF token (both `request.csrfToken` and `ctx.store` for
	// templating), the XSRF-TOKEN cookie, and the CSP nonce.
	if (outcome.csrfToken !== undefined) {
		seedCsrfToken(ctx, outcome.csrfToken, outcome.setCookie);
	}
	// The enforce signal (fail-close), distinct from the seeded token above: `true`
	// only when CSRF was enabled, guarded, non-excepted, AND validated. NOT mirrored
	// to `ctx.store` — the store's token is for the ALS-based inker `csrfField()`.
	ctx.request.csrfProtected = outcome.csrfProtected;
	if (outcome.cspNonce) {
		ctx.response.nonce = outcome.cspNonce;
		storeOf(ctx).set("cspNonce", outcome.cspNonce);
		// Share it with the request's view, as AdonisJS's shield does, so a
		// migrated template writes `<script nonce="{{ cspNonce }}">` — a VALUE,
		// not a call. A no-op when the app has no template layer.
		shareWithView(ctx, { cspNonce: outcome.cspNonce });
	}

	applySecurityHeaders(ctx, bh, outcome.cspNonce);

	await next();

	if (session !== undefined && session.id() !== sessionId) {
		rotateCsrfSecret(ctx, bh, session);
	}

	const sent = responseTextOf(ctx);
	const { headers, body } = runResponsePhase(bh, {
		body: sent.body,
		contentType: sent.contentType,
		cspNonce: outcome.cspNonce,
		target: { request: ctx.request, response: ctx.response },
		trusted: storeOf(ctx).get?.(TRUSTED_HTML_FLAG) === true,
	});
	// Set before the handler ran; added again only where the response lost
	// one. A route that set its own (a page framed by a partner, a CSP of its
	// own) keeps it — overwriting it after the fact left no way to.
	for (const [name, value] of Object.entries(headers)) {
		if (ctx.response.getHeader(name) === undefined) {
			ctx.response.header(name, value);
		}
	}
	if (body !== sent.body) sent.replace(body);
}

/**
 * Default export — the Adonis-style class form Ream's lazy middleware resolver
 * expects (`new mod.default().handle(ctx, next)`). Without it,
 * `router.use([() => import('@c9up/blackhole/middleware')])` (the documented
 * form) crashes with `new undefined()`. The named `blackholeMiddleware` stays
 * for direct registration `router.use([blackholeMiddleware])`.
 */
export default class BlackholeMiddleware {
	handle(ctx: ReamContext, next: ReamNext): Promise<void> {
		return blackholeMiddleware(ctx, next);
	}
}

export { type Blackhole, type BlackholeOptions, createBlackhole };

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null;
}

/** Whether the engine's refusal is a rejected CSRF token. */
function isBadCsrfBody(body: unknown): boolean {
	if (!isRecord(body)) return false;
	const error = body.error;
	return isRecord(error) && error.code === "E_BAD_CSRF_TOKEN";
}
