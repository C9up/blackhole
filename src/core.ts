/**
 * Framework-agnostic security flow — the single source of truth shared by the
 * Ream middleware and the Express / Fastify adapters. No framework objects
 * cross this boundary: adapters translate their req/res to `CoreRequest` and
 * apply the returned outcomes. This is what keeps the three adapters from
 * duplicating the CORS → check → CSRF → headers → sanitize pipeline.
 */

import { E_BLACKHOLE_SESSION_NOT_READY } from "./errors.js";
import {
	type Blackhole,
	type BlackholeContext,
	type CheckResult,
	type CspKeywordTarget,
	type EngineCheck,
	pathContext,
} from "./index.js";

/** Framework-agnostic view of an incoming request. */
export interface CoreRequest {
	method: string;
	/**
	 * The method on the request line, when the host can tell it from `method`:
	 * a `_method` field or an override header may have rewritten the latter.
	 * The CSRF check guards a request under either.
	 */
	wireMethod?: string;
	path: string;
	/** Full URL (or at least `path?query`) — used to extract the query string. */
	url: string;
	headers: Readonly<Record<string, string>>;
	body: string | undefined;
	remoteAddr: string;
	/**
	 * `http` or `https`, as the host resolved it (trusted-proxy aware). The CSRF
	 * origin check compares it with the Origin's scheme; without it, hosts only.
	 */
	protocol?: string;
	/**
	 * `host[:port]` as the host resolved it (trust-proxy aware, like
	 * `protocol`). The CSRF origin check compares it with the Origin; without
	 * it, the raw `Host` header.
	 */
	host?: string;
	/**
	 * The session's CSRF secret, when the host has a session: tokens are then
	 * issued for that session and refused for any other.
	 */
	csrfBinding?: string;
	/** The pattern of the route the request matched, when the host knows it. */
	routePattern?: string;
	/**
	 * The host's own request context, handed to config callbacks
	 * (`exceptRoutes`, `cors.origin`…). Built from the fields above when
	 * omitted.
	 */
	context?: BlackholeContext;
}

/** The context config callbacks receive for `req`. */
function contextOf(req: CoreRequest): BlackholeContext {
	return (
		req.context ??
		pathContext(req.method, req.path, req.headers, req.routePattern)
	);
}

/**
 * The query string of `url`, without its leading `?`. Never throws on
 * malformed input.
 *
 * Without the `?` stripped, the engine read the first key as `?key`, so a
 * duplicate of the FIRST parameter (`?role=user&role=admin`) was never seen.
 */
export function queryOf(url: string): string {
	// Cut, not parsed: `new URL()` refuses some targets a server still routes
	// (`//?a=1&a=2`), and answering "" for those hid their parameters from the
	// shield.
	const [target = ""] = url.split("#", 1);
	const start = target.indexOf("?");
	return start === -1 ? "" : target.slice(start + 1);
}

/**
 * The path of a raw request target (`/a/../b?x=1` → `/a/../b`), exactly as the
 * client sent it.
 *
 * Not `new URL(...).pathname`: the WHATWG parser resolves `..` and `%2e%2e`
 * before anything can look at them, which is what the path-traversal guard
 * exists to see.
 */
export function rawPathOf(target: string): string {
	const end = target.search(/[?#]/);
	const path = end === -1 ? target : target.slice(0, end);
	// An absolute-form target (`GET http://host/path`) carries its origin.
	const absolute = /^[a-z][a-z0-9+.-]*:\/\/[^/]*/i.exec(path);
	return absolute ? path.slice(absolute[0].length) || "/" : path;
}

function isFlat(
	headers: Readonly<Record<string, string | string[] | undefined>>,
): headers is Readonly<Record<string, string>> {
	for (const name in headers) {
		if (typeof headers[name] !== "string") return false;
	}
	return true;
}

/**
 * Request headers as one string per name, as the engine takes them. A host
 * that hands over Node's own record has arrays in it (`set-cookie`, which a
 * client is free to send). Headers already flat come back as they are.
 */
export function flattenHeaders(
	headers: Readonly<Record<string, string | string[] | undefined>>,
): Readonly<Record<string, string>> {
	if (isFlat(headers)) return headers;
	const out: Record<string, string> = {};
	for (const [name, value] of Object.entries(headers)) {
		if (Array.isArray(value)) out[name] = value.join(", ");
		else if (typeof value === "string") out[name] = value;
	}
	return out;
}

/** A refusal: the adapter answers with it and stops. */
export interface RejectOutcome {
	kind: "reject";
	status: number;
	body: unknown;
	/** Extra headers to set on the rejection (e.g. `Retry-After` on a 429). */
	headers?: Record<string, string>;
}

/** A CORS preflight, answered without reaching the route. */
export interface PreflightOutcome {
	kind: "preflight";
	status: number;
	headers: Record<string, string>;
	varyOrigin: boolean;
}

/** What the guard phase lets through, with the headers it owes the response. */
export interface GuardPass {
	kind: "pass";
	corsHeaders: Record<string, string>;
	varyOrigin: boolean;
	/**
	 * `X-RateLimit-*` headers to set on the SUCCESS response (parity with
	 * `@adonisjs/limiter`, which reports the budget on every response).
	 * Present only when the in-process limiter ran.
	 */
	rateLimitHeaders?: Record<string, string>;
}

/** The readable `XSRF-TOKEN` cookie to set. */
export interface CsrfOutcomeCookie {
	name: string;
	value: string;
	options: Record<string, unknown>;
}

/** What the CSRF phase lets through: the token to publish, and the nonce. */
export interface CsrfPass {
	kind: "pass";
	/** This request's token; absent when CSRF is off. */
	csrfToken?: string;
	/**
	 * `true` only when CSRF was enforced+validated for this request (not
	 * merely that a token was seeded). Consumers fail-close on this.
	 */
	csrfProtected: boolean;
	/** Present only when a fresh cookie must be set (none was sent). */
	setCookie?: CsrfOutcomeCookie;
	cspNonce?: string;
}

export type GuardOutcome = RejectOutcome | PreflightOutcome | GuardPass;
export type CsrfOutcome = RejectOutcome | CsrfPass;

/** Result of the request phase; the adapter applies it to its response/request. */
export type RequestOutcome =
	RejectOutcome | PreflightOutcome | (CsrfPass & Omit<GuardPass, "kind">);

/**
 * Build `X-RateLimit-*` headers from a rate-limit outcome. `X-RateLimit-Reset`
 * is emitted as an ISO-8601 timestamp (parity with `@adonisjs/limiter`), not a
 * raw seconds count.
 */
export function rateLimitHeaders(
	meta: { limit: number; remaining: number; resetSeconds: number },
	now: number = Date.now(),
): Record<string, string> {
	return {
		"X-RateLimit-Limit": String(meta.limit),
		"X-RateLimit-Remaining": String(meta.remaining),
		"X-RateLimit-Reset": new Date(now + meta.resetSeconds * 1000).toISOString(),
	};
}

/** What the store-backed rate limit lets through: the budget to report. */
export interface StoreRateLimitPass {
	kind: "pass";
	headers: Record<string, string>;
}

/**
 * The rate limit counted in the configured store (`rateLimit.store`): the
 * refusal to answer, or the `X-RateLimit-*` headers for the response.
 *
 * A request without a key is refused, 400 `E_BLACKHOLE_MISSING_IP`, exactly
 * as the engine refuses it: counted under `""`, every such request — a host
 * that exposes no client address, a `keyFor` that answers nothing — would
 * share one bucket, and one client would spend the budget of all of them.
 */
export async function runStoreRateLimit(
	bh: Blackhole,
	key: string,
): Promise<RejectOutcome | StoreRateLimitPass> {
	if (key === "") {
		return {
			kind: "reject",
			status: 400,
			body: {
				error: {
					code: "E_BLACKHOLE_MISSING_IP",
					message: "Cannot rate-limit: no remote address",
				},
			},
		};
	}
	const decision = await bh.checkRateLimit(key);
	const headers = rateLimitHeaders(decision);
	if (decision.allowed) return { kind: "pass", headers };
	return {
		kind: "reject",
		status: 429,
		body: {
			error: { code: "E_TOO_MANY_REQUESTS", message: "Too many requests" },
		},
		headers: { ...headers, "Retry-After": String(decision.resetSeconds) },
	};
}

/**
 * Normalise a rejection's `X-RateLimit-Reset` (the engine emits raw seconds) to
 * an ISO-8601 timestamp so both the success and 429 paths agree (limiter parity).
 */
function withIsoReset(
	headers: Record<string, string> | undefined,
	now: number = Date.now(),
): Record<string, string> | undefined {
	if (!headers) return headers;
	const reset = headers["X-RateLimit-Reset"];
	if (reset === undefined || !/^\d+$/.test(reset)) return headers;
	return {
		...headers,
		"X-RateLimit-Reset": new Date(now + Number(reset) * 1000).toISOString(),
	};
}

/**
 * The body string the engine reads the `_csrf` form field out of.
 *
 * A server-rendered form submits its token as a body field — that is what
 * `csrfField()` is for — but every host parses the body before a middleware
 * sees it, so what arrives is an object and the raw urlencoded string is gone.
 * Rebuilding just the one field gives the engine something to find, without
 * re-serialising a body it has no other use for.
 *
 * Shared by all three adapters on purpose: it lived in two of them, and the
 * third silently rejected every server-rendered form because it did not.
 */
export function csrfBodyString(body: unknown): string | undefined {
	if (typeof body === "string") return body;
	if (typeof body === "object" && body !== null && "_csrf" in body) {
		const token = Reflect.get(body, "_csrf");
		if (typeof token !== "string") return undefined;
		try {
			return `_csrf=${encodeURIComponent(token)}`;
		} catch {
			// A lone surrogate cannot be encoded. No token was ever minted with
			// one, so the field counts as absent: a guarded request is refused
			// as any other bad token, an unguarded one is not disturbed.
			return undefined;
		}
	}
	return undefined;
}

/** Safe JSON parse — returns a fallback error envelope if body is not valid JSON. */
function safeJsonParse(body: string | undefined): unknown {
	if (!body)
		return {
			error: { code: "E_BLACKHOLE_BLOCKED", message: "Request rejected" },
		};
	try {
		return JSON.parse(body);
	} catch {
		return { error: { code: "E_BLACKHOLE_BLOCKED", message: body } };
	}
}

/**
 * Append a token to a `Vary` header value without duplicating (case-insensitive).
 * Returns the new header value. Pure — adapters read/write their own header.
 */
export function appendVaryValue(current: string, value: string): string {
	const tokens = current
		.split(",")
		.map((t) => t.trim())
		.filter((t) => t.length > 0);
	const lowered = tokens.map((t) => t.toLowerCase());
	if (lowered.includes("*")) return current;
	if (!lowered.includes(value.toLowerCase())) tokens.push(value);
	return tokens.join(", ");
}

/**
 * Serialize a `Set-Cookie` header value. For adapters (Fastify) that have no
 * native cookie helper; Express/Ream use their framework's `res.cookie`.
 */
export function serializeCookie(
	name: string,
	value: string,
	options: Record<string, unknown> = {},
): string {
	const parts = [`${name}=${value}`];
	if (typeof options.path === "string") parts.push(`Path=${options.path}`);
	if (typeof options.sameSite === "string") {
		const s = options.sameSite;
		parts.push(`SameSite=${s.charAt(0).toUpperCase()}${s.slice(1)}`);
	}
	if (options.httpOnly === true) parts.push("HttpOnly");
	if (options.secure === true) parts.push("Secure");
	if (typeof options.maxAge === "number")
		parts.push(`Max-Age=${options.maxAge}`);
	return parts.join("; ");
}

/** Read a single cookie value from a raw `Cookie` header. */
/**
 * The CSRF token the client already holds, when it is still worth keeping.
 *
 * A cookie that no longer verifies — truncated by a proxy, mangled, or signed
 * under a key that has since been rotated — is NOT reused: handing it back
 * would leave the client submitting a token the server refuses on every form,
 * with no way out but clearing cookies by hand. Reissuing costs one Set-Cookie
 * and unsticks them.
 */
function usableCsrfToken(
	bh: Blackhole,
	req: { headers: Readonly<Record<string, string>>; csrfBinding?: string },
): string | undefined {
	const { name } = bh.csrfCookie();
	const existing = readCookie(req.headers.cookie ?? "", name);
	if (existing === undefined) return undefined;
	return bh.csrfTokenIsValid(existing, req.csrfBinding) ? existing : undefined;
}

function readCookie(cookieHeader: string, name: string): string | undefined {
	const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
	return cookieHeader.match(new RegExp(`(?:^|;\\s*)${escaped}=([^;]+)`))?.[1];
}

/** Ask the engine for `checks` only, and turn a refusal into an outcome. */
function engineCheck(
	bh: Blackhole,
	req: CoreRequest,
	checks: EngineCheck[],
): { reject?: RejectOutcome; result: CheckResult } {
	const result = bh.check({
		method: req.method,
		path: req.path,
		query: queryOf(req.url),
		headers: req.headers,
		body: req.body,
		remoteAddr: req.remoteAddr,
		protocol: req.protocol,
		host: req.host,
		csrfBinding: req.csrfBinding,
		checks,
	});
	if (result.allowed) return { result };
	return {
		result,
		reject: {
			kind: "reject",
			status: result.status ?? 500,
			body: safeJsonParse(result.body),
			headers: withIsoReset(result.headers),
		},
	};
}

/**
 * The guards that need neither a route nor a parsed body: CORS (answering a
 * preflight), then the engine `checks` given — the rate limit and the shield
 * (path traversal, parameter pollution). What a host runs where every request
 * passes, unmatched routes included. No side effects.
 */
export function runGuardPhase(
	bh: Blackhole,
	req: CoreRequest,
	checks: EngineCheck[],
): GuardOutcome {
	const cors = bh.cors(
		req.headers.origin ?? "",
		req.method,
		req.headers["access-control-request-method"],
		req.headers["access-control-request-headers"],
		contextOf(req),
	);
	const corsHeaders = cors?.headers ?? {};
	const varyOrigin = cors?.varyOrigin ?? false;
	if (cors?.preflight) {
		return { kind: "preflight", status: 204, headers: corsHeaders, varyOrigin };
	}
	if (checks.length === 0) return { kind: "pass", corsHeaders, varyOrigin };
	const { reject, result } = engineCheck(bh, req, checks);
	if (reject) return reject;
	return {
		kind: "pass",
		corsHeaders,
		varyOrigin,
		rateLimitHeaders: result.rateLimit
			? rateLimitHeaders(result.rateLimit)
			: undefined,
	};
}

/**
 * The methods the CSRF decision is taken on: the one on the request line
 * first, then the one the host reports when it is another.
 *
 * NAMED DEVIATION, stricter than upstream, whose guard reads the method after
 * `_method` rewrote it: a body field the router never read could then name a
 * verb outside `csrf.methods` and take a POST out of the guarded set, with the
 * POST handler still running. A request is guarded when EITHER method is in
 * `csrf.methods` — a POST on the wire whatever `_method` says, and a
 * `POST ?_method=DELETE` under an application that guards DELETE only.
 */
function csrfMethodsOf(req: CoreRequest): string[] {
	const wire = req.wireMethod;
	if (wire === undefined || wire.toUpperCase() === req.method.toUpperCase()) {
		return [req.method];
	}
	return [wire, req.method];
}

/**
 * The CSRF double-submit token and the CSP nonce. No side effects.
 */
export function runCsrfPhase(bh: Blackhole, req: CoreRequest): CsrfOutcome {
	// Bound to a session the request does not have: an unbound token here
	// would be valid for every session, so nothing is minted or verified.
	if (bh.csrfSessionRequired() && !req.csrfBinding) {
		throw new E_BLACKHOLE_SESSION_NOT_READY();
	}
	const cspNonce = bh.cspHasNonce() ? bh.generateNonce() : undefined;
	// CSRF off: no token, no cookie — only what the phase owes otherwise.
	if (!bh.csrfEnabled()) {
		return { kind: "pass", csrfProtected: false, cspNonce };
	}
	const { name, options } = bh.csrfCookie();
	const existing = usableCsrfToken(bh, req);
	// A predicate `exceptRoutes`, or an entry naming the matched route's
	// pattern, is decided here, before the engine: a function cannot cross the
	// NAPI boundary, and the engine sees paths, not routes. It exempts from
	// CSRF only — the rate limit, counted in the guard phase, still counts
	// the request.
	const exempt = bh.csrfExempt(contextOf(req));
	let enforced = false;
	if (!exempt) {
		// The Origin and token checks do not depend on the method: once they
		// passed under one guarded method, the other has nothing to add.
		for (const method of csrfMethodsOf(req)) {
			const checked = engineCheck(bh, { ...req, method }, ["csrf"]);
			if (checked.reject) return checked.reject;
			enforced = checked.result.csrfEnforced ?? false;
			if (enforced) break;
		}
	}
	const csrfToken = existing ?? bh.generateCsrfToken(req.csrfBinding);
	return {
		kind: "pass",
		csrfToken,
		csrfProtected: enforced,
		// Not seeded when the app turned the readable cookie off: an all-SSR app
		// sends the token in the `_csrf` field and has no use for it. Exemption
		// skips VERIFICATION, not the cookie: a page served from an exempt route
		// still hands the client a token for its next protected request.
		// Set on every response, a usable token included (its value unchanged),
		// as upstream's guard does: a client that cannot read its cookie jar —
		// an app on a phone, whose cookies live in the platform's store — learns
		// the token from any answer, not only from the first one it ever got.
		setCookie: bh.xsrfCookieEnabled()
			? { name, value: csrfToken, options }
			: undefined,
		cspNonce,
	};
}

/**
 * Request-phase security in one middleware: the guard phase, then the CSRF
 * phase. Returns a framework-agnostic outcome — no side effects.
 */
export function runRequestPhase(
	bh: Blackhole,
	req: CoreRequest,
): RequestOutcome {
	const guarded = runGuardPhase(bh, req, ["rateLimit", "shield"]);
	if (guarded.kind !== "pass") return guarded;
	const csrf = runCsrfPhase(bh, req);
	if (csrf.kind === "reject") return csrf;
	return {
		...csrf,
		corsHeaders: guarded.corsHeaders,
		varyOrigin: guarded.varyOrigin,
		rateLimitHeaders: guarded.rateLimitHeaders,
	};
}

/**
 * The per-response flag an application sets on a body it vouches for — a page
 * its own view layer rendered — so the `xss` pass leaves it alone. Read from
 * `ctx.store` (Ream), `res.locals` (Express), the reply (Fastify) or the Hono
 * context; only the literal `true` counts.
 */
export const TRUSTED_HTML_FLAG = "trustedHtml";

/**
 * Response-phase security: protective headers (with the per-request CSP nonce
 * substituted) plus, with `xss` on, body sanitization. Only `text/html` bodies
 * are sanitized — all of them, whatever their first bytes look like, except a
 * body the application marked as its own (`trusted`). Whether a body is "a
 * full document" is never guessed from a `<!doctype>`/`<html>` prefix: that
 * prefix is written by whoever wrote the content, so an untrusted fragment
 * could claim it. Non-HTML bodies (text/plain, JSON, CSV, …) are served
 * verbatim — the browser never parses them as markup
 * (`X-Content-Type-Options: nosniff`), so there is nothing to escape.
 */
export function runResponsePhase(
	bh: Blackhole,
	input: {
		body: string;
		contentType: string;
		cspNonce?: string;
		/** The framework's request/response, for the CSP keyword resolvers. */
		target?: CspKeywordTarget;
		/** The application marked this response's HTML as its own ({@link TRUSTED_HTML_FLAG}). */
		trusted?: boolean;
	},
): { headers: Record<string, string>; body: string } {
	const headers = bh.securityHeaders(input.cspNonce, input.target);
	// Only when the application asked (`xss`), and not on a body it vouched
	// for. The engine then decides what is sanitized: `text/html` only.
	const body =
		input.body && bh.xssEnabled() && input.trusted !== true
			? bh.sanitizeResponse(input.body, input.contentType)
			: input.body;
	return { headers, body };
}
