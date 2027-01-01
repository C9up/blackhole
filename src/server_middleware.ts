/**
 * Blackhole's server-tier middleware — Ream and AdonisJS adapter.
 *
 * Runs where every request passes, before route matching decides anything:
 * the rate limit, the shield (path traversal, parameter pollution), CORS and
 * the protective headers reach a 404 too. The router-tier
 * `@c9up/blackhole/middleware` then runs CSRF, once the body is parsed, and
 * skips what this one already did.
 *
 * @example
 *   // start/kernel.ts
 *   server.use([() => import('@c9up/blackhole/server_middleware')])
 *   router.use([() => import('@c9up/blackhole/middleware')])
 */

import { nativeBinaryFile } from "./index.js";
import {
	blackholeServerMiddleware,
	type ContainerResolver,
	type ReamContext,
	resolveBlackhole,
} from "./middleware.js";

export default class BlackholeServerMiddleware {
	/**
	 * The shield alone, run by Ream's native server before JavaScript when this
	 * middleware is the first of `server.use()`. The refusals are the ones
	 * `handle()` gives, and what is let through still goes through `handle()`.
	 * A host that does not know this hook (AdonisJS) runs `handle()` alone.
	 */
	static async native(
		container: ContainerResolver,
	): Promise<{ file: string; config: string } | undefined> {
		const config = (await resolveBlackhole(container)).nativeConfig();
		const file = nativeBinaryFile();
		return config === undefined || file === undefined
			? undefined
			: { file, config };
	}

	handle(ctx: ReamContext, next: () => Promise<void> | void): Promise<void> {
		return blackholeServerMiddleware(ctx, next);
	}
}

export { blackholeServerMiddleware };
