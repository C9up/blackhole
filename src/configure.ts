/**
 * `ream configure @c9up/blackhole`, or `node ace configure @c9up/blackhole` —
 * wire the security filter in one command.
 *
 * Registering the provider is not enough, and that is the trap: the provider
 * binds the instance into the container, and the middleware is what actually
 * puts headers on the wire. Miss the middleware line and everything looks
 * configured — `config/blackhole.ts` complete, provider listed — while the
 * response carries no security header at all. Nothing fails; nothing is
 * protected either.
 *
 * AdonisJS avoids this by having shield's `configure()` call
 * `codemods.registerMiddleware(...)` for you. This is the same hook.
 */

import { stubsRoot } from "./stubs.js";

interface Codemods {
	addProvider(importPath: string): Promise<void>;
	registerMiddleware(
		importPath: string,
		options?: { tier?: "server" | "router"; position?: "before" | "after" },
	): Promise<void>;
	writeFile(
		filePath: string,
		content: string,
		options?: { force?: boolean },
	): Promise<void>;
	makeUsingStub(
		stubsRoot: string,
		stubPath: string,
		state?: Record<string, string | number | boolean>,
		options?: { force?: boolean },
	): Promise<{ path: string; contents: string }>;
}

/** What AdonisJS's `command.createCodemods()` answers, as far as it is used. */
interface AdonisCodemods {
	updateRcFile(
		update: (rcFile: { addProvider(path: string): unknown }) => void,
	): Promise<void>;
	registerMiddleware(
		stack: "server" | "router",
		middleware: { path: string; position?: "before" | "after" }[],
	): Promise<void>;
	makeUsingStub(
		stubsRoot: string,
		stubPath: string,
		state: Record<string, unknown>,
	): Promise<unknown>;
}

/** The command AdonisJS hands a configure hook. */
interface AdonisConfigureCommand {
	createCodemods(): Promise<AdonisCodemods>;
}

/** Ream's command carries the codemods themselves, AdonisJS's only makes them. */
function carriesCodemods(
	command: Codemods | AdonisConfigureCommand,
): command is Codemods {
	return "addProvider" in command;
}

/** The same wiring as below, in the order explained there. */
async function configureAdonis(command: AdonisConfigureCommand): Promise<void> {
	const codemods = await command.createCodemods();
	await codemods.makeUsingStub(stubsRoot, "config/blackhole_adonisjs.stub", {});
	await codemods.updateRcFile((rcFile) => {
		rcFile.addProvider("@c9up/blackhole/provider");
	});
	await codemods.registerMiddleware("server", [
		{ path: "@c9up/blackhole/server_middleware" },
	]);
	await codemods.registerMiddleware("router", [
		{ path: "@c9up/blackhole/middleware" },
	]);
}

export async function configure(
	command: Codemods | AdonisConfigureCommand,
): Promise<void> {
	if (!carriesCodemods(command)) return configureAdonis(command);
	const codemods = command;
	await codemods.addProvider("@c9up/blackhole/provider");

	// Two halves. The server tier sees every request, a 404 included: rate
	// limit, shield, CORS, protective headers. The CSRF check reads the parsed
	// body, so it runs on the router tier, after the body parser.
	await codemods.registerMiddleware("@c9up/blackhole/server_middleware", {
		tier: "server",
	});
	// At the END of the router tier: CSRF tokens are bound to the session,
	// so this half runs after the session middleware. Inserted first, it would
	// find no session, and with a session configured every request is refused
	// (`E_BLACKHOLE_SESSION_NOT_READY`).
	await codemods.registerMiddleware("@c9up/blackhole/middleware", {
		tier: "router",
		position: "after",
	});

	await codemods.makeUsingStub(stubsRoot, "config/blackhole.stub");
}
