// Generated from scripts/vendor/nativeBinary.ts — do not edit.
//
// This package is published and built from its own repository, so the file
// has to exist here rather than be imported. `pnpm vendor:sync` rewrites it,
// and `pnpm vendor:check` fails if this copy has drifted from the original.

/**
 * Finding the NAPI binary a package ships beside itself.
 *
 * Every package with a Rust engine repeats the same table: napi-rs names its
 * artefacts `index.<platform>-<arch>-<abi>.node`, and the mapping from Node's
 * `platform`/`arch` to that suffix is the part that must never differ between
 * packages. Adding a target means adding it everywhere, and a package that
 * missed the edit fails only on that platform — which is exactly the failure
 * nobody reproduces.
 *
 * What is NOT here is the policy. Some packages degrade when the binary is
 * absent and answer `undefined`; others refuse loudly with build instructions.
 * Both are right for their package, so the loader reports what happened and
 * the caller decides.
 */

import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { arch, platform, versions } from "node:process";
import { fileURLToPath } from "node:url";

/** Node's `platform-arch` → the suffix napi-rs builds under. */
const TARGETS: Record<string, string> = {
	"linux-x64": "linux-x64-gnu",
	"linux-arm64": "linux-arm64-gnu",
	"darwin-x64": "darwin-x64",
	"darwin-arm64": "darwin-arm64",
	"win32-x64": "win32-x64-msvc",
};

/**
 * Every `platform-arch` a binary is built for.
 *
 * For the message a package raises when it refuses: "no binary for
 * linux-riscv64" is only actionable next to the list of what there IS.
 */
export function supportedTargets(): readonly string[] {
	return Object.keys(TARGETS);
}

/** The suffix a given `platform-arch` builds under, or `undefined`. */
export function nativeTargetSuffix(target: string): string | undefined {
	return TARGETS[target];
}

/** The suffix for THIS platform, or `undefined` where no binary is built. */
export function nativeBinarySuffix(): string | undefined {
	return nativeTargetSuffix(`${platform}-${arch}`);
}

/**
 * Why the binary is not there, phrased for whoever has to fix it.
 *
 * "not found" and "not built for your platform" call for different actions,
 * and a single "unavailable" leaves the reader to guess which one they are
 * looking at.
 */
export function unavailableReason(cause?: unknown): string {
	if (cause !== undefined) {
		return `failed to load (${cause instanceof Error ? cause.message : String(cause)})`;
	}
	const target = `${platform}-${arch}`;
	return nativeTargetSuffix(target) !== undefined
		? "binary not found"
		: `no prebuilt binary for ${target}`;
}

/**
 * `musl` builds under a different suffix, and the failure is otherwise
 * baffling: the file is there, and `require` still refuses it. Worth saying so
 * in a message rather than leaving a reader to discover glibc.
 */
export function muslHint(): string {
	return platform === "linux"
		? " On Alpine/musl, the gnu binary will not load — build the musl target."
		: "";
}

/** The oldest Node major the platform packages accept, their `engines.node`. */
const MIN_NODE_MAJOR = 24;

/**
 * What to do when this Node is too old for the platform packages, or
 * `undefined` when it is recent enough.
 *
 * They are optional dependencies with an `engines` range: on an older Node the
 * package manager skips them without a word, and asking for another install
 * sends the reader round in circles. The Node version is the thing to fix.
 */
export function outdatedNodeFix(): string | undefined {
	return Number.parseInt(versions.node, 10) < MIN_NODE_MAJOR
		? `Node ${versions.node} detected: the native binaries require Node ${MIN_NODE_MAJOR} or later, and the package manager silently skips them on an older one. Upgrade Node, then reinstall the dependencies.`
		: undefined;
}

/**
 * What a load attempt did, so the caller can apply its own policy.
 *
 * `platformPackage` is set when the local file was absent and the platform
 * package was looked for instead: it is the package to tell the user to install.
 */
export type NativeBinaryResult<T> =
	| { loaded: true; binary: T }
	| {
			loaded: false;
			suffix: string | undefined;
			cause?: unknown;
			platformPackage?: string;
	  };

/** Where a package's binaries come from, beyond its own root. */
export interface NativeBinaryOptions {
	/**
	 * The package's own npm name, when its binaries ship as one npm package per
	 * platform: `<packageName>-<suffix>`, each an optional dependency pinned to
	 * the package's exact version. Without it, the local file is the only place
	 * looked at.
	 */
	packageName?: string;
}

/** Whether `cause` is Node's "no such module" (and not a module that failed to load). */
function isModuleNotFound(cause: unknown): boolean {
	return (
		cause instanceof Error && Reflect.get(cause, "code") === "MODULE_NOT_FOUND"
	);
}

/** Whether `value` carries a function under `name` (a napi class is one too). */
function hasFunction(value: object, name: string): boolean {
	const member: unknown = Reflect.get(value, name);
	return typeof member === "function";
}

/**
 * The names among `names` that `value` does not carry as functions.
 *
 * Classes count, being functions, and so does a class's static member: `value`
 * may itself be a function. What a guard rejects is only useful named, so the
 * loader reports this list rather than a bare "no".
 */
export function missingFunctions(
	value: unknown,
	names: readonly string[],
): string[] {
	if (
		value === null ||
		(typeof value !== "object" && typeof value !== "function")
	) {
		return [...names];
	}
	return names.filter((name) => !hasFunction(value, name));
}

/**
 * Whether `value` carries every one of `names` as a function.
 *
 * The building block of the guard a package hands to `loadNativeBinary`, over
 * the list of what it actually calls on its binary — the same list it passes
 * as `expects`, so the message can name what is missing.
 */
export function hasFunctions(
	value: unknown,
	names: readonly string[],
): value is object {
	if (
		value === null ||
		(typeof value !== "object" && typeof value !== "function")
	) {
		return false;
	}
	return missingFunctions(value, names).length === 0;
}

/**
 * Load `<package root>/index.<suffix>.node` or, when that file is absent and
 * `options.packageName` is given, the platform package
 * `<packageName>-<suffix>`; then check it is the binary the package calls.
 *
 * The local file comes first because a checkout builds it there
 * (`build:napi`), so tests and local builds run the Rust they just compiled. A
 * published tarball carries no `.node` file, so an install falls through to
 * the platform package its package manager picked for this host. A local file
 * that exists but fails to load is reported as is, never papered over by the
 * package: that is a broken build to fix, not a reason to run other code.
 *
 * Both names are fixed rather than passed: this file is generated into
 * `<package>/src/vendor/`, so the package root is always two levels up, from
 * `src` and from `dist` alike, and the suffix comes from the table above.
 *
 * `isBinary` is the package's own check of what it calls. A declaration only
 * says what the Rust promises: a stale build, or one from another version,
 * loads just as well and then fails on the first missing call, far from here.
 * A rejected module is reported as a failed load, so the package's policy
 * (degrade or refuse) applies to it unchanged. `expects`, the list the guard is
 * built from, lets that report name the missing calls.
 */
export function loadNativeBinary<T>(
	isBinary: (value: unknown) => value is T,
	expects?: readonly string[],
	options?: NativeBinaryOptions,
): NativeBinaryResult<T> {
	const suffix = nativeBinarySuffix();
	if (suffix === undefined) return { loaded: false, suffix };
	const here = dirname(fileURLToPath(import.meta.url));
	const nodeRequire = createRequire(import.meta.url);
	const local = `index.${suffix}.node`;
	let loaded: unknown;
	let platformPackage: string | undefined;
	try {
		loaded = nodeRequire(join(here, `../../${local}`));
	} catch (cause) {
		if (options?.packageName === undefined || !isModuleNotFound(cause)) {
			return { loaded: false, suffix, cause };
		}
		platformPackage = `${options.packageName}-${suffix}`;
		try {
			loaded = nodeRequire(platformPackage);
		} catch (packageCause) {
			return { loaded: false, suffix, cause: packageCause, platformPackage };
		}
	}
	if (isBinary(loaded)) return { loaded: true, binary: loaded };
	const remedy =
		platformPackage === undefined
			? "rebuild it"
			: "install the version the package that loads it pins";
	return {
		loaded: false,
		suffix,
		platformPackage,
		cause: new Error(
			`${platformPackage ?? local} loaded, but ${rejection(loaded, expects)}. ` +
				`The binary is stale or from another version: ${remedy}.`,
		),
	};
}

/** What a rejected binary lacks, or, without a list to check, what it has. */
function rejection(loaded: unknown, expects?: readonly string[]): string {
	const missing =
		expects === undefined ? [] : missingFunctions(loaded, expects);
	if (missing.length > 0) return `it lacks ${missing.join(", ")}`;
	const exported =
		typeof loaded === "object" && loaded !== null
			? Object.keys(loaded).filter((name) => hasFunction(loaded, name))
			: [];
	return `it is not the binary this package calls (it exports: ${exported.length > 0 ? exported.join(", ") : "none"})`;
}
