/**
 * The cheap half of the request shield, in JavaScript.
 *
 * The engine's shield (path traversal, parameter pollution) is the authority:
 * it decides every refusal and writes its body. This file only recognises the
 * requests it can NOT refuse, so the common one never pays a trip across the
 * native boundary. It answers `true` only when that is certain, and `false`
 * on any doubt (a percent escape, a bracket, a repeated key): the engine then
 * looks, exactly as it did before.
 */

/** Characters that make the engine read a query key as something other than itself. */
const COMPLEX_KEY = /[%+.[\]]/;

/**
 * Whether the engine's shield is certain to let `path` and `query` through.
 *
 * Path: the engine looks for `..` literally, then for `%2e%2e` / `%252e`, then
 * decodes percent escapes and looks again. A path with no `..` and no `%`
 * has nothing to decode and nothing to match.
 *
 * Query: a key the engine reads as itself (no escape, no `+`, no `.`, no
 * brackets) can only collide with the same key written again, so distinct
 * plain keys are clear. Anything else is the engine's to judge.
 */
export function isShieldClear(
	path: string,
	query: string | undefined,
): boolean {
	if (path.includes("..") || path.includes("%")) return false;
	if (query === undefined || query === "") return true;
	const start = query.charCodeAt(0) === 63 ? 1 : 0;
	let seen: Set<string> | undefined;
	let from = start;
	while (from <= query.length) {
		const amp = query.indexOf("&", from);
		const end = amp === -1 ? query.length : amp;
		const eq = query.indexOf("=", from);
		const keyEnd = eq !== -1 && eq < end ? eq : end;
		const key = query.slice(from, keyEnd);
		if (key !== "") {
			if (COMPLEX_KEY.test(key)) return false;
			if (amp !== -1 || seen !== undefined) {
				seen ??= new Set();
				if (seen.has(key)) return false;
				seen.add(key);
			}
		}
		if (amp === -1) break;
		from = amp + 1;
	}
	return true;
}
