import { ContextGraphError, type GraphNode } from "./types.ts";

export const DEFAULT_PRIVATE_SCOPES = ["personal:private"] as const;
export const STANDARD_DOMAIN_PREFIXES = ["coding:", "ops:", "personal:"] as const;

export interface AclPolicyOptions {
  privateScopes?: readonly string[];
  denyScopes?: readonly string[];
  strictCodingAgentMode?: boolean;
}

export interface ResolvedAclPolicy {
  privateScopes: readonly string[];
  denyScopes: readonly string[];
  strictCodingAgentMode: boolean;
  effectiveDenyScopes: readonly string[];
}

function normalizeScopeList(values: readonly string[]): string[] {
  const scopes = new Set<string>();
  for (const value of values) {
    const scope = value.trim();
    if (scope) scopes.add(scope);
  }
  return [...scopes];
}

function resolveScopes(
  override: readonly string[] | undefined,
  envKey: string,
  fallback: readonly string[],
): readonly string[] {
  const values = override ?? process.env[envKey]?.split(",");
  if (!values) return fallback;
  const scopes = normalizeScopeList(values);
  // Only an explicit option, not an empty environment variable, clears defaults.
  return scopes.length === 0 && override === undefined ? fallback : scopes;
}

export function resolveAclPolicy(override?: AclPolicyOptions): ResolvedAclPolicy {
  const strictCodingAgentMode = typeof override?.strictCodingAgentMode === "boolean"
    ? override.strictCodingAgentMode
    : ["1", "true", "yes", "on"].includes((process.env.CG_STRICT_CODING_AGENT_MODE ?? "").trim().toLowerCase());
  const privateScopes = resolveScopes(override?.privateScopes, "CG_PRIVATE_SCOPES", DEFAULT_PRIVATE_SCOPES);
  const denyScopes = resolveScopes(override?.denyScopes, "CG_DENY_SCOPES", []);
  const effectiveDenyScopes = strictCodingAgentMode
    ? [...new Set([...denyScopes, ...privateScopes])]
    : denyScopes;
  return { privateScopes, denyScopes, strictCodingAgentMode, effectiveDenyScopes };
}

export function mergeAclPolicy(
  base: ResolvedAclPolicy,
  override?: AclPolicyOptions,
): ResolvedAclPolicy {
  if (!override) return base;
  const strictCodingAgentMode =
    typeof override.strictCodingAgentMode === "boolean"
      ? override.strictCodingAgentMode
      : base.strictCodingAgentMode;
  const privateScopes =
    override.privateScopes !== undefined
      ? normalizeScopeList(override.privateScopes)
      : base.privateScopes;
  const denyScopes =
    override.denyScopes !== undefined
      ? normalizeScopeList(override.denyScopes)
      : base.denyScopes;
  const effectiveDenyScopes = strictCodingAgentMode
    ? [...new Set([...denyScopes, ...privateScopes])]
    : denyScopes;
  return { privateScopes, denyScopes, strictCodingAgentMode, effectiveDenyScopes };
}

export function scopeMatchesPattern(pattern: string, target: string): boolean {
  if (pattern === target || pattern === "*") return true;
  if (pattern.length <= 2 || !pattern.endsWith(":*")) return false;
  const prefix = pattern.slice(0, -1);
  return target.length > prefix.length && target.startsWith(prefix);
}

function matchesAny(patterns: readonly string[], scope: string): boolean {
  return patterns.some((pattern) => scopeMatchesPattern(pattern, scope));
}

export function hasPrivateOrDeniedScope(
  node: Pick<GraphNode, "aclScopes">,
  policy?: AclPolicyOptions | ResolvedAclPolicy,
): boolean {
  if (node.aclScopes.length === 0) return false;
  const { privateScopes, effectiveDenyScopes } = resolveAclPolicy(policy);
  return node.aclScopes.some((value) => {
    const scope = value.trim();
    return scope !== "" && (matchesAny(effectiveDenyScopes, scope) || matchesAny(privateScopes, scope));
  });
}

export function isNodeVisibleToScopes(
  node: Pick<GraphNode, "aclScopes">,
  viewerScopes?: readonly string[],
  policy?: AclPolicyOptions | ResolvedAclPolicy,
): boolean {
  if (node.aclScopes.length === 0) return true;
  const { privateScopes, effectiveDenyScopes } = resolveAclPolicy(policy);
  const globalGrant = viewerScopes?.includes("*") ?? false;
  let hasScope = false;
  let granted = viewerScopes === undefined || globalGrant;
  // A grant cannot short-circuit: a later scope may be denied or require its own grant.
  for (const value of node.aclScopes) {
    const scope = value.trim();
    if (!scope) continue;
    hasScope = true;
    if (matchesAny(effectiveDenyScopes, scope)) return false;
    if (matchesAny(privateScopes, scope)) {
      if (!globalGrant && !viewerScopes?.includes(scope)) return false;
      granted = true;
    } else if (!granted && viewerScopes) {
      granted = viewerScopes.some((viewer) =>
        scopeMatchesPattern(viewer, scope) || scopeMatchesPattern(scope, viewer)
      );
    }
  }
  return !hasScope || granted;
}

const ISO_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?(?:Z|[+-](\d{2}):(\d{2})))?$/;
const NAIVE_ISO_DATETIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?$/;

export function isValidIsoTimestamp(value: string): boolean {
  const match = ISO_TIMESTAMP_RE.exec(value);
  if (!match) return false;
  const [, year, month, day, hour = "0", minute = "0", second = "0", offsetHour = "0", offsetMinute = "0"] = match;
  if (Number(hour) > 23 || Number(minute) > 59 || Number(second) > 59 ||
      Number(offsetHour) > 23 || Number(offsetMinute) > 59) return false;

  // Date.UTC remaps years 0000–0099 to the 1900s. Set the full year directly instead.
  const calendar = new Date(0);
  calendar.setUTCFullYear(Number(year), Number(month) - 1, Number(day));
  return calendar.getUTCFullYear() === Number(year) &&
    calendar.getUTCMonth() === Number(month) - 1 && calendar.getUTCDate() === Number(day);
}

/** Legacy timeline comparisons accept naive datetimes, but never interpret them in local time. */
export function parseTimestampMs(value: string): number {
  const normalized = value.trim().replace(" ", "T");
  return Date.parse(NAIVE_ISO_DATETIME_RE.test(normalized) ? `${normalized}Z` : normalized);
}

export function compareTimestamps(a: string, b: string): number {
  const msA = parseTimestampMs(a);
  const msB = parseTimestampMs(b);
  if (Number.isFinite(msA) && Number.isFinite(msB)) return msA - msB;
  return a < b ? -1 : a > b ? 1 : 0;
}

export function canonicalizeIsoTimestamp(value: unknown, field: string): string {
  if (typeof value !== "string" || !isValidIsoTimestamp(value)) {
    throw new ContextGraphError(`'${field}' must be a valid ISO timestamp string`, "VALIDATION_ERROR", 400);
  }
  return new Date(parseTimestampMs(value)).toISOString();
}

export function validateTtlOptions(ttlSeconds: unknown, ttlDays: unknown): number | undefined {
  if (ttlSeconds !== undefined && (typeof ttlSeconds !== "number" || !Number.isFinite(ttlSeconds) || ttlSeconds <= 0)) {
    throw new ContextGraphError("'ttlSeconds' must be a positive finite number", "VALIDATION_ERROR", 400);
  }
  if (ttlDays !== undefined && (typeof ttlDays !== "number" || !Number.isFinite(ttlDays) || ttlDays <= 0)) {
    throw new ContextGraphError("'ttlDays' must be a positive finite number", "VALIDATION_ERROR", 400);
  }
  if (ttlSeconds !== undefined && ttlDays !== undefined) {
    throw new ContextGraphError("Specify at most one of 'ttlSeconds' or 'ttlDays'", "VALIDATION_ERROR", 400);
  }
  if (ttlSeconds !== undefined) return ttlSeconds * 1000;
  if (ttlDays !== undefined) return ttlDays * 86_400_000;
  return undefined;
}

const MAX_CANONICAL_ISO_MS = Date.UTC(9999, 11, 31, 23, 59, 59, 999);

export function computeValidToFromTtl(validFromIso: string, ttlSeconds: unknown, ttlDays: unknown): string | null {
  const ttlMs = validateTtlOptions(ttlSeconds, ttlDays);
  if (ttlMs === undefined) return null;
  const targetMs = Date.parse(validFromIso) + ttlMs;
  const target = new Date(targetMs);
  if (!Number.isFinite(targetMs) || targetMs > MAX_CANONICAL_ISO_MS || Number.isNaN(target.getTime())) {
    throw new ContextGraphError(
      "TTL produces a validTo timestamp outside supported UTC ISO range (year <= 9999)",
      "VALIDATION_ERROR",
      400,
    );
  }
  const iso = target.toISOString();
  if (!isValidIsoTimestamp(iso)) {
    throw new ContextGraphError(
      "TTL produces a validTo timestamp outside supported UTC ISO range (year <= 9999)",
      "VALIDATION_ERROR",
      400,
    );
  }
  return iso;
}
