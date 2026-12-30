import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { gunzipSync } from "node:zlib";
import {
  canonicalizeIsoTimestamp,
  isNodeVisibleToScopes,
  validateTtlOptions,
  type AclPolicyOptions,
  type ResolvedAclPolicy,
} from "./acl.ts";
import {
  ingestToolArtifacts,
  pruneTrajectoryEvents,
  validateIngestArtifactsOptions,
  validateToolEvents,
} from "./artifact-engine.ts";
import { runBenchmark } from "./benchmark.ts";
import { compileContext, validateCompileOptions } from "./compiler.ts";
import { GraphStore, runWithScopedAclPolicy } from "./graph-store.ts";
import { handleMcpJsonRpc, type JsonRpcResponse } from "./mcp.ts";
import {
  ConflictError,
  ContextGraphError,
  EDGE_KINDS,
  EVIDENCE_REF_KINDS,
  NODE_AUTHORITIES,
  NODE_KINDS,
  NotFoundError,
  type AddEdgeInput,
  type AddNodeInput,
  type CreateGraphInput,
  type EvidenceRef,
  type ForkGraphInput,
  type GraphNode,
  type IngestTurnInput,
  type KnowledgeBundleOptions,
  type MergeGraphInput,
  type NodeAuthority,
  type NodeKind,
  type ResolveConflictInput,
  type TimelineQueryOptions,
  type UpdateNodePatch,
} from "./types.ts";

export const SERVICE_NAME = "context-graph" as const;
export const SERVICE_VERSION = "0.1.0" as const;
export const DEFAULT_HOST = "127.0.0.1" as const;
export const DEFAULT_PORT = 52341 as const;
export const MIN_AUTH_TOKEN_LENGTH = 16 as const;

const MAX_BODY_BYTES = 2_097_152; // 2 MiB
const LOCAL_CORS_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "localhost"]);
const SAFE_SESSION_ID_RE = /^[\x21-\x7e]{1,128}$/;

export interface ContextGraphServerOptions {
  store?: GraphStore;
  dataPath?: string;
  host?: string;
  port?: number;
  authToken?: string;
  aclPolicy?: AclPolicyOptions;
  strictCodingAgentMode?: boolean;
  privateScopes?: readonly string[];
  denyScopes?: readonly string[];
}

export interface ContextGraphServerInstance {
  server: Server;
  store: GraphStore;
  start: (port?: number, host?: string) => Promise<{ host: string; port: number; url: string }>;
  close: () => Promise<void>;
}

export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host.trim().toLowerCase());
}

function sha256Digest(value: string): Buffer {
  return createHash("sha256").update(value).digest();
}

function extractBearerToken(req: IncomingMessage): string | null {
  const header = req.headers.authorization;
  if (typeof header !== "string") return null;
  const match = header.trim().match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  const token = match[1]!.trim();
  return token.length > 0 ? token : null;
}

function verifyBearerToken(req: IncomingMessage, expectedDigest: Buffer): boolean {
  const candidate = extractBearerToken(req);
  if (!candidate) return false;
  const candidateDigest = sha256Digest(candidate);
  return (
    candidateDigest.length === expectedDigest.length &&
    timingSafeEqual(candidateDigest, expectedDigest)
  );
}

function resolveSessionId(req: IncomingMessage): string {
  const raw = req.headers["mcp-session-id"];
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (SAFE_SESSION_ID_RE.test(trimmed)) {
      return trimmed;
    }
  }
  return randomUUID();
}

function hasSuccessfulInitialize(
  payload: unknown,
  rpcResult: JsonRpcResponse | JsonRpcResponse[],
): boolean {
  if (!Array.isArray(payload) && !Array.isArray(rpcResult)) {
    return (
      payload !== null &&
      typeof payload === "object" &&
      (payload as Record<string, unknown>).method === "initialize" &&
      rpcResult.error === undefined
    );
  }
  if (Array.isArray(payload) && Array.isArray(rpcResult)) {
    const initIds = new Set<string | number | null>();
    for (const item of payload) {
      if (
        item !== null &&
        typeof item === "object" &&
        !Array.isArray(item) &&
        (item as Record<string, unknown>).method === "initialize" &&
        (item as Record<string, unknown>).id !== undefined
      ) {
        initIds.add(((item as Record<string, unknown>).id as string | number | null) ?? null);
      }
    }
    if (initIds.size === 0) return false;
    return rpcResult.some((r) => initIds.has(r.id) && r.error === undefined);
  }
  return false;
}

function resolveContentEncoding(req: IncomingMessage): "identity" | "gzip" {
  const raw = req.headers["content-encoding"];
  if (raw === undefined) return "identity";
  const joined = Array.isArray(raw) ? raw.join(",") : raw;
  const trimmed = joined.trim().toLowerCase();
  if (!trimmed || trimmed === "identity") return "identity";
  if (trimmed === "gzip") return "gzip";
  throw new ContextGraphError(
    `Unsupported Content-Encoding '${joined.trim()}'`,
    "UNSUPPORTED_MEDIA_TYPE",
    415,
  );
}

async function readRawBody(req: IncomingMessage): Promise<string> {
  const encoding = resolveContentEncoding(req);
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new ContextGraphError("Request body exceeds 2 MiB limit", "PAYLOAD_TOO_LARGE", 413);
    }
    chunks.push(buf);
  }
  if (total === 0) {
    if (encoding === "gzip") {
      throw new ContextGraphError("Invalid gzip request body", "INVALID_GZIP", 400);
    }
    return "";
  }
  const rawBuf = Buffer.concat(chunks, total);
  if (encoding === "gzip") {
    try {
      const decoded = gunzipSync(rawBuf, { maxOutputLength: MAX_BODY_BYTES });
      return decoded.toString("utf8").trim();
    } catch (err) {
      const code =
        err && typeof err === "object" && "code" in err
          ? String((err as { code?: unknown }).code)
          : "";
      if (code === "ERR_BUFFER_TOO_LARGE") {
        throw new ContextGraphError(
          "Decompressed request body exceeds maximum size",
          "PAYLOAD_TOO_LARGE",
          413,
        );
      }
      throw new ContextGraphError("Invalid gzip request body", "INVALID_GZIP", 400);
    }
  }
  return rawBuf.toString("utf8").trim();
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const raw = await readRawBody(req);
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new ContextGraphError("JSON body must be an object", "INVALID_JSON", 400);
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof ContextGraphError) throw err;
    throw new ContextGraphError("Invalid JSON payload", "INVALID_JSON", 400);
  }
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  origin?: string,
  extraHeaders?: Record<string, string | number>,
): void {
  const payload = JSON.stringify(body);
  const headers: Record<string, string | number> = {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    ...extraHeaders,
  };
  if (origin && LOCAL_CORS_ORIGIN_RE.test(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
    if (extraHeaders && "Mcp-Session-Id" in extraHeaders) {
      headers["Access-Control-Expose-Headers"] = "Mcp-Session-Id";
    }
  }
  res.writeHead(statusCode, headers);
  res.end(payload);
}

function sendNoBody(
  res: ServerResponse,
  statusCode: number,
  origin?: string,
  extraHeaders?: Record<string, string | number>,
): void {
  const headers: Record<string, string | number> = {
    "Content-Length": 0,
    ...extraHeaders,
  };
  if (origin && LOCAL_CORS_ORIGIN_RE.test(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
  }
  res.writeHead(statusCode, headers);
  res.end();
}

function sendText(res: ServerResponse, statusCode: number, text: string, origin?: string): void {
  const headers: Record<string, string | number> = {
    "Content-Type": "text/plain; charset=utf-8",
    "Content-Length": Buffer.byteLength(text),
  };
  if (origin && LOCAL_CORS_ORIGIN_RE.test(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
  }
  res.writeHead(statusCode, headers);
  res.end(text);
}

function validationError(message: string): never {
  throw new ContextGraphError(message, "VALIDATION_ERROR", 400);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requireNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || !value.trim()) {
    validationError(`'${field}' must be a non-empty string`);
  }
  return value.trim();
}

function parseViewerScopesQuery(params: URLSearchParams): string[] | undefined {
  if (!params.has("viewerScopes")) return undefined;
  const scopes: string[] = [];
  for (const value of params.getAll("viewerScopes")) {
    for (const part of value.split(",")) {
      const trimmed = part.trim();
      if (trimmed) scopes.push(trimmed);
    }
  }
  return scopes;
}

function requireVisibleNode(
  store: GraphStore,
  graphId: string,
  nodeId: string,
  viewerScopes: string[] | undefined,
): GraphNode {
  const node = store.getNode(graphId, nodeId, { viewerScopes });
  if (
    node.id !== nodeId || node.graphId !== graphId ||
    !isNodeVisibleToScopes(node, viewerScopes, store.getAclPolicy())
  ) {
    throw new NotFoundError(`Node '${nodeId}' not found in graph '${graphId}'`);
  }
  return node;
}

function findVisibleNode(
  store: GraphStore,
  graphId: string,
  nodeId: string,
  viewerScopes: string[] | undefined,
): GraphNode | undefined {
  try {
    return requireVisibleNode(store, graphId, nodeId, viewerScopes);
  } catch (err) {
    if (err instanceof NotFoundError) return undefined;
    throw err;
  }
}

function parseOptionalIsoQuery(params: URLSearchParams, field: "asOfValidTime" | "asOfRecordedTime"): string | undefined {
  const raw = params.get(field);
  return raw === null ? undefined : canonicalizeIsoTimestamp(raw.trim(), field);
}

function parseTimelineQuery(params: URLSearchParams): TimelineQueryOptions {
  const opts: TimelineQueryOptions = {};
  if (params.has("resourceKey")) {
    opts.resourceKey = requireNonEmptyString(params.get("resourceKey") ?? "", "resourceKey");
  }
  const viewerScopes = parseViewerScopesQuery(params);
  if (viewerScopes !== undefined) opts.viewerScopes = viewerScopes;
  const asOfValidTime = parseOptionalIsoQuery(params, "asOfValidTime");
  if (asOfValidTime !== undefined) opts.asOfValidTime = asOfValidTime;
  const asOfRecordedTime = parseOptionalIsoQuery(params, "asOfRecordedTime");
  if (asOfRecordedTime !== undefined) opts.asOfRecordedTime = asOfRecordedTime;
  return opts;
}

function parseTimelineBody(body: Record<string, unknown>): TimelineQueryOptions {
  const compiled = validateCompileOptions({
    viewerScopes: body.viewerScopes,
    asOfValidTime: body.asOfValidTime,
    asOfRecordedTime: body.asOfRecordedTime,
  });
  const opts: TimelineQueryOptions = {};
  if (body.resourceKey !== undefined) {
    opts.resourceKey = requireNonEmptyString(body.resourceKey, "resourceKey");
  }
  if (compiled.viewerScopes !== undefined) opts.viewerScopes = compiled.viewerScopes;
  if (compiled.asOfValidTime !== undefined) {
    opts.asOfValidTime = canonicalizeIsoTimestamp(compiled.asOfValidTime, "asOfValidTime");
  }
  if (compiled.asOfRecordedTime !== undefined) {
    opts.asOfRecordedTime = canonicalizeIsoTimestamp(compiled.asOfRecordedTime, "asOfRecordedTime");
  }
  return opts;
}

function parseKindsQuery(params: URLSearchParams): NodeKind[] | undefined {
  if (!params.has("kinds")) return undefined;
  const kinds: NodeKind[] = [];
  for (const value of params.getAll("kinds")) {
    for (const part of value.split(",")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      if (!NODE_KINDS.includes(trimmed as NodeKind)) {
        validationError(`Invalid 'kinds' value; expected one of: ${NODE_KINDS.join(", ")}`);
      }
      kinds.push(trimmed as NodeKind);
    }
  }
  return kinds;
}

function parseKnowledgeBundleQuery(params: URLSearchParams): KnowledgeBundleOptions {
  const opts: KnowledgeBundleOptions = {};
  const viewerScopes = parseViewerScopesQuery(params);
  if (viewerScopes !== undefined) opts.viewerScopes = viewerScopes;
  const kinds = parseKindsQuery(params);
  if (kinds !== undefined) opts.kinds = kinds;
  if (params.has("minAuthority")) {
    const minAuthority = requireNonEmptyString(params.get("minAuthority") ?? "", "minAuthority");
    if (!NODE_AUTHORITIES.includes(minAuthority as NodeAuthority)) {
      validationError(`Invalid 'minAuthority' value; expected one of: ${NODE_AUTHORITIES.join(", ")}`);
    }
    opts.minAuthority = minAuthority as NodeAuthority;
  }
  return opts;
}

function parseKnowledgeBundleBody(body: Record<string, unknown>): KnowledgeBundleOptions {
  const compiled = validateCompileOptions({ viewerScopes: body.viewerScopes });
  const opts: KnowledgeBundleOptions = {};
  if (compiled.viewerScopes !== undefined) opts.viewerScopes = compiled.viewerScopes;
  if (body.kinds !== undefined) {
    if (!Array.isArray(body.kinds) || !body.kinds.every((kind) => typeof kind === "string")) {
      validationError("'kinds' must be an array of strings");
    }
    const kinds: NodeKind[] = [];
    for (const kind of body.kinds) {
      const trimmed = kind.trim();
      if (!trimmed) continue;
      if (!NODE_KINDS.includes(trimmed as NodeKind)) {
        validationError(`Invalid 'kinds' value; expected one of: ${NODE_KINDS.join(", ")}`);
      }
      kinds.push(trimmed as NodeKind);
    }
    opts.kinds = kinds;
  }
  if (body.minAuthority !== undefined) {
    if (typeof body.minAuthority !== "string" || !NODE_AUTHORITIES.includes(body.minAuthority as NodeAuthority)) {
      validationError(`Invalid 'minAuthority' value; expected one of: ${NODE_AUTHORITIES.join(", ")}`);
    }
    opts.minAuthority = body.minAuthority as NodeAuthority;
  }
  return opts;
}

function parseResolveConflictBody(body: Record<string, unknown>): ResolveConflictInput {
  return {
    winnerNodeId: requireNonEmptyString(body.winnerNodeId, "winnerNodeId"),
    loserNodeId: requireNonEmptyString(body.loserNodeId, "loserNodeId"),
  };
}

function parseOptionalStringField(body: Record<string, unknown>, field: string): string | undefined {
  if (body[field] === undefined) return undefined;
  if (typeof body[field] !== "string") {
    validationError(`'${field}' must be a string`);
  }
  return body[field];
}

function parseForkGraphBody(body: Record<string, unknown>): ForkGraphInput {
  const compiled = validateCompileOptions({ viewerScopes: body.viewerScopes });
  const input: ForkGraphInput = {};
  const id = parseOptionalStringField(body, "id");
  if (id !== undefined) input.id = id;
  const graphId = parseOptionalStringField(body, "graphId");
  if (graphId !== undefined) input.graphId = graphId;
  const childGraphId = parseOptionalStringField(body, "childGraphId");
  if (childGraphId !== undefined) input.childGraphId = childGraphId;
  const name = parseOptionalStringField(body, "name");
  if (name !== undefined) input.name = name;
  const description = parseOptionalStringField(body, "description");
  if (description !== undefined) input.description = description;
  const scope = parseOptionalStringField(body, "scope");
  if (scope !== undefined) input.scope = scope;
  if (compiled.viewerScopes !== undefined) input.viewerScopes = compiled.viewerScopes;
  return input;
}

function parseMergeGraphBody(body: Record<string, unknown>): MergeGraphInput {
  const compiled = validateCompileOptions({ viewerScopes: body.viewerScopes });
  const input: MergeGraphInput = {
    sourceGraphId: requireNonEmptyString(body.sourceGraphId, "sourceGraphId"),
  };
  if (compiled.viewerScopes !== undefined) input.viewerScopes = compiled.viewerScopes;
  return input;
}

function validateEvidenceRefs(raw: unknown): EvidenceRef[] {
  if (!Array.isArray(raw)) {
    validationError("'evidenceRefs' must be an array");
  }
  const refs: EvidenceRef[] = [];
  for (const item of raw) {
    if (!isPlainObject(item)) {
      validationError("Each evidenceRefs item must be an object");
    }
    if (typeof item.kind !== "string" || !EVIDENCE_REF_KINDS.includes(item.kind as EvidenceRef["kind"])) {
      validationError(`Invalid 'evidenceRefs.kind'; expected one of: ${EVIDENCE_REF_KINDS.join(", ")}`);
    }
    const ref = requireNonEmptyString(item.ref, "evidenceRefs.ref");
    const parsed: EvidenceRef = { kind: item.kind as EvidenceRef["kind"], ref };
    if (item.digest !== undefined) {
      if (typeof item.digest !== "string") validationError("'evidenceRefs.digest' must be a string");
      parsed.digest = item.digest;
    }
    if (item.label !== undefined) {
      if (typeof item.label !== "string") validationError("'evidenceRefs.label' must be a string");
      parsed.label = item.label;
    }
    refs.push(parsed);
  }
  return refs;
}

function validateAllowUntrustedContent(value: unknown): void {
  if (value !== undefined && typeof value !== "boolean") {
    validationError("'allowUntrustedContent' must be a boolean");
  }
}

const INLINE_NODE_EDGE_FIELDS = [
  "dependsOn",
  "scopedTo",
  "summarizes",
  "elaborates",
  "conflictsWith",
] as const;

function validateInlineNodeEdgeTargets(body: Record<string, unknown>): string[] {
  const targets: string[] = [];
  for (const field of INLINE_NODE_EDGE_FIELDS) {
    const raw = body[field];
    if (raw === undefined) continue;
    if (
      !Array.isArray(raw) ||
      !raw.every((item) => typeof item === "string" && item.trim().length > 0)
    ) {
      validationError(`'${field}' must be an array of non-empty strings`);
    }
    const trimmed = raw.map((item) => item.trim());
    body[field] = trimmed;
    targets.push(...trimmed);
  }
  return targets;
}

const WRAPPED_STORE_META = new WeakMap<
  GraphStore,
  { target: GraphStore; aclPolicies: readonly AclPolicyOptions[] }
>();

function applyServerAclPolicy(store: GraphStore, aclPolicy: AclPolicyOptions): GraphStore {
  const existing = WRAPPED_STORE_META.get(store);
  const targetStore = existing ? existing.target : store;
  const aclPolicies = existing ? [...existing.aclPolicies, aclPolicy] : [aclPolicy];
  let activePolicy: ResolvedAclPolicy | undefined;
  const withMergedAcl = <T>(fn: (policy: ResolvedAclPolicy) => T): T => {
    if (activePolicy) return fn(activePolicy);
    return runWithScopedAclPolicy(targetStore, aclPolicies, (policy) => {
      activePolicy = policy;
      try {
        return fn(policy);
      } finally {
        activePolicy = undefined;
      }
    });
  };
  // Use a separate proxy target so an immutable own method can still be wrapped.
  const wrapped = new Proxy<GraphStore>(Object.create(Object.getPrototypeOf(targetStore)), {
    get(_target, prop) {
      if (prop === "getAclPolicy") return () => withMergedAcl((policy) => policy);
      const value = withMergedAcl(() => Reflect.get(targetStore, prop, targetStore));
      if (typeof value !== "function") return value;
      return (...args: unknown[]) => withMergedAcl(() => Reflect.apply(value, targetStore, args));
    },
    set(_target, prop, value) {
      return withMergedAcl(() => Reflect.set(targetStore, prop, value, targetStore));
    },
  });
  WRAPPED_STORE_META.set(wrapped, { target: targetStore, aclPolicies });
  return wrapped;
}

function validateAddNodeV03Fields(body: Record<string, unknown>): void {
  if (body.authorId !== undefined && body.authorId !== null && typeof body.authorId !== "string") {
    validationError("'authorId' must be a string or null");
  }
  if (body.authority !== undefined) {
    if (typeof body.authority !== "string" || !NODE_AUTHORITIES.includes(body.authority as NodeAuthority)) {
      validationError(`Invalid 'authority'; expected one of: ${NODE_AUTHORITIES.join(", ")}`);
    }
  }
  if (body.aclScopes !== undefined) {
    if (
      !Array.isArray(body.aclScopes) ||
      !body.aclScopes.every((scope) => typeof scope === "string" && scope.trim().length > 0)
    ) {
      validationError("'aclScopes' must be an array of non-empty strings");
    }
  }
  if (body.expectedParentNodeId !== undefined) {
    requireNonEmptyString(body.expectedParentNodeId, "expectedParentNodeId");
  }
  if (body.expectedVersion !== undefined) {
    if (typeof body.expectedVersion !== "number" || !Number.isInteger(body.expectedVersion) || body.expectedVersion < 1) {
      validationError("'expectedVersion' must be an integer >= 1");
    }
  }
  if (body.onConflict !== undefined && body.onConflict !== "fork_conflict" && body.onConflict !== "reject") {
    validationError("Invalid 'onConflict'; expected 'fork_conflict' or 'reject'");
  }
  validateTtlOptions(body.ttlSeconds, body.ttlDays);
  validateAllowUntrustedContent(body.allowUntrustedContent);
  if (body.validFrom !== undefined) {
    body.validFrom = canonicalizeIsoTimestamp(requireNonEmptyString(body.validFrom, "validFrom"), "validFrom");
  }
  if (body.validTo !== undefined && body.validTo !== null) {
    body.validTo = canonicalizeIsoTimestamp(requireNonEmptyString(body.validTo, "validTo"), "validTo");
  }
  if (body.evidenceRefs !== undefined) {
    validateEvidenceRefs(body.evidenceRefs);
  }
}

export function createContextGraphServer(
  options: ContextGraphServerOptions = {},
): ContextGraphServerInstance {
  const ownsStore = !options.store;
  const dataPath =
    options.dataPath ??
    (process.env.DATA_PATH?.trim() || "data/context-graph.db");
  const { strictCodingAgentMode, privateScopes, denyScopes } = options;
  let aclPolicy = options.aclPolicy;
  if (strictCodingAgentMode !== undefined || privateScopes !== undefined || denyScopes !== undefined) {
    aclPolicy = {
      strictCodingAgentMode: strictCodingAgentMode ?? aclPolicy?.strictCodingAgentMode,
      privateScopes: privateScopes ?? aclPolicy?.privateScopes,
      denyScopes: denyScopes ?? aclPolicy?.denyScopes,
    };
  }
  const store = options.store
    ? aclPolicy
      ? applyServerAclPolicy(options.store, aclPolicy)
      : options.store
    : new GraphStore(dataPath, { aclPolicy });
  const startedAtMs = Date.now();
  const authToken =
    options.authToken !== undefined
      ? options.authToken.trim() || undefined
      : process.env.CG_AUTH_TOKEN?.trim() || undefined;
  const authTokenDigest = authToken ? sha256Digest(authToken) : null;

  const server = createServer(async (req, res) => {
    const origin = req.headers.origin;
    const method = req.method ?? "GET";

    if (method === "OPTIONS") {
      const headers: Record<string, string> = {
        "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
        "Access-Control-Allow-Headers":
          "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version",
      };
      if (origin && LOCAL_CORS_ORIGIN_RE.test(origin)) {
        headers["Access-Control-Allow-Origin"] = origin;
      }
      res.writeHead(204, headers);
      res.end();
      return;
    }

    const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = parsedUrl.pathname.replace(/\/+$/, "") || "/";
    const isAuthorized = authTokenDigest === null || verifyBearerToken(req, authTokenDigest);

    try {
      // GET /health
      if (method === "GET" && pathname === "/health") {
        if (!isAuthorized) {
          sendJson(
            res,
            200,
            {
              ok: true,
              service: SERVICE_NAME,
              version: SERVICE_VERSION,
            },
            origin,
          );
          return;
        }
        const counts = store.countsSummary();
        sendJson(
          res,
          200,
          {
            ok: true,
            service: SERVICE_NAME,
            version: SERVICE_VERSION,
            dbPath: store.dbPath,
            uptimeSec: Math.round((Date.now() - startedAtMs) / 100) / 10,
            ...counts,
          },
          origin,
        );
        return;
      }

      // Require valid Bearer token on all other endpoints when authToken is configured
      if (!isAuthorized) {
        sendJson(
          res,
          401,
          {
            ok: false,
            error: {
              code: "UNAUTHORIZED",
              message: "Valid Bearer token required",
            },
          },
          origin,
          { "WWW-Authenticate": "Bearer" },
        );
        return;
      }

      // Streamable HTTP MCP endpoint: /mcp
      if (pathname === "/mcp") {
        if (method === "POST") {
          const rawBody = await readRawBody(req);
          if (!rawBody) {
            sendJson(
              res,
              400,
              { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
              origin,
            );
            return;
          }
          let parsed: unknown;
          try {
            parsed = JSON.parse(rawBody);
          } catch {
            sendJson(
              res,
              400,
              { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
              origin,
            );
            return;
          }
          const rpcResult = handleMcpJsonRpc(store, parsed, { scopeWrites: true });
          if (rpcResult === null) {
            sendNoBody(res, 202, origin);
            return;
          }
          const extraHeaders: Record<string, string> = {};
          if (hasSuccessfulInitialize(parsed, rpcResult)) {
            extraHeaders["Mcp-Session-Id"] = resolveSessionId(req);
          }
          sendJson(res, 200, rpcResult, origin, extraHeaders);
          return;
        }

        if (method === "GET") {
          sendJson(
            res,
            405,
            {
              ok: false,
              error: {
                code: "METHOD_NOT_ALLOWED",
                message: "GET /mcp SSE stream is not supported; use POST /mcp",
              },
            },
            origin,
            { Allow: "POST, DELETE" },
          );
          return;
        }

        if (method === "DELETE") {
          sendJson(res, 200, { ok: true }, origin);
          return;
        }

        sendJson(
          res,
          405,
          {
            ok: false,
            error: {
              code: "METHOD_NOT_ALLOWED",
              message: `Method ${method} is not allowed on /mcp`,
            },
          },
          origin,
          { Allow: "POST, DELETE" },
        );
        return;
      }

      // POST /v1/graphs
      if (method === "POST" && pathname === "/v1/graphs") {
        const body = await readJsonBody(req);
        const graph = store.createGraph(body as unknown as CreateGraphInput);
        sendJson(res, 201, { ok: true, graph }, origin);
        return;
      }

      // GET /v1/graphs
      if (method === "GET" && pathname === "/v1/graphs") {
        // Cached compilation tokens may describe a wider view than the graph index.
        const graphs = store.listGraphs().map((graph) => ({ ...graph, lastCompiledTokenIds: [] }));
        sendJson(res, 200, { ok: true, graphs }, origin);
        return;
      }

      // POST /v1/benchmark
      if (method === "POST" && pathname === "/v1/benchmark") {
        const body = await readJsonBody(req);
        const budgetRatio =
          typeof body.budgetRatio === "number" ? body.budgetRatio : undefined;
        const report = runBenchmark({ budgetRatio });
        sendJson(res, 200, { ok: true, report }, origin);
        return;
      }

      // Graph-scoped routes: /v1/graphs/:id[/...]
      const graphMatch = pathname.match(/^\/v1\/graphs\/([^/]+)(?:\/(.+))?$/);
      if (graphMatch) {
        const graphId = decodeURIComponent(graphMatch[1]!);
        const subPath = graphMatch[2] ?? "";
        const viewerScopes = parseViewerScopesQuery(parsedUrl.searchParams);

        if (!subPath && method === "GET") {
          const snapshot = store.getGraphSnapshot(graphId, { viewerScopes });
          sendJson(res, 200, { ok: true, ...snapshot }, origin);
          return;
        }

        if (!subPath && method === "DELETE") {
          const writeOptions = { viewerScopes };
          const deleted = store.runWithScopedWrites(writeOptions, () =>
            store.deleteGraph(graphId, writeOptions),
          );
          sendJson(res, 200, { ok: true, deleted }, origin);
          return;
        }

        if (subPath === "nodes" && method === "POST") {
          const body = await readJsonBody(req);
          validateAddNodeV03Fields(body);
          const inlineTargets = validateInlineNodeEdgeTargets(body);
          if (inlineTargets.length > 0) {
            store.getGraph(graphId);
            const candidateId =
              typeof body.id === "string" && body.id.trim().length > 0 ? body.id.trim() : undefined;
            const candidateAclScopes = Array.isArray(body.aclScopes) ? (body.aclScopes as string[]) : [];
            if (!isNodeVisibleToScopes({ aclScopes: candidateAclScopes }, viewerScopes, store.getAclPolicy())) {
              throw new NotFoundError(`Node '${candidateId ?? "new"}' not found in graph '${graphId}'`);
            }
            for (const targetId of inlineTargets) {
              if (candidateId !== undefined && targetId === candidateId) continue;
              requireVisibleNode(store, graphId, targetId, viewerScopes);
            }
          }
          try {
            const writeOptions = { viewerScopes };
            const { id } = store.runWithScopedWrites(writeOptions, () =>
              store.addNode(graphId, body as unknown as AddNodeInput, writeOptions),
            );
            const node = findVisibleNode(store, graphId, id, viewerScopes) ?? { id };
            sendJson(res, 201, { ok: true, node }, origin);
          } catch (err) {
            if (!(err instanceof ConflictError)) throw err;
            const visibleHead = findVisibleNode(store, graphId, err.actualHeadNodeId, viewerScopes);
            sendJson(
              res,
              err.statusCode,
              {
                ok: false,
                error: {
                  code: err.code,
                  message: err.message,
                  resourceKey: err.resourceKey,
                  ...(visibleHead ? { actualHeadNodeId: err.actualHeadNodeId } : {}),
                  ...(err.expectedParentNodeId !== undefined
                    ? { expectedParentNodeId: err.expectedParentNodeId }
                    : {}),
                },
              },
              origin,
            );
          }
          return;
        }

        if (subPath === "nodes" && method === "GET") {
          const nodes = store.listNodes(graphId, { viewerScopes });
          sendJson(res, 200, { ok: true, nodes }, origin);
          return;
        }

        const nodeItemMatch = subPath.match(/^nodes\/([^/]+)$/);
        if (nodeItemMatch && method === "GET") {
          const nodeId = decodeURIComponent(nodeItemMatch[1]!);
          const node = requireVisibleNode(store, graphId, nodeId, viewerScopes);
          const expanded = store.expandNode(graphId, nodeId, { viewerScopes });
          if (
            expanded.nodeId !== node.id || expanded.content !== node.content ||
            expanded.version !== node.version || expanded.status !== node.status ||
            expanded.resourceKey !== node.resourceKey
          ) {
            throw new NotFoundError(`Node '${nodeId}' not found in graph '${graphId}'`);
          }
          sendJson(res, 200, { ok: true, ...expanded }, origin);
          return;
        }
        if (nodeItemMatch && method === "PATCH") {
          const nodeId = decodeURIComponent(nodeItemMatch[1]!);
          const body = await readJsonBody(req);
          validateAllowUntrustedContent(body.allowUntrustedContent);
          const writeOptions = { viewerScopes };
          requireVisibleNode(store, graphId, nodeId, viewerScopes);
          store.runWithScopedWrites(writeOptions, () =>
            store.updateNode(graphId, nodeId, body as unknown as UpdateNodePatch, writeOptions),
          );
          const node = requireVisibleNode(store, graphId, nodeId, viewerScopes);
          sendJson(res, 200, { ok: true, node }, origin);
          return;
        }

        if (subPath === "edges" && method === "POST") {
          const body = await readJsonBody(req);
          const kind = body.kind as AddEdgeInput["kind"];
          if (!EDGE_KINDS.includes(kind)) {
            validationError(`Invalid edge 'kind'; expected one of: ${EDGE_KINDS.join(", ")}`);
          }
          const sourceId = requireNonEmptyString(body.sourceId, "sourceId");
          const targetId = requireNonEmptyString(body.targetId, "targetId");
          requireVisibleNode(store, graphId, sourceId, viewerScopes);
          requireVisibleNode(store, graphId, targetId, viewerScopes);
          const writeOptions = { viewerScopes };
          const edge = store.runWithScopedWrites(writeOptions, () =>
            store.addEdge(graphId, { ...body, kind, sourceId, targetId }, writeOptions),
          );
          sendJson(res, 201, { ok: true, edge }, origin);
          return;
        }

        if (subPath === "edges" && method === "GET") {
          const edges = store.listEdges(graphId, { viewerScopes });
          sendJson(res, 200, { ok: true, edges }, origin);
          return;
        }

        if (subPath === "ingest" && method === "POST") {
          const body = await readJsonBody(req);
          validateAllowUntrustedContent(body.allowUntrustedContent);
          const writeOptions = { viewerScopes };
          const result = store.runWithScopedWrites(writeOptions, () =>
            store.ingestTurn(graphId, body as unknown as IngestTurnInput, writeOptions),
          );
          sendJson(res, 201, { ok: true, ...result }, origin);
          return;
        }

        if (subPath === "ingest-artifacts" && method === "POST") {
          const body = await readJsonBody(req);
          const events = validateToolEvents(body.events);
          const ingestOpts = validateIngestArtifactsOptions(body);
          const validatedCompileOpts =
            body.compileOptions !== undefined
              ? validateCompileOptions(body.compileOptions)
              : undefined;
          const effectiveViewerScopes = ingestOpts.viewerScopes ?? viewerScopes;

          const ingested = ingestToolArtifacts(store, graphId, events, {
            ...ingestOpts,
            ...(effectiveViewerScopes !== undefined ? { viewerScopes: effectiveViewerScopes } : {}),
          });
          const pruned = body.prune === true ? pruneTrajectoryEvents(events) : undefined;
          const compiled =
            body.compile === true
              ? compileContext(store, {
                  ...(effectiveViewerScopes !== undefined ? { viewerScopes: effectiveViewerScopes } : {}),
                  ...(validatedCompileOpts ?? {}),
                  graphId,
                })
              : undefined;

          if (ingestOpts.responseMode === "slim") {
            const slimPruned = pruned
              ? {
                  ...pruned,
                  events: pruned.events.filter((ev, idx) => {
                    const orig = events[idx];
                    if (!orig) return true;
                    return (
                      ev.pruned === true ||
                      ev.output !== orig.output ||
                      ev.args !== orig.args
                    );
                  }),
                }
              : undefined;
            const slimCompiled = compiled
              ? {
                  promptText: compiled.promptText,
                  format: validatedCompileOpts?.format ?? "both",
                  totalTokens: compiled.kvCache.totalTokens,
                  budgetTokens: compiled.maxTokens,
                }
              : undefined;

            sendJson(
              res,
              200,
              {
                ok: true,
                graphId,
                ingestedSummary: {
                  ingestedCount: ingested.ingestedCount,
                  skippedCount: ingested.skippedCount,
                },
                ...(slimPruned ? { pruned: slimPruned } : {}),
                ...(slimCompiled ? { compiled: slimCompiled } : {}),
              },
              origin,
            );
            return;
          }

          sendJson(
            res,
            200,
            {
              ok: true,
              graphId,
              ingested,
              ...(pruned ? { pruned } : {}),
              ...(compiled ? { compiled } : {}),
            },
            origin,
          );
          return;
        }

        if (subPath === "compile" && method === "POST") {
          const body = await readJsonBody(req);
          const validatedOpts = validateCompileOptions(body);
          const compiled = compileContext(store, {
            ...(viewerScopes !== undefined ? { viewerScopes } : {}),
            ...validatedOpts,
            graphId,
          });
          sendJson(res, 200, { ok: true, ...compiled }, origin);
          return;
        }

        if ((subPath === "timeline" && method === "GET") || (subPath === "timeline" && method === "POST")) {
          const queryOpts = parseTimelineQuery(parsedUrl.searchParams);
          const opts =
            method === "GET"
              ? queryOpts
              : { ...queryOpts, ...parseTimelineBody(await readJsonBody(req)) };
          const entries = store.queryTimeline(graphId, opts);
          sendJson(res, 200, { ok: true, graphId, entries }, origin);
          return;
        }

        if (subPath === "conflicts/resolve" && method === "POST") {
          const body = await readJsonBody(req);
          const input = parseResolveConflictBody(body);
          const bodyScopes = validateCompileOptions({ viewerScopes: body.viewerScopes }).viewerScopes;
          const writeOptions = { viewerScopes: bodyScopes ?? viewerScopes };
          const { winner, loser, supersedesEdge } = store.runWithScopedWrites(writeOptions, () =>
            store.resolveConflict(graphId, input, writeOptions),
          );
          sendJson(res, 200, { ok: true, winner, loser, supersedesEdge }, origin);
          return;
        }

        if (subPath === "fork" && method === "POST") {
          const body = await readJsonBody(req);
          const forkInput = parseForkGraphBody(body);
          if (forkInput.viewerScopes === undefined && viewerScopes !== undefined) {
            forkInput.viewerScopes = viewerScopes;
          }
          const result = store.forkGraph(graphId, forkInput);
          sendJson(res, 201, { ok: true, ...result }, origin);
          return;
        }

        if (subPath === "merge" && method === "POST") {
          const body = await readJsonBody(req);
          const mergeInput = parseMergeGraphBody(body);
          if (mergeInput.viewerScopes === undefined && viewerScopes !== undefined) {
            mergeInput.viewerScopes = viewerScopes;
          }
          const result = store.mergeGraph(graphId, mergeInput);
          sendJson(res, 200, { ok: true, ...result }, origin);
          return;
        }

        if (
          (subPath === "knowledge-bundle" && method === "GET") ||
          (subPath === "knowledge-bundle" && method === "POST")
        ) {
          const queryOpts = parseKnowledgeBundleQuery(parsedUrl.searchParams);
          const opts =
            method === "GET"
              ? queryOpts
              : { ...queryOpts, ...parseKnowledgeBundleBody(await readJsonBody(req)) };
          const bundle = store.exportKnowledgeBundle(graphId, opts);
          sendJson(res, 200, { ok: true, ...bundle }, origin);
          return;
        }

        if (subPath === "mermaid" && method === "GET") {
          const includeInactive = parsedUrl.searchParams.get("includeInactive") !== "false";
          const mermaid = store.toMermaid(graphId, { includeInactive, viewerScopes });
          const wantsPlain =
            parsedUrl.searchParams.get("format") === "text" ||
            (req.headers.accept?.includes("text/plain") && !req.headers.accept?.includes("application/json"));
          if (wantsPlain) {
            sendText(res, 200, mermaid, origin);
          } else {
            sendJson(res, 200, { ok: true, graphId, mermaid }, origin);
          }
          return;
        }
      }

      sendJson(
        res,
        404,
        { ok: false, error: { code: "ROUTE_NOT_FOUND", message: `Route ${method} ${pathname} not found` } },
        origin,
      );
    } catch (err) {
      if (err instanceof ContextGraphError) {
        sendJson(
          res,
          err.statusCode,
          { ok: false, error: { code: err.code, message: err.message } },
          origin,
        );
        return;
      }
      const msg = err instanceof Error ? err.message : "Internal server error";
      sendJson(
        res,
        500,
        { ok: false, error: { code: "INTERNAL_ERROR", message: msg } },
        origin,
      );
    }
  });

  const defaultHost = options.host ?? (process.env.HOST?.trim() || DEFAULT_HOST);
  const rawEnvPort = process.env.PORT?.trim();
  const defaultPort =
    options.port ??
    (rawEnvPort && rawEnvPort.length > 0 ? Number.parseInt(rawEnvPort, 10) : DEFAULT_PORT);

  return {
    server,
    store,
    start: (port = defaultPort, host = defaultHost) => {
      const hostToBind = host.trim();
      if (!isLoopbackHost(hostToBind) && (!authToken || authToken.length < MIN_AUTH_TOKEN_LENGTH)) {
        return Promise.reject(
          new ContextGraphError(
            `Refusing to start on non-loopback host "${hostToBind}" without authToken (CG_AUTH_TOKEN) of at least ${MIN_AUTH_TOKEN_LENGTH} characters`,
            "INSECURE_BIND_REFUSED",
            400,
          ),
        );
      }
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        return Promise.reject(
          new ContextGraphError(`Invalid listen port: ${port}`, "INVALID_PORT", 400),
        );
      }
      return new Promise((resolveStart, rejectStart) => {
        const onError = (err: Error) => {
          server.off("error", onError);
          rejectStart(err);
        };
        server.once("error", onError);
        server.listen(port, hostToBind, () => {
          server.off("error", onError);
          const addr = server.address() as AddressInfo;
          const formattedHost = addr.family === "IPv6" ? `[${addr.address}]` : addr.address;
          resolveStart({
            host: addr.address,
            port: addr.port,
            url: `http://${formattedHost}:${addr.port}`,
          });
        });
      });
    },
    close: () =>
      new Promise((resolveClose, rejectClose) => {
        const finalize = () => {
          if (ownsStore) store.close();
          resolveClose();
        };
        if (!server.listening) {
          finalize();
          return;
        }
        server.close((err) => {
          if (err) {
            rejectClose(err);
            return;
          }
          finalize();
        });
      }),
  };
}
