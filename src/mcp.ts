import type { Readable, Writable } from "node:stream";
import {
  ingestToolArtifacts,
  pruneTrajectoryEvents,
  validateIngestArtifactsOptions,
  validateToolEvents,
} from "./artifact-engine.ts";
import { canonicalizeIsoTimestamp, isNodeVisibleToScopes, validateTtlOptions } from "./acl.ts";
import { compileContext, validateCompileOptions } from "./compiler.ts";
import { GraphStore } from "./graph-store.ts";
import {
  ConflictError,
  ContextGraphError,
  EDGE_KINDS,
  EVIDENCE_REF_KINDS,
  NODE_AUTHORITIES,
  NODE_KINDS,
  type AddEdgeInput,
  type AddNodeInput,
  type CreateGraphInput,
  type EvidenceRef,
  type ExpandNodeOptions,
  type GraphNode,
  type IngestTurnInput,
  type KnowledgeBundleOptions,
} from "./types.ts";

export const MCP_PROTOCOL_VERSION = "2024-11-05" as const;
export const SUPPORTED_MCP_PROTOCOL_VERSIONS = [
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

const VIEWER_SCOPES_SCHEMA = {
  type: "array",
  items: { type: "string" },
  description:
    "Only public nodes and nodes sharing one of these ACL scopes are visible ('*' sees all). Standard domain scopes are coding:<repo>, ops:fleet and personal:private; prefix wildcards like coding:* match a whole domain. personal:private nodes stay hidden unless their exact scope is requested here (or '*' is granted), and are always blocked in strict coding-agent mode.",
} as const;

export const MCP_TOOLS = [
  {
    name: "cg_create_graph",
    description:
      "Create a new Two-Zone KV-Cache-Aware Context Graph workspace for an agent session or task.",
    annotations: { readOnlyHint: false },
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "Optional explicit graph identifier." },
        name: { type: "string", description: "Human-readable graph name." },
        description: { type: "string", description: "Optional description." },
        defaultBudget: { type: "integer", description: "Default compilation token budget (default: 4096)." },
      },
      required: ["name"],
    },
  },
  {
    name: "cg_add_node",
    description:
      "Add a typed node to a Context Graph. Automatically versions and links `supersedes` when `resourceKey` matches a prior active node.",
    annotations: { readOnlyHint: false },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
        id: { type: "string" },
        turn: { type: "integer" },
        kind: { type: "string", enum: [...NODE_KINDS] },
        scope: { type: "string" },
        tier: {
          type: "string",
          enum: ["pinned_prefix", "stable_frame", "working_subgraph", "ephemeral_leaf"],
        },
        content: { type: "string" },
        summary: { type: "string" },
        stub: { type: "string" },
        salience: { type: "number" },
        resourceKey: { type: "string", description: "e.g. file:src/auth.ts" },
        dependsOn: { type: "array", items: { type: "string" } },
        authorId: { type: "string", description: "Agent or user producing this node." },
        authority: {
          type: "string",
          enum: [...NODE_AUTHORITIES],
          description: "A lower authority never supersedes a higher one; it is linked with conflicts_with.",
        },
        aclScopes: {
          type: "array",
          items: { type: "string" },
          description: "ACL scopes allowed to view the node. Omit or empty for public.",
        },
        expectedParentNodeId: { type: "string", description: "CAS: expected active head for resourceKey." },
        expectedVersion: { type: "integer", description: "CAS: expected active head version." },
        onConflict: {
          type: "string",
          enum: ["fork_conflict", "reject"],
          description: "On CAS mismatch: keep both heads (default) or fail with CAS_CONFLICT.",
        },
        validFrom: { type: "string", description: "ISO date, or datetime with timezone." },
        validTo: { type: ["string", "null"], description: "Exclusive end of validity." },
        ttlSeconds: { type: "number", description: "Expire the node this many seconds after validFrom." },
        ttlDays: { type: "number", description: "Expire the node this many days after validFrom (mutually exclusive with ttlSeconds)." },
        allowUntrustedContent: {
          type: "boolean",
          description: "Store prompt-injection-like content as untrusted metadata instead of rejecting it. Plaintext secrets are always rejected.",
        },
        evidenceRefs: {
          type: "array",
          items: {
            type: "object",
            properties: {
              kind: { type: "string", enum: [...EVIDENCE_REF_KINDS] },
              ref: { type: "string" },
              digest: { type: "string" },
              label: { type: "string" },
            },
            required: ["kind", "ref"],
          },
        },
      },
      required: ["graphId", "kind", "content"],
    },
  },
  {
    name: "cg_link_nodes",
    description:
      "Create a directed typed edge (`depends_on`, `supersedes`, `summarizes`, `elaborates`, `scoped_to`, `conflicts_with`). Enforces strict DAG cycle rejection.",
    annotations: { readOnlyHint: false },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
        sourceId: { type: "string" },
        targetId: { type: "string" },
        kind: { type: "string", enum: [...EDGE_KINDS] },
        weight: { type: "number" },
      },
      required: ["graphId", "sourceId", "targetId", "kind"],
    },
  },
  {
    name: "cg_ingest_turn",
    description:
      "Ingest a full agent/user/tool turn (constraints, decisions, file artifacts, tool outputs, or dead-end scope retractions) in one atomic transaction.",
    annotations: { readOnlyHint: false },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
        turn: { type: "integer" },
        scope: { type: "string" },
        system: { type: "string" },
        goal: { type: "string" },
        constraints: { type: "array", items: { type: "string" } },
        userMessage: { type: "string" },
        assistantMessage: { type: "string" },
        artifacts: {
          type: "array",
          items: {
            type: "object",
            properties: {
              path: { type: "string" },
              content: { type: "string" },
              summary: { type: "string" },
              dependsOn: { type: "array", items: { type: "string" } },
            },
            required: ["path", "content"],
          },
        },
        retractNodeIds: { type: "array", items: { type: "string" } },
        retractScopes: { type: "array", items: { type: "string" } },
        allowUntrustedContent: {
          type: "boolean",
          description: "Store prompt-injection-like content as untrusted metadata instead of rejecting it. Plaintext secrets are always rejected.",
        },
      },
      required: ["graphId"],
    },
  },
  {
    name: "cg_ingest_artifacts",
    description:
      "Ingest structured tool-trajectory events (file reads, ranged reads, partial edits, full writes, commands, searches) with idempotent versioning, cross-compaction supersession cleanup, optional trajectory pruning, and optional compilation.",
    annotations: { readOnlyHint: false },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
        events: {
          type: "array",
          items: {
            type: "object",
            properties: {
              callId: { type: "string" },
              tool: { type: "string" },
              args: { type: "object" },
              ok: { type: "boolean" },
              output: { type: "string" },
              seq: { type: "integer" },
              turn: { type: "integer" },
              machineId: { type: "string" },
              scope: { type: "string" },
            },
            required: ["callId", "tool", "ok", "output"],
          },
        },
        scope: { type: "string" },
        turn: { type: "integer" },
        machineId: { type: "string" },
        maxCodeExcerptChars: { type: "integer" },
        maxCommandExcerptChars: { type: "integer" },
        autoCreate: { type: "boolean" },
        graphName: { type: "string" },
        responseMode: { type: "string", enum: ["full", "slim"] },
        prune: { type: "boolean" },
        compile: { type: "boolean" },
        compileOptions: { type: "object" },
        allowUntrustedContent: {
          type: "boolean",
          description: "Store prompt-injection-like content as untrusted metadata instead of rejecting it. Plaintext secrets are always rejected.",
        },
      },
      required: ["graphId", "events"],
    },
  },
  {
    name: "cg_compile_context",
    description:
      "Compile the Context Graph into a Two-Zone KV-Cache-friendly XML or compact_markdown prompt & OpenAI messages[] within budget, reporting exact Prefix KV-Cache hit rate.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string" },
        focusQuery: { type: "string" },
        focusNodeIds: { type: "array", items: { type: "string" } },
        activeScope: { type: "string" },
        maxTokens: { type: "integer" },
        format: {
          type: "string",
          enum: ["both", "messages", "prompt", "xml", "compact_markdown"],
        },
        maxOutputChars: {
          type: "integer",
          description: "Maximum output character budget for compact_markdown format (default: 720, max: 4000).",
        },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
        asOfValidTime: { type: "string", description: "Compile what was valid at this ISO time." },
        asOfRecordedTime: { type: "string", description: "Compile what was recorded as of this ISO time." },
      },
      required: ["graphId"],
    },
  },
  {
    name: "cg_export_mermaid",
    description:
      "Export the Two-Zone Property DAG topology as a GitHub-flavored Mermaid flowchart.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string" },
        includeInactive: { type: "boolean" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
      },
      required: ["graphId"],
    },
  },
  {
    name: "cg_expand_node",
    description:
      "Read a node's original content without modifying compiled tokens or the Zone 1 prefix. Retracted nodes are returned with status \"retracted\".",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string" },
        nodeId: { type: "string" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
      },
      required: ["graphId", "nodeId"],
    },
  },
  {
    name: "cg_resolve_conflict",
    description:
      "Resolve a conflict: the loser is superseded by the winner and their conflicts_with edges are removed.",
    annotations: { readOnlyHint: false },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string" },
        winnerNodeId: { type: "string" },
        loserNodeId: { type: "string" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
      },
      required: ["graphId", "winnerNodeId", "loserNodeId"],
    },
  },
  {
    name: "cg_fork_graph",
    description:
      "Fork a child graph from the active pinned_prefix/stable_frame nodes of a graph, plus active nodes in `scope`.",
    annotations: { readOnlyHint: false },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string", description: "Parent graph." },
        childGraphId: { type: "string" },
        name: { type: "string" },
        description: { type: "string" },
        scope: { type: "string" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
      },
      required: ["graphId"],
    },
  },
  {
    name: "cg_merge_graph",
    description:
      "Merge active nodes of a source graph into a graph. Unchanged forked nodes are skipped. New source nodes supersede the same resourceKey even if the target changed after the fork.",
    annotations: { readOnlyHint: false },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string", description: "Target graph." },
        sourceGraphId: { type: "string" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
      },
      required: ["graphId", "sourceGraphId"],
    },
  },
  {
    name: "cg_query_timeline",
    description: "List node versions ordered by valid time, optionally as of a valid or recorded time.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string" },
        resourceKey: { type: "string" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
        asOfValidTime: { type: "string" },
        asOfRecordedTime: { type: "string" },
      },
      required: ["graphId"],
    },
  },
  {
    name: "cg_export_knowledge_bundle",
    description:
      "Export active knowledge (default kinds: decision, fact, artifact, constraint) with provenance as items and markdown.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      type: "object",
      properties: {
        graphId: { type: "string" },
        viewerScopes: VIEWER_SCOPES_SCHEMA,
        kinds: { type: "array", items: { type: "string", enum: [...NODE_KINDS] } },
        minAuthority: { type: "string", enum: [...NODE_AUTHORITIES] },
      },
      required: ["graphId"],
    },
  },
] as const;

function invalid(message: string): ContextGraphError {
  return new ContextGraphError(message, "VALIDATION_ERROR", 400);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requireNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw invalid(`'${field}' must be a non-empty string`);
  }
  return value.trim();
}

function optionalNonEmptyString(field: string, value: unknown): string | undefined {
  if (value === undefined) return undefined;
  return requireNonEmptyString(value, field);
}

function optionalString(field: string, value: unknown): string | undefined {
  if (value !== undefined && typeof value !== "string") throw invalid(`'${field}' must be a string`);
  return value;
}

function optionalBoolean(field: string, value: unknown): boolean | undefined {
  if (value !== undefined && typeof value !== "boolean") throw invalid(`'${field}' must be a boolean`);
  return value;
}

function validateEvidenceRefs(raw: unknown): EvidenceRef[] {
  if (!Array.isArray(raw)) {
    throw invalid("'evidenceRefs' must be an array");
  }
  const refs: EvidenceRef[] = [];
  for (const item of raw) {
    if (!isPlainObject(item)) {
      throw invalid("Each evidenceRefs item must be an object");
    }
    if (typeof item.kind !== "string" || !(EVIDENCE_REF_KINDS as readonly string[]).includes(item.kind)) {
      throw invalid(`Invalid 'evidenceRefs.kind'; expected one of: ${EVIDENCE_REF_KINDS.join(", ")}`);
    }
    const parsed: EvidenceRef = {
      kind: item.kind as EvidenceRef["kind"],
      ref: requireNonEmptyString(item.ref, "evidenceRefs.ref"),
    };
    if (item.digest !== undefined) {
      if (typeof item.digest !== "string") throw invalid("'evidenceRefs.digest' must be a string");
      parsed.digest = item.digest;
    }
    if (item.label !== undefined) {
      if (typeof item.label !== "string") throw invalid("'evidenceRefs.label' must be a string");
      parsed.label = item.label;
    }
    refs.push(parsed);
  }
  return refs;
}

/** Persist and query timestamps in UTC so equivalent offsets compare as the same instant. */
function canonicalTimestamp(field: string, value: unknown): string | undefined {
  if (value === undefined) return undefined;
  return canonicalizeIsoTimestamp(value, field);
}

function viewerScopesArg(value: unknown): string[] | undefined {
  return validateCompileOptions({ viewerScopes: value }).viewerScopes;
}

/**
 * GraphStore silently drops malformed ACL / evidence values, which would publish a
 * restricted node, so reject them here.
 */
function toAddNodeInput(args: Record<string, unknown>): AddNodeInput {
  const { aclScopes, evidenceRefs, expectedVersion } = args;
  const isText = (v: unknown) => typeof v === "string" && v.trim().length > 0;
  if (aclScopes !== undefined && !(Array.isArray(aclScopes) && aclScopes.every(isText))) {
    throw invalid("'aclScopes' must be an array of non-empty strings");
  }
  const parsedEvidenceRefs = evidenceRefs !== undefined ? validateEvidenceRefs(evidenceRefs) : undefined;
  if (
    expectedVersion !== undefined &&
    (typeof expectedVersion !== "number" || !Number.isInteger(expectedVersion) || expectedVersion < 1)
  ) {
    throw invalid("'expectedVersion' must be an integer >= 1");
  }
  if (args.authorId !== undefined && args.authorId !== null && typeof args.authorId !== "string") {
    throw invalid("'authorId' must be a string or null");
  }
  const expectedParentNodeId =
    args.expectedParentNodeId === undefined
      ? undefined
      : requireNonEmptyString(args.expectedParentNodeId, "expectedParentNodeId");
  const id = args.id === undefined ? undefined : requireNonEmptyString(args.id, "id");
  optionalBoolean("allowUntrustedContent", args.allowUntrustedContent);
  validateTtlOptions(args.ttlSeconds, args.ttlDays);
  return {
    ...args,
    ...(id !== undefined ? { id } : {}),
    ...(expectedParentNodeId !== undefined ? { expectedParentNodeId } : {}),
    ...(parsedEvidenceRefs !== undefined ? { evidenceRefs: parsedEvidenceRefs } : {}),
    validFrom: canonicalTimestamp("validFrom", args.validFrom),
    validTo: args.validTo === null ? null : canonicalTimestamp("validTo", args.validTo),
  } as unknown as AddNodeInput;
}

/** Embedding vectors are noise in an agent's context window. */
function withoutEmbedding({ embedding: _embedding, ...node }: GraphNode) {
  return node;
}

export class ContextGraphMcpSession {
  readonly store: GraphStore;
  private readonly scopeWrites: boolean;

  constructor(store: GraphStore, options?: { scopeWrites?: boolean }) {
    this.store = store;
    this.scopeWrites = options?.scopeWrites !== false;
  }

  private scopedWrite<T>(args: Record<string, unknown>, write: (opts?: ExpandNodeOptions) => T): T {
    const viewerScopes = viewerScopesArg(args.viewerScopes);
    if (!this.scopeWrites && viewerScopes === undefined) return write();
    const opts = { viewerScopes };
    return this.store.runWithScopedWrites(opts, () => write(opts));
  }

  handlePayload(payload: unknown): JsonRpcResponse | JsonRpcResponse[] | null {
    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        return {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
        };
      }
      const responses = payload
        .map((item) => this.handleMessage(item as JsonRpcRequest))
        .filter((r): r is JsonRpcResponse => r !== null);
      return responses.length > 0 ? responses : null;
    }
    return this.handleMessage(payload as JsonRpcRequest);
  }

  handleMessage(req: JsonRpcRequest): JsonRpcResponse | null {
    if (!req || typeof req !== "object" || Array.isArray(req)) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      };
    }

    const isNotification = req.id === undefined;
    const id = req.id ?? null;

    if (
      req.jsonrpc === "2.0" &&
      req.method === undefined &&
      ("result" in req || "error" in req)
    ) {
      return null;
    }

    if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      };
    }

    try {
      if (req.method.startsWith("notifications/")) {
        return null;
      }

      if (req.method === "initialize") {
        if (isNotification) return null;
        const requestedVersion =
          typeof req.params?.protocolVersion === "string"
            ? req.params.protocolVersion
            : undefined;
        const negotiatedVersion =
          requestedVersion &&
          (SUPPORTED_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(requestedVersion)
            ? requestedVersion
            : MCP_PROTOCOL_VERSION;
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: negotiatedVersion,
            capabilities: {
              tools: { listChanged: false },
            },
            serverInfo: {
              name: "@opc/context-graph",
              version: "0.1.0",
            },
          },
        };
      }

      if (req.method === "ping") {
        if (isNotification) return null;
        return { jsonrpc: "2.0", id, result: {} };
      }

      if (req.method === "tools/list") {
        if (isNotification) return null;
        const cursor = req.params?.cursor;
        if (cursor !== undefined) {
          return { jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid cursor" } };
        }
        return { jsonrpc: "2.0", id, result: { tools: [...MCP_TOOLS] } };
      }

      if (req.method === "tools/call") {
        if (isNotification) return null;
        const params = req.params ?? {};
        if (typeof params.name !== "string") {
          throw invalid("'name' must be a string");
        }
        const toolName = params.name;
        const args = (params.arguments ?? {}) as Record<string, unknown>;
        const toolOutput = this.invokeTool(toolName, args);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(toolOutput, null, 2) }],
            structuredContent: toolOutput,
            isError: false,
          },
        };
      }

      if (isNotification) return null;
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${req.method}` },
      };
    } catch (err) {
      if (req.method === "tools/call" && !isNotification) {
        const message = err instanceof Error ? err.message : String(err);
        const code = err instanceof ContextGraphError ? err.code : "TOOL_EXECUTION_ERROR";
        const conflict =
          err instanceof ConflictError
            ? {
                resourceKey: err.resourceKey,
                actualHeadNodeId: err.actualHeadNodeId,
                expectedParentNodeId: err.expectedParentNodeId,
              }
            : {};
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify({ ok: false, code, message, ...conflict }) }],
            isError: true,
          },
        };
      }
      const message = err instanceof Error ? err.message : "Internal MCP error";
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32603, message },
      };
    }
  }

  private invokeTool(name: string, args: Record<string, unknown>): unknown {
    switch (name) {
      case "cg_create_graph": {
        const input = { ...args } as Record<string, unknown>;
        if (input.id !== undefined) input.id = requireNonEmptyString(input.id, "id");
        const graph = this.store.createGraph(input as unknown as CreateGraphInput);
        return { ok: true, graph };
      }
      case "cg_add_node": {
        const graphId = requireNonEmptyString(args.graphId, "graphId");
        const { graphId: _ignored, ...rest } = args;
        const input = toAddNodeInput(rest);
        const node = this.scopedWrite(args, (opts) => {
          const created = this.store.addNode(graphId, input, opts);
          if (!opts) return created;
          if (!isNodeVisibleToScopes(created, opts.viewerScopes, this.store.getAclPolicy())) {
            return { id: created.id };
          }
          return this.store.getNode(graphId, created.id, opts);
        });
        return { ok: true, node };
      }
      case "cg_link_nodes": {
        const graphId = requireNonEmptyString(args.graphId, "graphId");
        const sourceId = requireNonEmptyString(args.sourceId, "sourceId");
        const targetId = requireNonEmptyString(args.targetId, "targetId");
        const { graphId: _ignored, ...rest } = args;
        const input = { ...rest, sourceId, targetId } as unknown as AddEdgeInput;
        const edge = this.scopedWrite(args, (opts) => this.store.addEdge(graphId, input, opts));
        return { ok: true, edge };
      }
      case "cg_ingest_turn": {
        const graphId = requireNonEmptyString(args.graphId, "graphId");
        optionalBoolean("allowUntrustedContent", args.allowUntrustedContent);
        const { graphId: _ignored, ...rest } = args;
        const res = this.scopedWrite(args, (opts) =>
          this.store.ingestTurn(graphId, rest as unknown as IngestTurnInput, opts),
        );
        return { ok: true, ...res };
      }
      case "cg_ingest_artifacts": {
        const graphId = requireNonEmptyString(args.graphId, "graphId");
        const events = validateToolEvents(args.events);
        const ingestOpts = validateIngestArtifactsOptions(args);
        const validatedCompileOpts =
          args.compileOptions !== undefined
            ? validateCompileOptions(args.compileOptions)
            : undefined;
        const ingested = ingestToolArtifacts(this.store, graphId, events, ingestOpts);
        const pruned = args.prune === true ? pruneTrajectoryEvents(events) : undefined;
        const compiled =
          args.compile === true
            ? compileContext(this.store, {
                ...(ingestOpts.viewerScopes !== undefined ? { viewerScopes: ingestOpts.viewerScopes } : {}),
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
          return {
            ok: true,
            graphId,
            ingestedSummary: {
              ingestedCount: ingested.ingestedCount,
              skippedCount: ingested.skippedCount,
            },
            ...(slimPruned ? { pruned: slimPruned } : {}),
            ...(slimCompiled ? { compiled: slimCompiled } : {}),
          };
        }
        return {
          ok: true,
          graphId,
          ingested,
          ...(pruned ? { pruned } : {}),
          ...(compiled ? { compiled } : {}),
        };
      }
      case "cg_compile_context": {
        const graphId = requireNonEmptyString(args.graphId, "graphId");
        const { graphId: _ignored, ...rest } = args;
        const validatedOpts = validateCompileOptions(rest);
        const res = compileContext(this.store, {
          ...validatedOpts,
          graphId,
        });
        return { ok: true, ...res };
      }
      case "cg_export_mermaid": {
        const graphId = requireNonEmptyString(args.graphId, "graphId");
        const includeInactive = args.includeInactive !== false;
        const viewerScopes = viewerScopesArg(args.viewerScopes);
        const mermaid = this.store.toMermaid(graphId, { includeInactive, viewerScopes });
        return { ok: true, graphId, mermaid };
      }
      case "cg_expand_node": {
        const graphId = requireNonEmptyString(args.graphId, "graphId");
        const nodeId = requireNonEmptyString(args.nodeId, "nodeId");
        const viewerScopes = viewerScopesArg(args.viewerScopes);
        return this.store.expandNode(graphId, nodeId, { viewerScopes });
      }
      case "cg_resolve_conflict": {
        const graphId = requireNonEmptyString(args.graphId, "graphId");
        const winnerNodeId = requireNonEmptyString(args.winnerNodeId, "winnerNodeId");
        const loserNodeId = requireNonEmptyString(args.loserNodeId, "loserNodeId");
        const viewerScopes = viewerScopesArg(args.viewerScopes);
        const opts = { viewerScopes };
        const res = this.store.runWithScopedWrites(opts, () =>
          this.store.resolveConflict(graphId, { winnerNodeId, loserNodeId }, opts),
        );
        return {
          ok: true,
          winner: withoutEmbedding(res.winner),
          loser: withoutEmbedding(res.loser),
          supersedesEdge: res.supersedesEdge,
        };
      }
      case "cg_fork_graph": {
        // Pick fields explicitly: ForkGraphInput.graphId means the *child* id.
        const res = this.store.forkGraph(requireNonEmptyString(args.graphId, "graphId"), {
          id: optionalNonEmptyString("childGraphId", args.childGraphId),
          name: optionalString("name", args.name),
          description: optionalString("description", args.description),
          scope: optionalString("scope", args.scope),
          viewerScopes: viewerScopesArg(args.viewerScopes),
        });
        return { ok: true, graph: res.graph, nodeIdMap: res.nodeIdMap, copiedNodeIds: res.copiedNodeIds };
      }
      case "cg_merge_graph": {
        const res = this.store.mergeGraph(requireNonEmptyString(args.graphId, "graphId"), {
          sourceGraphId: requireNonEmptyString(args.sourceGraphId, "sourceGraphId"),
          viewerScopes: viewerScopesArg(args.viewerScopes),
        });
        return {
          ok: true,
          graphId: res.graphId,
          addedNodes: res.addedNodes.map(withoutEmbedding),
          skippedNodeIds: res.skippedNodeIds,
          conflicts: res.conflicts,
          addedEdges: res.addedEdges,
        };
      }
      case "cg_query_timeline": {
        const graphId = requireNonEmptyString(args.graphId, "graphId");
        const entries = this.store.queryTimeline(graphId, {
          resourceKey: optionalNonEmptyString("resourceKey", args.resourceKey),
          viewerScopes: viewerScopesArg(args.viewerScopes),
          asOfValidTime: canonicalTimestamp("asOfValidTime", args.asOfValidTime),
          asOfRecordedTime: canonicalTimestamp("asOfRecordedTime", args.asOfRecordedTime),
        });
        return { ok: true, graphId, entries: entries.map(withoutEmbedding) };
      }
      case "cg_export_knowledge_bundle": {
        const { kinds, minAuthority } = args;
        if (kinds !== undefined && !(Array.isArray(kinds) && kinds.every((k) => NODE_KINDS.includes(k)))) {
          throw invalid(`'kinds' must be an array of: ${NODE_KINDS.join(", ")}`);
        }
        if (minAuthority !== undefined && !(NODE_AUTHORITIES as readonly unknown[]).includes(minAuthority)) {
          throw invalid(`'minAuthority' must be one of: ${NODE_AUTHORITIES.join(", ")}`);
        }
        // `summary` duplicates `markdown`; drop it to save tokens.
        const { summary: _summary, ...bundle } = this.store.exportKnowledgeBundle(
          requireNonEmptyString(args.graphId, "graphId"),
          {
            viewerScopes: viewerScopesArg(args.viewerScopes),
            kinds: kinds as KnowledgeBundleOptions["kinds"],
            minAuthority: minAuthority as KnowledgeBundleOptions["minAuthority"],
          },
        );
        return { ok: true, ...bundle };
      }
      default:
        throw new ContextGraphError(`Unknown MCP tool '${name}'`, "UNKNOWN_TOOL", 400);
    }
  }
}

/**
 * Stateless helper to execute a single JSON-RPC 2.0 MCP request or batch array
 * against a GraphStore. Returns `null` when all requests are notifications.
 */
export function handleMcpJsonRpc(
  store: GraphStore,
  req: unknown,
  options?: { scopeWrites?: boolean },
): JsonRpcResponse | JsonRpcResponse[] | null {
  const session = new ContextGraphMcpSession(store, options);
  return session.handlePayload(req);
}

/**
 * Starts JSON-RPC 2.0 MCP Server over stdio (supports newline-delimited JSON
 * as well as Content-Length framed messages).
 */
export function startMcpStdioServer(options?: {
  store?: GraphStore;
  dataPath?: string;
  input?: Readable;
  output?: Writable;
}): { session: ContextGraphMcpSession; stop: () => void } {
  const ownsStore = !options?.store;
  const store =
    options?.store ??
    new GraphStore(options?.dataPath ?? process.env.DATA_PATH ?? "data/context-graph.db");
  const session = new ContextGraphMcpSession(store);
  const input = options?.input ?? process.stdin;
  const output = options?.output ?? process.stdout;

  let buffer = Buffer.alloc(0);
  let useContentLengthFraming = false;

  const writeResponse = (resp: JsonRpcResponse | JsonRpcResponse[]) => {
    const serialized = JSON.stringify(resp);
    if (useContentLengthFraming) {
      const byteLen = Buffer.byteLength(serialized, "utf8");
      output.write(`Content-Length: ${byteLen}\r\n\r\n${serialized}`);
    } else {
      output.write(`${serialized}\n`);
    }
  };

  const dispatchRawJson = (jsonStr: string) => {
    const trimmed = jsonStr.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      writeResponse({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      return;
    }

    const resp = session.handlePayload(parsed);
    if (resp) writeResponse(resp);
  };

  const processBuffer = () => {
    while (buffer.length > 0) {
      const headAscii = buffer.subarray(0, Math.min(buffer.length, 32)).toString("utf8");
      if (/^Content-Length:/i.test(headAscii)) {
        useContentLengthFraming = true;
        const sepIdx = buffer.indexOf("\r\n\r\n");
        if (sepIdx === -1) return;
        const headerText = buffer.subarray(0, sepIdx).toString("utf8");
        const m = headerText.match(/Content-Length:\s*(\d+)/i);
        const contentLen = m ? Number.parseInt(m[1]!, 10) : 0;
        const bodyStart = sepIdx + 4;
        if (buffer.length < bodyStart + contentLen) return;
        const bodyStr = buffer.subarray(bodyStart, bodyStart + contentLen).toString("utf8");
        buffer = buffer.subarray(bodyStart + contentLen);
        dispatchRawJson(bodyStr);
      } else {
        const nlIdx = buffer.indexOf(0x0a); // '\n'
        if (nlIdx === -1) return;
        const line = buffer.subarray(0, nlIdx).toString("utf8");
        buffer = buffer.subarray(nlIdx + 1);
        dispatchRawJson(line);
      }
    }
  };

  const onData = (chunk: Buffer | string) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
    buffer = Buffer.concat([buffer, buf]);
    processBuffer();
  };

  const onEnd = () => {
    if (buffer.length > 0) {
      const rem = buffer.toString("utf8");
      buffer = Buffer.alloc(0);
      dispatchRawJson(rem);
    }
    if (ownsStore) store.close();
  };

  input.on("data", onData);
  input.on("end", onEnd);

  return {
    session,
    stop: () => {
      input.off("data", onData);
      input.off("end", onEnd);
      if (ownsStore) store.close();
    },
  };
}
