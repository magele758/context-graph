import { randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  canonicalizeIsoTimestamp,
  compareTimestamps,
  computeValidToFromTtl,
  hasPrivateOrDeniedScope,
  isNodeVisibleToScopes,
  mergeAclPolicy,
  resolveAclPolicy,
  scopeMatchesPattern,
  validateTtlOptions,
  type AclPolicyOptions,
  type ResolvedAclPolicy,
} from "./acl.ts";
import {
  applyCorrectionsToNodeContent,
  decomposeDirectiveUtterance,
  formatStandaloneCorrectionContent,
  normalizeMatchKey,
  parseKeyValueClause,
  type CorrectionOperation,
} from "./correction.ts";
import { assertSafeWriteContent, type SecurityGuardMetadata } from "./security-guard.ts";
import {
  CONTEXT_TIERS,
  ContextGraphError,
  ConflictError,
  CycleDetectedError,
  EDGE_KINDS,
  MESSAGE_ROLES,
  NODE_AUTHORITIES,
  NODE_KINDS,
  NODE_STATUSES,
  NotFoundError,
  type AddEdgeInput,
  type AddNodeInput,
  type ContextTier,
  type CreateGraphInput,
  type EdgeKind,
  type EvidenceRef,
  type ExpandedNode,
  type ExpandNodeOptions,
  type GraphEdge,
  type GraphNode,
  type GraphRecord,
  type GraphSnapshot,
  type GraphSnapshotOptions,
  type GraphStats,
  type GraphStatsOptions,
  type ListEdgesFilter,
  type ListNodesFilter,
  type ToMermaidOptions,
  type ResolveConflictInput,
  type ResolveConflictResult,
  type TimelineQueryOptions,
  type TimelineEntry,
  type ForkGraphInput,
  type ForkGraphResult,
  type MergeGraphInput,
  type MergeGraphResult,
  type KnowledgeBundleOptions,
  type KnowledgeBundle,
  type KnowledgeBundleItem,
  type IngestTurnInput,
  type IngestTurnResult,
  type MessageRole,
  type NodeKind,
  type NodeStatus,
  type UpdateNodePatch,
} from "./types.ts";
import { countTokens, deriveStub, deriveSummary, embedText } from "./vector.ts";

export { isNodeVisibleToScopes } from "./acl.ts";

export const DEFAULT_BUDGET_TOKENS = 4096 as const;

const DEFAULT_TIER_BY_KIND: Record<NodeKind, ContextTier> = {
  system: "pinned_prefix",
  goal: "pinned_prefix",
  constraint: "pinned_prefix",
  task_frame: "stable_frame",
  decision: "working_subgraph",
  artifact: "working_subgraph",
  fact: "working_subgraph",
  summary: "working_subgraph",
  observation: "ephemeral_leaf",
};

const DEFAULT_ROLE_BY_KIND: Record<NodeKind, MessageRole> = {
  system: "system",
  goal: "user",
  constraint: "system",
  task_frame: "system",
  decision: "assistant",
  artifact: "tool",
  fact: "user",
  summary: "assistant",
  observation: "tool",
};

const DEFAULT_SALIENCE_BY_KIND: Record<NodeKind, number> = {
  system: 1.0,
  goal: 0.98,
  constraint: 0.96,
  task_frame: 0.88,
  decision: 0.85,
  artifact: 0.82,
  summary: 0.78,
  fact: 0.74,
  observation: 0.48,
};

const DEFAULT_EDGE_WEIGHT: Record<EdgeKind, number> = {
  depends_on: 0.9,
  supersedes: 1.0,
  summarizes: 0.75,
  elaborates: 0.65,
  scoped_to: 0.55,
  conflicts_with: 0.8,
};

const DAG_EDGE_KINDS = new Set<EdgeKind>([
  "depends_on",
  "supersedes",
  "summarizes",
  "elaborates",
]);

interface RawGraphRow {
  id: string;
  name: string;
  description: string;
  default_budget: number;
  compile_count: number;
  last_compiled_tokens_json: string;
  metadata_json: string;
  created_at: string;
  updated_at: string;
}

interface RawNodeRow {
  id: string;
  graph_id: string;
  seq: number;
  turn: number;
  kind: NodeKind;
  role: MessageRole;
  scope: string;
  tier: ContextTier;
  content: string;
  summary: string;
  stub: string;
  tokens: number;
  summary_tokens: number;
  stub_tokens: number;
  salience: number;
  status: NodeStatus;
  resource_key: string | null;
  version: number;
  superseded_by: string | null;
  embedding_json: string;
  metadata_json: string;
  frozen_render: string | null;
  created_at: string;
  updated_at: string;
  author_id?: string | null;
  authority?: string | null;
  acl_scopes_json?: string | null;
  valid_from?: string | null;
  valid_to?: string | null;
  recorded_at?: string | null;
  invalidated_at?: string | null;
  evidence_refs_json?: string | null;
}

interface RawEdgeRow {
  id: string;
  graph_id: string;
  source_id: string;
  target_id: string;
  kind: EdgeKind;
  weight: number;
  metadata_json: string;
  created_at: string;
}

const TIER_PRIORITY: Record<ContextTier, number> = {
  pinned_prefix: 3,
  stable_frame: 2,
  working_subgraph: 1,
  ephemeral_leaf: 0,
};

const AUTHORITY_RANK: Record<string, number> = {
  agent_proposal: 1,
  kb_verified: 2,
  human_pinned: 3,
};

function defaultAuthorityForKind(kind: NodeKind): "human_pinned" | "kb_verified" | "agent_proposal" {
  return kind === "system" || kind === "goal" || kind === "constraint"
    ? "human_pinned"
    : "agent_proposal";
}

const NON_CORRECTABLE_RESOURCE_PREFIX_RE = /^(?:file:|file_err:|cmd:|search:|system:)/;

interface ViewerAccessContext {
  viewerScopes?: string[];
  policy: ResolvedAclPolicy;
}

interface InternalAddNodeOptions {
  skipAutoCorrection?: boolean;
  explicitSupersedeIds?: string[];
  skipResourceSupersession?: boolean;
  skipSecurityGuard?: boolean;
  viewerAccess: ViewerAccessContext;
  enforceEdgeVisibility?: boolean;
}

interface InternalAddEdgeOptions {
  skipSecurityGuard?: boolean;
  endpointsFromStoredNodes?: boolean;
  skipSupersededNodeUpdate?: boolean;
}

function normalizeScopeSet(scopes: readonly string[]): string[] {
  const normalized = new Set<string>();
  for (const value of scopes) {
    const scope = value.trim();
    if (scope) normalized.add(scope);
  }
  return [...normalized].sort();
}

function canCopyAclInto(
  source: Pick<GraphNode, "aclScopes">,
  destScopes: readonly string[],
  policy: ResolvedAclPolicy,
): boolean {
  const sourceScopes = normalizeScopeSet(source.aclScopes);
  if (sourceScopes.length === 0) return true;
  const destNormalized = normalizeScopeSet(destScopes);
  if (destNormalized.length === 0) return false;
  let sourceHasProtected = false;
  for (const scope of sourceScopes) {
    if (hasPrivateOrDeniedScope({ aclScopes: [scope] }, policy)) {
      sourceHasProtected = true;
      if (!destNormalized.includes(scope)) return false;
    }
  }
  if (!sourceHasProtected) {
    return destNormalized.every((destScope) =>
      sourceScopes.some((sourceScope) => scopeMatchesPattern(sourceScope, destScope)),
    );
  }
  return true;
}

const scopedAclPolicies = new WeakMap<GraphStore, {
  base: ResolvedAclPolicy;
  effective: ResolvedAclPolicy;
}>();

export function runWithScopedAclPolicy<T>(
  store: GraphStore,
  aclPolicies: readonly AclPolicyOptions[],
  fn: (policy: ResolvedAclPolicy) => T,
): T {
  const previous = scopedAclPolicies.get(store);
  const base = previous?.base ?? store.getAclPolicy();
  const effective = aclPolicies.reduce<ResolvedAclPolicy>(mergeAclPolicy, base);
  scopedAclPolicies.set(store, { base, effective });
  try {
    return fn(effective);
  } finally {
    if (previous) scopedAclPolicies.set(store, previous);
    else scopedAclPolicies.delete(store);
  }
}

export function frozenRevisionTargetFromRender(text: string): string | null {
  return /^<revision of="([^"]+)"/.exec(text)?.[1] ?? null;
}

function validateAllowUntrustedContent(value: unknown): void {
  if (value !== undefined && typeof value !== "boolean") {
    throw new ContextGraphError("'allowUntrustedContent' must be a boolean", "VALIDATION_ERROR", 400);
  }
}

function readJsonWriteField<T extends object>(input: T, field: keyof T & string): unknown {
  try {
    return input[field];
  } catch {
    throw new ContextGraphError(`${field} must be a readable JSON value`, "VALIDATION_ERROR", 400);
  }
}

function snapshotJsonValue(raw: unknown): unknown {
  const serialized = JSON.stringify(raw);
  if (serialized === undefined) throw new TypeError();
  return JSON.parse(serialized) as unknown;
}

function isJsonRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeJsonRecord(
  raw: unknown,
  field: string,
  allowUntrustedContent?: boolean,
): Record<string, unknown> {
  if (raw === undefined) return {};
  let parsed: unknown;
  try {
    if (!isJsonRecord(raw)) throw new TypeError();
    parsed = snapshotJsonValue(raw);
  } catch {
    throw new ContextGraphError(`${field} must be a JSON-serializable object`, "VALIDATION_ERROR", 400);
  }
  if (!isJsonRecord(parsed)) {
    assertSafeWriteContent({ [field]: parsed }, { allowUntrustedContent });
    throw new ContextGraphError(`${field} must serialize to a JSON object`, "VALIDATION_ERROR", 400);
  }
  return parsed;
}

function normalizeJsonArray<T>(
  raw: unknown,
  field: string,
  allowUntrustedContent?: boolean,
): T[] {
  if (raw === undefined) return [];
  let parsed: unknown;
  try {
    if (!Array.isArray(raw)) throw new TypeError();
    parsed = snapshotJsonValue(raw);
  } catch {
    throw new ContextGraphError(`${field} must be a JSON-serializable array`, "VALIDATION_ERROR", 400);
  }
  if (!Array.isArray(parsed)) {
    assertSafeWriteContent({ [field]: parsed }, { allowUntrustedContent });
    throw new ContextGraphError(`${field} must serialize to a JSON array`, "VALIDATION_ERROR", 400);
  }
  return parsed as T[];
}

function attachSecurityGuard(metadata: Record<string, unknown>, guard: SecurityGuardMetadata): void {
  // Artifact ingestion can detect additional rules in the original, unabridged event.
  const prior = metadata.securityGuard as Partial<SecurityGuardMetadata> | undefined;
  const priorRules = prior?.untrustedContent === true && prior.injectionDetected === true &&
    Array.isArray(prior.matchedRules)
    ? prior.matchedRules.filter((rule) => typeof rule === "string")
    : [];
  metadata.securityGuard = {
    ...guard,
    matchedRules: [...new Set([...priorRules, ...guard.matchedRules])].sort(),
  };
}

function edgesBetweenNodes(edges: GraphEdge[], nodes: GraphNode[]): GraphEdge[] {
  const nodeIds = new Set(nodes.map((node) => node.id));
  return edges.filter((edge) => nodeIds.has(edge.sourceId) && nodeIds.has(edge.targetId));
}

interface MatchedCorrectionTarget {
  node: GraphNode;
  updatedContent: string;
  matchedOps: CorrectionOperation[];
  bestTier: 1 | 2 | 3 | 4;
}

function higherPriorityTier(a: ContextTier, b: ContextTier): ContextTier {
  return TIER_PRIORITY[b] > TIER_PRIORITY[a] ? b : a;
}

function isEligibleCorrectionTarget(node: GraphNode): boolean {
  if (node.status !== "active") return false;
  if (
    node.kind === "system" ||
    node.kind === "artifact" ||
    node.kind === "observation" ||
    node.kind === "summary"
  ) {
    return false;
  }
  if (node.kind === "fact" && node.role === "assistant") {
    return false;
  }
  if (node.resourceKey && NON_CORRECTABLE_RESOURCE_PREFIX_RE.test(node.resourceKey)) {
    return false;
  }
  return true;
}

function scopeMatchesHint(node: GraphNode, scopeHint: string): boolean {
  if (node.scope === scopeHint) return true;
  if (node.scope === "global") {
    const bareName = scopeHint.replace(/^(?:task|project):/, "");
    if (bareName && node.content.toLowerCase().includes(bareName.toLowerCase())) {
      return true;
    }
  }
  return false;
}

function clampSalience(v: number): number {
  if (!Number.isFinite(v)) return 0.5;
  return Math.max(0, Math.min(1, v));
}

function sanitizeMermaidLabel(raw: string): string {
  return raw
    .replace(/[\r\n]+/g, " ")
    .replace(/[<>"]/g, "'")
    .replace(/\[/g, "(")
    .replace(/\]/g, ")")
    .replace(/\s+/g, " ")
    .trim();
}

export class GraphStore {
  readonly dbPath: string;
  private readonly db: DatabaseSync;
  private readonly aclPolicyOverride?: AclPolicyOptions;
  private closed = false;
  private txDepth = 0;
  #scopedWriteOptions?: ExpandNodeOptions;

  constructor(dbPath = ":memory:", options?: { aclPolicy?: AclPolicyOptions }) {
    this.aclPolicyOverride = options?.aclPolicy;
    this.dbPath = dbPath === ":memory:" ? ":memory:" : resolve(dbPath);
    if (this.dbPath !== ":memory:") {
      mkdirSync(dirname(this.dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    this.initSchema();
  }

  getAclPolicy(): ResolvedAclPolicy {
    return scopedAclPolicies.get(this)?.effective ?? resolveAclPolicy(this.aclPolicyOverride);
  }

  private getEffectiveAclPolicy(): ResolvedAclPolicy {
    return scopedAclPolicies.get(this)?.effective ?? this.getAclPolicy();
  }

  /** Preserve the request view through synchronous writes, including legacy overrides. */
  runWithScopedWrites<T>(opts: ExpandNodeOptions, fn: () => T): T {
    const previous = this.#scopedWriteOptions;
    this.#scopedWriteOptions = opts;
    try {
      return fn();
    } finally {
      this.#scopedWriteOptions = previous;
    }
  }

  private resolveWriteViewerAccess(opts?: ExpandNodeOptions): ViewerAccessContext {
    const effective = this.#scopedWriteOptions ?? opts;
    return {
      viewerScopes: effective?.viewerScopes,
      policy: this.getEffectiveAclPolicy(),
    };
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA synchronous = NORMAL;

      CREATE TABLE IF NOT EXISTS graphs (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        default_budget INTEGER NOT NULL DEFAULT 4096,
        compile_count INTEGER NOT NULL DEFAULT 0,
        last_compiled_tokens_json TEXT NOT NULL DEFAULT '[]',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS nodes (
        id TEXT NOT NULL,
        graph_id TEXT NOT NULL REFERENCES graphs(id) ON DELETE CASCADE,
        seq INTEGER NOT NULL,
        turn INTEGER NOT NULL DEFAULT 1,
        kind TEXT NOT NULL,
        role TEXT NOT NULL,
        scope TEXT NOT NULL DEFAULT 'global',
        tier TEXT NOT NULL,
        content TEXT NOT NULL,
        summary TEXT NOT NULL,
        stub TEXT NOT NULL,
        tokens INTEGER NOT NULL,
        summary_tokens INTEGER NOT NULL,
        stub_tokens INTEGER NOT NULL,
        salience REAL NOT NULL DEFAULT 0.7,
        status TEXT NOT NULL DEFAULT 'active',
        resource_key TEXT,
        version INTEGER NOT NULL DEFAULT 1,
        superseded_by TEXT,
        embedding_json TEXT NOT NULL DEFAULT '[]',
        metadata_json TEXT NOT NULL DEFAULT '{}',
        frozen_render TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (graph_id, id)
      );

      CREATE INDEX IF NOT EXISTS idx_nodes_graph_seq ON nodes(graph_id, seq);
      CREATE INDEX IF NOT EXISTS idx_nodes_graph_status ON nodes(graph_id, status);
      CREATE INDEX IF NOT EXISTS idx_nodes_graph_resource ON nodes(graph_id, resource_key);

      CREATE TABLE IF NOT EXISTS edges (
        id TEXT NOT NULL,
        graph_id TEXT NOT NULL REFERENCES graphs(id) ON DELETE CASCADE,
        source_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        weight REAL NOT NULL DEFAULT 1.0,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        PRIMARY KEY (graph_id, id),
        UNIQUE (graph_id, source_id, target_id, kind),
        FOREIGN KEY (graph_id, source_id) REFERENCES nodes(graph_id, id) ON DELETE CASCADE,
        FOREIGN KEY (graph_id, target_id) REFERENCES nodes(graph_id, id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_edges_graph_kind ON edges(graph_id, kind);
      CREATE INDEX IF NOT EXISTS idx_edges_graph_source ON edges(graph_id, source_id);
      CREATE INDEX IF NOT EXISTS idx_edges_graph_target ON edges(graph_id, target_id);
    `);
    const nodeCols = this.db.prepare("PRAGMA table_info(nodes)").all() as Array<{ name: string }>;
    const addColumn = (name: string, definition: string): void => {
      if (!nodeCols.some((col) => col.name === name)) {
        this.db.exec(`ALTER TABLE nodes ADD COLUMN ${name} ${definition}`);
        nodeCols.push({ name });
      }
    };
    addColumn("frozen_render", "TEXT");
    addColumn("author_id", "TEXT");
    addColumn("authority", "TEXT NOT NULL DEFAULT 'agent_proposal'");
    addColumn("acl_scopes_json", "TEXT NOT NULL DEFAULT '[]'");
    addColumn("valid_from", "TEXT");
    addColumn("valid_to", "TEXT");
    addColumn("recorded_at", "TEXT");
    addColumn("invalidated_at", "TEXT");
    addColumn("evidence_refs_json", "TEXT NOT NULL DEFAULT '[]'");
    this.db.exec("CREATE INDEX IF NOT EXISTS idx_nodes_graph_resource_version ON nodes(graph_id, resource_key, version)");
  }

  close(): void {
    if (!this.closed) {
      this.db.close();
      this.closed = true;
    }
  }

  private hydrateGraph(row: RawGraphRow): GraphRecord {
    return {
      id: row.id,
      name: row.name,
      description: row.description,
      defaultBudget: row.default_budget,
      compileCount: row.compile_count,
      lastCompiledTokenIds: JSON.parse(row.last_compiled_tokens_json) as number[],
      metadata: JSON.parse(row.metadata_json) as Record<string, unknown>,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private hydrateNode(row: RawNodeRow): GraphNode {
    return {
      id: row.id,
      graphId: row.graph_id,
      seq: row.seq,
      turn: row.turn,
      kind: row.kind,
      role: row.role,
      scope: row.scope,
      tier: row.tier,
      content: row.content,
      summary: row.summary,
      stub: row.stub,
      tokens: row.tokens,
      summaryTokens: row.summary_tokens,
      stubTokens: row.stub_tokens,
      salience: row.salience,
      status: row.status,
      resourceKey: row.resource_key,
      version: row.version,
      supersededBy: row.superseded_by,
      embedding: JSON.parse(row.embedding_json) as number[],
      metadata: JSON.parse(row.metadata_json) as Record<string, unknown>,
      frozenRender: row.frozen_render ?? null,
      authorId: row.author_id ?? null,
      authority:
        row.authority && NODE_AUTHORITIES.includes(row.authority as GraphNode["authority"])
          ? (row.authority as GraphNode["authority"])
          : defaultAuthorityForKind(row.kind),
      aclScopes: this.parseJsonArray(row.acl_scopes_json) as string[],
      validFrom: row.valid_from ?? row.created_at,
      validTo: row.valid_to ?? null,
      recordedAt: row.recorded_at ?? row.created_at,
      invalidatedAt: row.invalidated_at ?? null,
      evidenceRefs: this.parseJsonArray(row.evidence_refs_json) as GraphNode["evidenceRefs"],
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private parseJsonArray(value: string | null | undefined): unknown[] {
    if (!value) return [];
    try {
      const parsed = JSON.parse(value) as unknown;
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  private hydrateEdge(row: RawEdgeRow): GraphEdge {
    return {
      id: row.id,
      graphId: row.graph_id,
      sourceId: row.source_id,
      targetId: row.target_id,
      kind: row.kind,
      weight: row.weight,
      metadata: JSON.parse(row.metadata_json) as Record<string, unknown>,
      createdAt: row.created_at,
    };
  }

  /**
   * Executes `fn` inside a single atomic SQLite transaction (`BEGIN IMMEDIATE` /
   * `COMMIT` / `ROLLBACK`). Supports safe re-entrant nested calls via SQLite
   * `SAVEPOINT`s so callers can batch multi-write workflows without issuing
   * nested `BEGIN IMMEDIATE` errors or per-statement WAL fsyncs.
   */
  runInTransaction<T>(fn: () => T): T {
    if (this.txDepth === 0) {
      this.db.exec("BEGIN IMMEDIATE");
      this.txDepth = 1;
      try {
        const result = fn();
        this.db.exec("COMMIT");
        return result;
      } catch (err) {
        try {
          this.db.exec("ROLLBACK");
        } catch {
          // Ignore rollback errors if SQLite already aborted the transaction
        }
        throw err;
      } finally {
        this.txDepth = 0;
      }
    }

    const spName = `cg_sp_${this.txDepth}`;
    this.db.exec(`SAVEPOINT ${spName}`);
    this.txDepth++;
    try {
      const result = fn();
      this.db.exec(`RELEASE SAVEPOINT ${spName}`);
      return result;
    } catch (err) {
      try {
        this.db.exec(`ROLLBACK TO SAVEPOINT ${spName}`);
        this.db.exec(`RELEASE SAVEPOINT ${spName}`);
      } catch {
        // Ignore savepoint cleanup errors if outer transaction was aborted
      }
      throw err;
    } finally {
      this.txDepth--;
    }
  }

  hasGraph(graphId: string): boolean {
    const row = this.db
      .prepare("SELECT 1 FROM graphs WHERE id = ?")
      .get(graphId);
    return Boolean(row);
  }

  private ensureGraphExists(graphId: string): GraphRecord {
    const row = this.db
      .prepare("SELECT * FROM graphs WHERE id = ?")
      .get(graphId) as RawGraphRow | undefined;
    if (!row) {
      throw new NotFoundError(`Graph '${graphId}' not found`);
    }
    return this.hydrateGraph(row);
  }

  createGraph(input: CreateGraphInput): GraphRecord {
    if (!input.name || typeof input.name !== "string") {
      throw new ContextGraphError("Graph 'name' is required", "VALIDATION_ERROR", 400);
    }
    const id = input.id?.trim() || `cg_${randomUUID().slice(0, 12)}`;
    const now = new Date().toISOString();
    const defaultBudget =
      typeof input.defaultBudget === "number" && input.defaultBudget >= 128
        ? Math.floor(input.defaultBudget)
        : DEFAULT_BUDGET_TOKENS;

    const existing = this.db.prepare("SELECT id FROM graphs WHERE id = ?").get(id);
    if (existing) {
      throw new ContextGraphError(`Graph '${id}' already exists`, "ALREADY_EXISTS", 409);
    }

    this.db
      .prepare(
        `INSERT INTO graphs (
          id, name, description, default_budget, compile_count,
          last_compiled_tokens_json, metadata_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 0, '[]', ?, ?, ?)`,
      )
      .run(
        id,
        input.name.trim(),
        input.description?.trim() ?? "",
        defaultBudget,
        JSON.stringify(input.metadata ?? {}),
        now,
        now,
      );

    return this.getGraph(id);
  }

  listGraphs(): GraphRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM graphs ORDER BY created_at DESC")
      .all() as unknown as RawGraphRow[];
    return rows.map((r) => this.hydrateGraph(r));
  }

  getGraph(graphId: string): GraphRecord {
    return this.ensureGraphExists(graphId);
  }

  deleteGraph(graphId: string, opts?: ExpandNodeOptions): boolean {
    const viewerAccess = this.resolveWriteViewerAccess(opts);
    return this.runInTransaction(() => {
      if (!this.hasGraph(graphId)) {
        return false;
      }
      for (const node of this.listAllNodesRaw(graphId)) {
        if (!isNodeVisibleToScopes(node, viewerAccess.viewerScopes, viewerAccess.policy)) {
          throw new ContextGraphError(
            "Cannot delete graph containing nodes outside caller's visible ACL scopes",
            "ACL_FORBIDDEN",
            403,
          );
        }
      }
      const res = this.db.prepare("DELETE FROM graphs WHERE id = ?").run(graphId);
      return Number(res.changes) > 0;
    });
  }

  countsSummary(): { graphsCount: number; nodesCount: number; edgesCount: number } {
    const g = this.db.prepare("SELECT COUNT(*) as c FROM graphs").get() as { c: number };
    const n = this.db.prepare("SELECT COUNT(*) as c FROM nodes").get() as { c: number };
    const e = this.db.prepare("SELECT COUNT(*) as c FROM edges").get() as { c: number };
    return { graphsCount: Number(g.c), nodesCount: Number(n.c), edgesCount: Number(e.c) };
  }

  saveCompiledTokens(graphId: string, tokenIds: readonly number[]): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE graphs
         SET last_compiled_tokens_json = ?, compile_count = compile_count + 1, updated_at = ?
         WHERE id = ?`,
      )
      .run(JSON.stringify(tokenIds), now, graphId);
  }

  /**
   * Persist the first Zone 1 render. Never overwrites an existing freeze and
   * never touches `last_compiled_tokens_json`.
   */
  freezeNodeRender(graphId: string, nodeId: string, rendered: string): void {
    if (!rendered) return;
    this.db
      .prepare(
        `UPDATE nodes SET frozen_render = ?
         WHERE graph_id = ? AND id = ? AND frozen_render IS NULL`,
      )
      .run(rendered, graphId, nodeId);
  }

  /** Read-only node expand. Does not write tokens, status, or frozen bytes. */
  expandNode(graphId: string, nodeId: string, opts?: ExpandNodeOptions): ExpandedNode {
    const node = this.requireVisibleNodeRaw(graphId, nodeId, opts?.viewerScopes);
    return {
      nodeId: node.id,
      content: node.content,
      version: node.version,
      status: node.status,
      resourceKey: node.resourceKey,
    };
  }

  /** ACL-checked node lookup; fails closed when caller scopes are omitted. */
  getNode(graphId: string, nodeId: string, opts?: ExpandNodeOptions): GraphNode {
    const viewerAccess = this.resolveWriteViewerAccess(opts);
    return this.requireVisibleNodeRaw(graphId, nodeId, viewerAccess.viewerScopes, viewerAccess.policy);
  }

  private requireVisibleNodeRaw(
    graphId: string,
    nodeId: string,
    viewerScopes?: readonly string[],
    policy = this.getEffectiveAclPolicy(),
  ): GraphNode {
    const node = this.getNodeRaw(graphId, nodeId);
    if (!isNodeVisibleToScopes(node, viewerScopes, policy)) {
      throw new NotFoundError(`Node '${nodeId}' not found in graph '${graphId}'`);
    }
    return this.redactHiddenNodeReferences(node, viewerScopes, policy);
  }

  /** Unfiltered lookup for trusted internal callers. */
  getNodeRaw(graphId: string, nodeId: string): GraphNode {
    this.ensureGraphExists(graphId);
    const row = this.db
      .prepare("SELECT * FROM nodes WHERE graph_id = ? AND id = ?")
      .get(graphId, nodeId) as RawNodeRow | undefined;
    if (!row) {
      throw new NotFoundError(`Node '${nodeId}' not found in graph '${graphId}'`);
    }
    return this.hydrateNode(row);
  }

  listNodes(graphId: string, filter?: ListNodesFilter): GraphNode[] {
    const policy = this.getEffectiveAclPolicy();
    return this.listAllNodesRaw(graphId, filter)
      .filter((node) => isNodeVisibleToScopes(node, filter?.viewerScopes, policy))
      .map((node) => this.redactHiddenNodeReferences(node, filter?.viewerScopes, policy));
  }

  /** Unfiltered listing for trusted internal callers. */
  listAllNodesRaw(
    graphId: string,
    filter?: Omit<ListNodesFilter, "viewerScopes">,
  ): GraphNode[] {
    this.ensureGraphExists(graphId);
    const clauses = ["graph_id = ?"];
    const params: Array<string | number> = [graphId];
    if (filter?.status) {
      clauses.push("status = ?");
      params.push(filter.status);
    }
    if (filter?.kind) {
      clauses.push("kind = ?");
      params.push(filter.kind);
    }
    if (filter?.scope) {
      clauses.push("scope = ?");
      params.push(filter.scope);
    }
    if (filter?.resourceKey) {
      clauses.push("resource_key = ?");
      params.push(filter.resourceKey);
    }
    const sql = `SELECT * FROM nodes WHERE ${clauses.join(" AND ")} ORDER BY seq ASC`;
    const rows = this.db.prepare(sql).all(...params) as unknown as RawNodeRow[];
    return rows.map((r) => this.hydrateNode(r));
  }

  listEdges(graphId: string, filter?: ListEdgesFilter): GraphEdge[] {
    const policy = this.getEffectiveAclPolicy();
    const nodes = this.listAllNodesRaw(graphId).filter(
      (node) => isNodeVisibleToScopes(node, filter?.viewerScopes, policy),
    );
    return edgesBetweenNodes(this.listAllEdgesRaw(graphId, filter), nodes);
  }

  /** Unfiltered listing for trusted internal callers. */
  listAllEdgesRaw(graphId: string, filter?: Omit<ListEdgesFilter, "viewerScopes">): GraphEdge[] {
    this.ensureGraphExists(graphId);
    if (filter?.kind) {
      const rows = this.db
        .prepare("SELECT * FROM edges WHERE graph_id = ? AND kind = ? ORDER BY created_at ASC, id ASC")
        .all(graphId, filter.kind) as unknown as RawEdgeRow[];
      return rows.map((r) => this.hydrateEdge(r));
    }
    const rows = this.db
      .prepare("SELECT * FROM edges WHERE graph_id = ? ORDER BY created_at ASC, id ASC")
      .all(graphId) as unknown as RawEdgeRow[];
    return rows.map((r) => this.hydrateEdge(r));
  }

  private redactHiddenNodeReferences(
    node: GraphNode,
    viewerScopes: readonly string[] | undefined,
    policy: ResolvedAclPolicy,
    visibleIds?: ReadonlySet<string>,
  ): GraphNode {
    const isVisible = (id: string): boolean => {
      if (visibleIds) return visibleIds.has(id);
      const row = this.db
        .prepare("SELECT acl_scopes_json FROM nodes WHERE graph_id = ? AND id = ?")
        .get(node.graphId, id) as Pick<RawNodeRow, "acl_scopes_json"> | undefined;
      return row !== undefined && isNodeVisibleToScopes(
        { aclScopes: this.parseJsonArray(row.acl_scopes_json) as string[] }, viewerScopes, policy,
      );
    };
    const predecessor = node.frozenRender && frozenRevisionTargetFromRender(node.frozenRender);
    const supersededBy = node.supersededBy && !isVisible(node.supersededBy) ? null : node.supersededBy;
    const frozenRender = predecessor && !isVisible(predecessor) ? null : node.frozenRender;
    if (supersededBy === node.supersededBy && frozenRender === node.frozenRender) return node;
    return { ...node, supersededBy, frozenRender };
  }

  private getActiveTaskScope(graphId: string): string | null {
    const row = this.db
      .prepare("SELECT metadata_json FROM graphs WHERE id = ?")
      .get(graphId) as { metadata_json: string } | undefined;
    if (!row) return null;
    try {
      const meta = JSON.parse(row.metadata_json) as Record<string, unknown>;
      return typeof meta.activeTaskScope === "string" && meta.activeTaskScope.trim()
        ? meta.activeTaskScope.trim()
        : null;
    } catch {
      return null;
    }
  }

  private setActiveTaskScope(graphId: string, activeTaskScope: string, now: string): void {
    const row = this.db
      .prepare("SELECT metadata_json FROM graphs WHERE id = ?")
      .get(graphId) as { metadata_json: string } | undefined;
    if (!row) return;
    let meta: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(row.metadata_json) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        meta = parsed as Record<string, unknown>;
      }
    } catch {
      meta = {};
    }
    if (meta.activeTaskScope === activeTaskScope) return;
    meta.activeTaskScope = activeTaskScope;
    this.db
      .prepare("UPDATE graphs SET metadata_json = ?, updated_at = ? WHERE id = ?")
      .run(JSON.stringify(meta), now, graphId);
  }

  private isRowVisible(row: Pick<RawNodeRow, "acl_scopes_json">, access: ViewerAccessContext): boolean {
    return isNodeVisibleToScopes(
      { aclScopes: this.parseJsonArray(row.acl_scopes_json) as string[] }, access.viewerScopes, access.policy,
    );
  }

  private maxVisibleTurn(graphId: string, viewerAccess: ViewerAccessContext): number {
    const rows = this.db
      .prepare("SELECT turn, acl_scopes_json FROM nodes WHERE graph_id = ? ORDER BY turn DESC")
      .all(graphId) as unknown as Array<Pick<RawNodeRow, "turn" | "acl_scopes_json">>;
    return rows.find((row) => this.isRowVisible(row, viewerAccess))?.turn ?? 0;
  }

  private findCorrectionTargets(
    graphId: string,
    corrections: readonly CorrectionOperation[],
    preferredScope: string,
    activeTaskScope: string | null,
    viewerAccess: ViewerAccessContext,
    incomingAclScopes: readonly string[] = [],
    inheritTargetAcl = false,
  ): MatchedCorrectionTarget[] {
    if (corrections.length === 0) return [];
    const activeRows = this.db
      .prepare("SELECT * FROM nodes WHERE graph_id = ? AND status = 'active' ORDER BY seq ASC")
      .all(graphId) as unknown as RawNodeRow[];
    const candidates = activeRows
      .map((r) => this.hydrateNode(r))
      .filter((node) =>
        isEligibleCorrectionTarget(node) &&
        isNodeVisibleToScopes(node, viewerAccess.viewerScopes, viewerAccess.policy) &&
        (inheritTargetAcl || canCopyAclInto(node, incomingAclScopes, viewerAccess.policy)),
      );
    if (candidates.length === 0) return [];

    // Match each operation independently against active candidates, then aggregate per target node
    const opsByTargetId = new Map<
      string,
      { node: GraphNode; ops: CorrectionOperation[]; bestTier: 1 | 2 | 3 | 4 }
    >();

    for (const op of corrections) {
      const opScope =
        op.targetScopeHint ?? (preferredScope !== "global" ? preferredScope : activeTaskScope);

      interface ScoredCandidate {
        node: GraphNode;
        matchTier: 1 | 2 | 3 | 4;
        inPreferredScope: boolean;
        zonePriority: number;
      }

      const scored: ScoredCandidate[] = [];
      for (const cand of candidates) {
        // Guard explicit named scope hints (e.g. `更正海棠项目：...`) from crossing into another project's scope
        if (
          op.targetScopeHint &&
          cand.scope !== op.targetScopeHint &&
          cand.scope !== "global"
        ) {
          continue;
        }
        const res = applyCorrectionsToNodeContent(cand.content, [op], cand.kind);
        if (!res.applied || res.bestTier === 0) continue;

        const inPreferredScope = opScope
          ? scopeMatchesHint(cand, opScope)
          : cand.scope === "global";
        scored.push({
          node: cand,
          matchTier: res.bestTier,
          inPreferredScope,
          zonePriority: TIER_PRIORITY[cand.tier],
        });
      }

      if (scored.length === 0) continue;

      const hasExplicitOldAnchor =
        op.kind === "replace" ||
        (op.kind === "field_update" && Boolean(op.oldValue));

      // Prefer candidates in the matching scope when any exist
      let pool = scored;
      if (opScope) {
        const scopeMatches = scored.filter((s) => s.inPreferredScope);
        if (scopeMatches.length > 0) {
          pool = scopeMatches;
        } else if (!hasExplicitOldAnchor && op.targetScopeHint) {
          // Explicit named scope hint with zero candidates in that scope -> do not clobber another scope
          continue;
        }
      }

      // Narrow to strictest match tier (1 < 2 < 3 < 4)
      let minTier: 1 | 2 | 3 | 4 = 4;
      for (const item of pool) {
        if (item.matchTier < minTier) minTier = item.matchTier;
      }
      pool = pool.filter((s) => s.matchTier === minTier);

      // Sort highest-priority Zone first, then most recent seq
      pool.sort((a, b) => {
        if (b.zonePriority !== a.zonePriority) return b.zonePriority - a.zonePriority;
        return b.node.seq - a.node.seq;
      });

      // For unscoped field updates without an oldValue, or non-KV typed corrections, target ONLY the top winning node
      // to avoid over-superseding unrelated scopes or multiple distinct statements.
      const winners =
        !hasExplicitOldAnchor &&
        (op.kind === "field_update" ||
          (op.kind === "typed_correction" && !op.normalizedField))
          ? [pool[0]!]
          : pool;

      for (const win of winners) {
        const existing = opsByTargetId.get(win.node.id);
        if (existing) {
          existing.ops.push(op);
          if (win.matchTier < existing.bestTier) existing.bestTier = win.matchTier;
        } else {
          opsByTargetId.set(win.node.id, {
            node: win.node,
            ops: [op],
            bestTier: win.matchTier,
          });
        }
      }
    }

    const results: MatchedCorrectionTarget[] = [];
    for (const entry of opsByTargetId.values()) {
      const patched = applyCorrectionsToNodeContent(entry.node.content, entry.ops, entry.node.kind);
      if (patched.applied) {
        results.push({
          node: entry.node,
          updatedContent: patched.content,
          matchedOps: entry.ops,
          bestTier: entry.bestTier,
        });
      }
    }

    // Order highest-priority target first (Zone 1 > Zone 2, highest salience, latest seq)
    results.sort((a, b) => {
      const tierDiff = TIER_PRIORITY[b.node.tier] - TIER_PRIORITY[a.node.tier];
      if (tierDiff !== 0) return tierDiff;
      if (b.node.salience !== a.node.salience) return b.node.salience - a.node.salience;
      return b.node.seq - a.node.seq;
    });

    return results;
  }

  private addNodeInternal(
    graphId: string,
    input: AddNodeInput,
    internalOpts: InternalAddNodeOptions,
  ): { node: GraphNode; autoEdges: GraphEdge[]; supersededIds: string[] } {
    if (!NODE_KINDS.includes(input.kind)) {
      throw new ContextGraphError(
        `Invalid node 'kind'; expected one of: ${NODE_KINDS.join(", ")}`,
        "VALIDATION_ERROR",
        400,
      );
    }
    const inputContent = input.content;
    if (typeof inputContent !== "string" || inputContent.trim().length === 0) {
      throw new ContextGraphError("Node 'content' must be a non-empty string", "VALIDATION_ERROR", 400);
    }
    const role = input.role ?? DEFAULT_ROLE_BY_KIND[input.kind];
    if (!MESSAGE_ROLES.includes(role)) {
      throw new ContextGraphError(
        `Invalid 'role'; expected one of: ${MESSAGE_ROLES.join(", ")}`,
        "VALIDATION_ERROR",
        400,
      );
    }
    let kind: NodeKind = input.kind;
    let tier = input.tier ?? DEFAULT_TIER_BY_KIND[input.kind];
    if (!CONTEXT_TIERS.includes(tier)) {
      throw new ContextGraphError(
        `Invalid 'tier'; expected one of: ${CONTEXT_TIERS.join(", ")}`,
        "VALIDATION_ERROR",
        400,
      );
    }
    const status = input.status ?? "active";
    if (!NODE_STATUSES.includes(status)) {
      throw new ContextGraphError(
        `Invalid 'status'; expected one of: ${NODE_STATUSES.join(", ")}`,
        "VALIDATION_ERROR",
        400,
      );
    }
    const authorIdInput = input.authorId;
    const authority = input.authority ?? (authorIdInput ? "agent_proposal" : defaultAuthorityForKind(kind));
    if (!NODE_AUTHORITIES.includes(authority)) {
      throw new ContextGraphError(
        `Invalid 'authority'; expected one of: ${NODE_AUTHORITIES.join(", ")}`,
        "VALIDATION_ERROR",
        400,
      );
    }
    if (input.onConflict !== undefined && input.onConflict !== "fork_conflict" && input.onConflict !== "reject") {
      throw new ContextGraphError(
        "Invalid 'onConflict'; expected 'fork_conflict' or 'reject'",
        "VALIDATION_ERROR",
        400,
      );
    }

    const {
      id: inputId,
      scope: inputScope,
      summary: inputSummary,
      stub: inputStub,
      resourceKey: inputResourceKey,
      expectedParentNodeId,
      expectedVersion,
      allowUntrustedContent,
    } = input;
    if (inputId != null && typeof inputId !== "string") {
      throw new ContextGraphError("'id' must be a string", "VALIDATION_ERROR", 400);
    }
    if (inputResourceKey != null && typeof inputResourceKey !== "string") {
      throw new ContextGraphError("'resourceKey' must be a string or null", "VALIDATION_ERROR", 400);
    }
    if (expectedParentNodeId !== undefined && typeof expectedParentNodeId !== "string") {
      throw new ContextGraphError("'expectedParentNodeId' must be a string", "VALIDATION_ERROR", 400);
    }
    if (expectedVersion !== undefined && typeof expectedVersion !== "number") {
      throw new ContextGraphError("'expectedVersion' must be a number", "VALIDATION_ERROR", 400);
    }
    if (!internalOpts.skipSecurityGuard) validateAllowUntrustedContent(allowUntrustedContent);
    const metadata = normalizeJsonRecord(readJsonWriteField(input, "metadata"), "metadata", allowUntrustedContent);
    const evidenceRefs = normalizeJsonArray<EvidenceRef>(
      readJsonWriteField(input, "evidenceRefs"), "evidenceRefs", allowUntrustedContent,
    );
    const inlineEdgeTargets = {
      dependsOn: normalizeJsonArray<string>(readJsonWriteField(input, "dependsOn"), "dependsOn", allowUntrustedContent),
      scopedTo: normalizeJsonArray<string>(readJsonWriteField(input, "scopedTo"), "scopedTo", allowUntrustedContent),
      summarizes: normalizeJsonArray<string>(readJsonWriteField(input, "summarizes"), "summarizes", allowUntrustedContent),
      elaborates: normalizeJsonArray<string>(readJsonWriteField(input, "elaborates"), "elaborates", allowUntrustedContent),
      conflictsWith: normalizeJsonArray<string>(readJsonWriteField(input, "conflictsWith"), "conflictsWith", allowUntrustedContent),
    };
    const rawAclScopes = readJsonWriteField(input, "aclScopes");
    const normalizedAclScopes = Array.isArray(rawAclScopes)
      ? normalizeJsonArray<unknown>(rawAclScopes, "aclScopes", allowUntrustedContent)
      : [];
    const aclScopes = normalizedAclScopes
      .filter((scope): scope is string => typeof scope === "string" && scope.trim().length > 0)
      .map((scope) => scope.trim());
    if (!internalOpts.skipSecurityGuard) {
      const guard = assertSafeWriteContent(
        {
          id: inputId,
          scope: inputScope,
          authorId: authorIdInput,
          content: inputContent,
          summary: inputSummary,
          stub: inputStub,
          metadata,
          resourceKey: inputResourceKey,
          expectedParentNodeId,
          evidenceRefs,
          aclScopes: normalizedAclScopes,
          ...inlineEdgeTargets,
        },
        { allowUntrustedContent },
      );
      if (guard) attachSecurityGuard(metadata, guard);
    }
    for (const [field, targets] of Object.entries(inlineEdgeTargets)) {
      if (targets.some((id) => typeof id !== "string")) {
        throw new ContextGraphError(`${field} must contain only node IDs`, "VALIDATION_ERROR", 400);
      }
    }

    const { viewerAccess } = internalOpts;
    const seqRow = this.db
      .prepare("SELECT COALESCE(MAX(seq), 0) as max_seq FROM nodes WHERE graph_id = ?")
      .get(graphId) as { max_seq: number };
    const seq = Number(seqRow.max_seq) + 1;
    const turn = typeof input.turn === "number" && input.turn >= 1
      ? Math.floor(input.turn)
      : Math.max(1, this.maxVisibleTurn(graphId, viewerAccess));

    const id = inputId?.trim() || `n_${seq}_${randomUUID().slice(0, 8)}`;
    const dup = this.db
      .prepare("SELECT id FROM nodes WHERE graph_id = ? AND id = ?")
      .get(graphId, id);
    if (dup) {
      throw new ContextGraphError(`Node '${id}' already exists in graph '${graphId}'`, "ALREADY_EXISTS", 409);
    }

    let resourceKey = inputResourceKey?.trim() || null;
    let priorActiveForResource: RawNodeRow[] = [];
    let activeHead: RawNodeRow | undefined;
    let casConflict = false;
    let authorityGuardNodes: RawNodeRow[] = [];

    if (resourceKey && status === "active") {
      priorActiveForResource = this.db
        .prepare("SELECT * FROM nodes WHERE graph_id = ? AND resource_key = ? AND status = 'active' ORDER BY seq ASC")
        .all(graphId, resourceKey) as unknown as RawNodeRow[];
      priorActiveForResource = priorActiveForResource.filter((row) => this.isRowVisible(row, viewerAccess));
      activeHead = priorActiveForResource[priorActiveForResource.length - 1];
      if (activeHead && (expectedParentNodeId !== undefined || expectedVersion !== undefined)) {
        casConflict =
          (expectedParentNodeId !== undefined && activeHead.id !== expectedParentNodeId) ||
          (expectedVersion !== undefined && activeHead.version !== expectedVersion);
        if (casConflict && input.onConflict === "reject") {
          throw new ConflictError(resourceKey, activeHead.id, expectedParentNodeId);
        }
      }
      const incomingRank = AUTHORITY_RANK[authority] ?? 1;
      authorityGuardNodes = priorActiveForResource.filter(
        (row) => (AUTHORITY_RANK[row.authority ?? "agent_proposal"] ?? 1) > incomingRank,
      );
    }

    let content = inputContent;
    let salience = clampSalience(input.salience ?? DEFAULT_SALIENCE_BY_KIND[input.kind]);
    let scope = inputScope?.trim() || "global";
    const correctionSupersedeTargets: GraphNode[] = [];

    // Automatic conversational correction supersession for direct `addNode` / HTTP `/nodes` / MCP `cg_add_node`
    const canAutoCorrect =
      !internalOpts.skipAutoCorrection &&
      status === "active" &&
      priorActiveForResource.length === 0 &&
      inlineEdgeTargets.conflictsWith.length === 0 &&
      kind !== "system" &&
      kind !== "artifact" &&
      kind !== "observation" &&
      kind !== "summary" &&
      !(kind === "fact" && role === "assistant") &&
      !(resourceKey && NON_CORRECTABLE_RESOURCE_PREFIX_RE.test(resourceKey));

    if (canAutoCorrect) {
      const decomposed = decomposeDirectiveUtterance(content);
      if (decomposed.corrections.length > 0) {
        const activeTaskScope = this.getActiveTaskScope(graphId);
        const matchedTargets = this.findCorrectionTargets(
          graphId,
          decomposed.corrections,
          scope,
          activeTaskScope,
          viewerAccess,
          aclScopes,
        );
        if (matchedTargets.length > 0) {
          const primary = matchedTargets[0]!;
          // Promote tier & kind from superseded target so a Zone 1 constraint correction is never evicted in Zone 2
          tier = higherPriorityTier(tier, primary.node.tier);
          if (kind === "fact") {
            kind = primary.node.kind;
          }
          if (scope === "global" && primary.node.scope !== "global") {
            scope = primary.node.scope;
          }
          salience = Math.max(salience, primary.node.salience);

          // Inherit target's resourceKey when caller did not supply an explicit one
          if (!resourceKey && primary.node.resourceKey) {
            resourceKey = primary.node.resourceKey;
          }

          // Assemble deduplicated replacement content, preserving any extra non-correction clauses in the incoming text
          const mergedParts: string[] = [];
          const seenNorm = new Set<string>();
          for (const mt of matchedTargets) {
            const norm = normalizeMatchKey(mt.updatedContent);
            if (norm && !seenNorm.has(norm)) {
              seenNorm.add(norm);
              mergedParts.push(mt.updatedContent);
            }
            correctionSupersedeTargets.push(mt.node);
          }
          for (const extraDir of decomposed.directives) {
            const norm = normalizeMatchKey(extraDir.content);
            if (norm && !seenNorm.has(norm)) {
              seenNorm.add(norm);
              mergedParts.push(extraDir.content);
            }
          }
          for (const resClause of decomposed.residualClauses) {
            const norm = normalizeMatchKey(resClause);
            if (norm && !seenNorm.has(norm)) {
              seenNorm.add(norm);
              mergedParts.push(resClause);
            }
          }
          if (mergedParts.length > 0) {
            content = mergedParts.join("；");
          }

          metadata.autoSupersededCorrection = true;
          metadata.originalCorrectionText = inputContent;
          metadata.supersededTargetIds = matchedTargets.map((m) => m.node.id);
        }
      }
    }

    if (!internalOpts.skipSecurityGuard && content !== inputContent) {
      const guard = assertSafeWriteContent({ content }, { allowUntrustedContent });
      if (guard) attachSecurityGuard(metadata, guard);
    }

    // Allocate across all revisions of the final resource key. Head checks remain viewer-scoped.
    let version = 1;
    if (resourceKey) {
      const row = this.db
        .prepare("SELECT COALESCE(MAX(version), 0) AS version FROM nodes WHERE graph_id = ? AND resource_key = ?")
        .get(graphId, resourceKey) as Pick<RawNodeRow, "version">;
      version = row.version + 1;
    }

    // Pre-compute bumped version across correction / explicit supersede targets so stub & version stay in sync
    for (const target of correctionSupersedeTargets) {
      if (target.version + 1 > version) {
        version = target.version + 1;
      }
    }
    if (internalOpts.explicitSupersedeIds?.length) {
      const verStmt = this.db.prepare(
        "SELECT version FROM nodes WHERE graph_id = ? AND id = ?",
      );
      for (const targetId of internalOpts.explicitSupersedeIds) {
        const row = verStmt.get(graphId, targetId) as { version: number } | undefined;
        if (row && Number(row.version) + 1 > version) {
          version = Number(row.version) + 1;
        }
      }
    }

    const suppliedSummary = inputSummary?.trim();
    const suppliedStub = inputStub?.trim();
    const summary = suppliedSummary || deriveSummary(content, kind, resourceKey);
    const stub = suppliedStub || deriveStub(id, kind, resourceKey, version, summary);
    if (!internalOpts.skipSecurityGuard && (!suppliedSummary || !suppliedStub)) {
      const guard = assertSafeWriteContent(
        { summary: suppliedSummary ? undefined : summary, stub: suppliedStub ? undefined : stub },
        { allowUntrustedContent },
      );
      if (guard) attachSecurityGuard(metadata, guard);
    }

    const tokens = Math.max(1, countTokens(content));
    const summaryTokens = Math.max(1, countTokens(summary));
    const stubTokens = Math.max(1, countTokens(stub));
    const embedding = embedText(`${summary}\n${content}`, resourceKey);
    const now = new Date().toISOString();
    const validFrom = input.validFrom === undefined ? now : canonicalizeIsoTimestamp(input.validFrom, "validFrom");
    let validTo: string | null;
    if (input.validTo === undefined) {
      validTo = computeValidToFromTtl(validFrom, input.ttlSeconds, input.ttlDays);
    } else {
      validateTtlOptions(input.ttlSeconds, input.ttlDays);
      validTo = input.validTo === null ? null : canonicalizeIsoTimestamp(input.validTo, "validTo");
    }
    const authorId = authorIdInput?.trim() || null;

    this.db
      .prepare(
        `INSERT INTO nodes (
          id, graph_id, seq, turn, kind, role, scope, tier,
          content, summary, stub, tokens, summary_tokens, stub_tokens,
          salience, status, resource_key, version, superseded_by,
          embedding_json, metadata_json, author_id, authority, acl_scopes_json,
          valid_from, valid_to, recorded_at, invalidated_at, evidence_refs_json,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        graphId,
        seq,
        turn,
        kind,
        role,
        scope,
        tier,
        content,
        summary,
        stub,
        tokens,
        summaryTokens,
        stubTokens,
        salience,
        status,
        resourceKey,
        version,
        JSON.stringify(embedding),
        JSON.stringify(metadata),
        authorId,
        authority,
        JSON.stringify(aclScopes),
        validFrom,
        validTo,
        now,
        status === "retracted" ? now : null,
        JSON.stringify(evidenceRefs),
        now,
        now,
      );

    const autoEdges: GraphEdge[] = [];
    const supersededIds: string[] = [];
    const supersededIdSet = new Set<string>();
    // These edges reuse guarded inputs or IDs read from existing rows.
    const addSystemEdge = (edge: AddEdgeInput, access?: ViewerAccessContext): GraphEdge =>
      this.addEdgeInternal(graphId, edge, access, { skipSecurityGuard: true });

    const preserveActiveHeads = casConflict || authorityGuardNodes.length > 0 || internalOpts.skipResourceSupersession === true;
    for (const prev of preserveActiveHeads ? [] : priorActiveForResource) {
      const edge = addSystemEdge({
        sourceId: id,
        targetId: prev.id,
        kind: "supersedes",
        metadata: { autoResourceKey: resourceKey, fromVersion: prev.version, toVersion: version },
      });
      autoEdges.push(edge);
      if (!supersededIdSet.has(prev.id)) {
        supersededIdSet.add(prev.id);
        supersededIds.push(prev.id);
      }
    }

    if (casConflict && activeHead) {
      autoEdges.push(
        addSystemEdge({
          sourceId: id,
          targetId: activeHead.id,
          kind: "conflicts_with",
          metadata: {
            reason: "cas_conflict",
            expectedParentNodeId,
            expectedVersion,
            actualHeadNodeId: activeHead.id,
            actualHeadVersion: activeHead.version,
          },
        }),
      );
    }
    for (const existing of authorityGuardNodes) {
      autoEdges.push(
        addSystemEdge({
          sourceId: id,
          targetId: existing.id,
          kind: "conflicts_with",
          metadata: {
            reason: "authority_guard",
            existingAuthority: existing.authority ?? "agent_proposal",
            incomingAuthority: authority,
          },
        }),
      );
    }

    for (const target of correctionSupersedeTargets) {
      if (target.id === id || supersededIdSet.has(target.id)) continue;
      const edge = addSystemEdge({
        sourceId: id,
        targetId: target.id,
        kind: "supersedes",
        metadata: { autoCorrection: true, fromVersion: target.version },
      });
      autoEdges.push(edge);
      supersededIdSet.add(target.id);
      supersededIds.push(target.id);
    }

    for (const targetId of internalOpts.explicitSupersedeIds ?? []) {
      if (targetId === id || supersededIdSet.has(targetId)) continue;
      const edge = addSystemEdge({
        sourceId: id,
        targetId,
        kind: "supersedes",
        metadata: { autoCorrection: true },
      });
      autoEdges.push(edge);
      supersededIdSet.add(targetId);
      supersededIds.push(targetId);
    }

    const edgeAccess = internalOpts.enforceEdgeVisibility ? viewerAccess : undefined;
    for (const targetId of inlineEdgeTargets.dependsOn) {
      autoEdges.push(addSystemEdge({ sourceId: id, targetId, kind: "depends_on" }, edgeAccess));
    }
    for (const targetId of inlineEdgeTargets.scopedTo) {
      autoEdges.push(addSystemEdge({ sourceId: id, targetId, kind: "scoped_to" }, edgeAccess));
    }
    for (const targetId of inlineEdgeTargets.summarizes) {
      autoEdges.push(addSystemEdge({ sourceId: id, targetId, kind: "summarizes" }, edgeAccess));
    }
    for (const targetId of inlineEdgeTargets.elaborates) {
      autoEdges.push(addSystemEdge({ sourceId: id, targetId, kind: "elaborates" }, edgeAccess));
    }
    for (const targetId of inlineEdgeTargets.conflictsWith) {
      autoEdges.push(addSystemEdge({ sourceId: id, targetId, kind: "conflicts_with" }, edgeAccess));
    }

    this.db.prepare("UPDATE graphs SET updated_at = ? WHERE id = ?").run(now, graphId);
    return { node: this.getNodeRaw(graphId, id), autoEdges, supersededIds };
  }

  addNode(graphId: string, input: AddNodeInput, opts?: ExpandNodeOptions): GraphNode {
    this.ensureGraphExists(graphId);
    const viewerAccess = this.resolveWriteViewerAccess(opts);
    return this.runInTransaction(() =>
      this.addNodeInternal(
        graphId,
        input,
        { viewerAccess, enforceEdgeVisibility: true },
      ).node,
    );
  }

  updateNode(
    graphId: string,
    nodeId: string,
    patch: UpdateNodePatch,
    opts?: ExpandNodeOptions,
  ): GraphNode {
    const viewerAccess = this.resolveWriteViewerAccess(opts);
    return this.runInTransaction(() => {
      const existing = this.requireVisibleNodeRaw(
        graphId,
        nodeId,
        viewerAccess.viewerScopes,
        viewerAccess.policy,
      );
      const {
        allowUntrustedContent,
        content: patchContent,
        summary: patchSummary,
        stub: patchStub,
        scope: patchScope,
      } = patch;
      validateAllowUntrustedContent(allowUntrustedContent);
      const normalizedPatchMetadata = normalizeJsonRecord(
        readJsonWriteField(patch, "metadata"), "metadata", allowUntrustedContent,
      );
      const guard = assertSafeWriteContent(
        {
          scope: patchScope,
          content: patchContent,
          summary: patchSummary,
          stub: patchStub,
          metadata: normalizedPatchMetadata,
        },
        { allowUntrustedContent },
      );
      const content = patchContent ?? existing.content;
      const summary =
        patchSummary ??
        (patchContent !== undefined
          ? deriveSummary(content, existing.kind, existing.resourceKey)
          : existing.summary);
      const stub =
        patchStub ??
        (patchContent !== undefined || patchSummary !== undefined
          ? deriveStub(existing.id, existing.kind, existing.resourceKey, existing.version, summary)
          : existing.stub);
      const tier = patch.tier ?? existing.tier;
      if (!CONTEXT_TIERS.includes(tier)) {
        throw new ContextGraphError(
          `Invalid 'tier'; expected one of: ${CONTEXT_TIERS.join(", ")}`,
          "VALIDATION_ERROR",
          400,
        );
      }
      const status = patch.status ?? existing.status;
      if (!NODE_STATUSES.includes(status)) {
        throw new ContextGraphError(
          `Invalid 'status'; expected one of: ${NODE_STATUSES.join(", ")}`,
          "VALIDATION_ERROR",
          400,
        );
      }
      const scope = patchScope?.trim() || existing.scope;
      const salience = patch.salience !== undefined ? clampSalience(patch.salience) : existing.salience;
      const metadata = { ...existing.metadata, ...normalizedPatchMetadata };
      const existingGuard = existing.metadata.securityGuard as Partial<SecurityGuardMetadata> | undefined;
      if (existingGuard?.untrustedContent === true && existingGuard.injectionDetected === true) {
        metadata.securityGuard = existingGuard;
      }
      if (guard) attachSecurityGuard(metadata, guard);
      const embedding =
        patchContent !== undefined || patchSummary !== undefined
          ? embedText(`${summary}\n${content}`, existing.resourceKey)
          : existing.embedding;

      const now = new Date().toISOString();
      this.db
        .prepare(
          `UPDATE nodes
           SET content = ?, summary = ?, stub = ?,
               tokens = ?, summary_tokens = ?, stub_tokens = ?,
               tier = ?, scope = ?, salience = ?, status = ?,
               embedding_json = ?, metadata_json = ?,
               frozen_render = CASE WHEN ? = 'retracted' AND status <> 'retracted' AND valid_to IS NOT NULL
                                    THEN NULL ELSE frozen_render END,
               valid_to = CASE WHEN ? = 'retracted' THEN COALESCE(valid_to, ?) ELSE valid_to END,
               invalidated_at = CASE WHEN ? = 'retracted' THEN COALESCE(invalidated_at, ?) ELSE invalidated_at END,
               updated_at = ?
           WHERE graph_id = ? AND id = ?`,
        )
        .run(
          content,
          summary,
          stub,
          Math.max(1, countTokens(content)),
          Math.max(1, countTokens(summary)),
          Math.max(1, countTokens(stub)),
          tier,
          scope,
          salience,
          status,
          JSON.stringify(embedding),
          JSON.stringify(metadata),
          status,
          status,
          now,
          status,
          now,
          now,
          graphId,
          nodeId,
        );

      this.db.prepare("UPDATE graphs SET updated_at = ? WHERE id = ?").run(now, graphId);
      return this.requireVisibleNodeRaw(
        graphId,
        nodeId,
        viewerAccess.viewerScopes,
        viewerAccess.policy,
      );
    });
  }

  deleteNode(graphId: string, nodeId: string, opts?: ExpandNodeOptions): boolean {
    this.ensureGraphExists(graphId);
    const viewerAccess = this.resolveWriteViewerAccess(opts);
    return this.runInTransaction(() => {
      const row = this.db
        .prepare("SELECT acl_scopes_json FROM nodes WHERE graph_id = ? AND id = ?")
        .get(graphId, nodeId) as Pick<RawNodeRow, "acl_scopes_json"> | undefined;
      if (!row || !this.isRowVisible(row, viewerAccess)) return false;
      const res = this.db
        .prepare("DELETE FROM nodes WHERE graph_id = ? AND id = ?")
        .run(graphId, nodeId);
      return Number(res.changes) > 0;
    });
  }

  /**
   * Checks whether `goalId` is reachable from `startId` along directed edges of `kind`
   * (or across DAG causal edges) in `graphId`.
   */
  private isReachable(graphId: string, startId: string, goalId: string, kind: EdgeKind): boolean {
    if (startId === goalId) return true;
    const stmt = this.db.prepare(
      "SELECT target_id FROM edges WHERE graph_id = ? AND source_id = ? AND kind = ?",
    );
    const visited = new Set<string>([startId]);
    const stack: string[] = [startId];
    while (stack.length > 0) {
      const current = stack.pop()!;
      const rows = stmt.all(graphId, current, kind) as Array<{ target_id: string }>;
      for (const row of rows) {
        if (row.target_id === goalId) {
          return true;
        }
        if (!visited.has(row.target_id)) {
          visited.add(row.target_id);
          stack.push(row.target_id);
        }
      }
    }
    return false;
  }

  private addEdgeInternal(
    graphId: string,
    input: AddEdgeInput,
    edgeAccess?: ViewerAccessContext,
    internalEdgeOpts?: InternalAddEdgeOptions,
  ): GraphEdge {
    const { kind, id: inputId, sourceId, targetId, weight: suppliedWeight } = input;
    if (!EDGE_KINDS.includes(kind)) {
      throw new ContextGraphError(
        `Invalid edge 'kind'; expected one of: ${EDGE_KINDS.join(", ")}`,
        "VALIDATION_ERROR",
        400,
      );
    }
    if ((inputId != null && typeof inputId !== "string") ||
      typeof sourceId !== "string" || typeof targetId !== "string") {
      throw new ContextGraphError("Edge IDs must be strings", "VALIDATION_ERROR", 400);
    }
    const metadata = normalizeJsonRecord(readJsonWriteField(input, "metadata"), "metadata");
    if (!internalEdgeOpts?.skipSecurityGuard) {
      assertSafeWriteContent({
        id: inputId,
        metadata,
        ...(internalEdgeOpts?.endpointsFromStoredNodes ? {} : { sourceId, targetId }),
      });
    }

    const srcRow = this.db
      .prepare("SELECT id, version, valid_from, acl_scopes_json FROM nodes WHERE graph_id = ? AND id = ?")
      .get(graphId, sourceId) as
      | { id: string; version: number; valid_from?: string | null; acl_scopes_json?: string | null }
      | undefined;
    if (
      !srcRow ||
      (edgeAccess &&
        !isNodeVisibleToScopes(
          { aclScopes: this.parseJsonArray(srcRow.acl_scopes_json) as string[] },
          edgeAccess.viewerScopes,
          edgeAccess.policy,
        ))
    ) {
      throw new NotFoundError(`Source node '${sourceId}' not found in graph '${graphId}'`);
    }

    const tgtRow = this.db
      .prepare("SELECT id, version, acl_scopes_json FROM nodes WHERE graph_id = ? AND id = ?")
      .get(graphId, targetId) as
      | { id: string; version: number; acl_scopes_json?: string | null }
      | undefined;
    if (
      !tgtRow ||
      (edgeAccess &&
        !isNodeVisibleToScopes(
          { aclScopes: this.parseJsonArray(tgtRow.acl_scopes_json) as string[] },
          edgeAccess.viewerScopes,
          edgeAccess.policy,
        ))
    ) {
      throw new NotFoundError(`Target node '${targetId}' not found in graph '${graphId}'`);
    }

    if (sourceId === targetId) {
      if (DAG_EDGE_KINDS.has(kind)) {
        throw new CycleDetectedError(
          `Self-loop rejected on '${kind}' edge for node '${sourceId}'`,
        );
      }
      throw new ContextGraphError("Self-loop edges are not allowed", "VALIDATION_ERROR", 400);
    }

    if (DAG_EDGE_KINDS.has(kind)) {
      if (this.isReachable(graphId, targetId, sourceId, kind)) {
        throw new CycleDetectedError(
          `Cycle detected on '${kind}': '${targetId}' already reaches '${sourceId}'`,
        );
      }
    }

    const existing = this.db
      .prepare(
        "SELECT * FROM edges WHERE graph_id = ? AND source_id = ? AND target_id = ? AND kind = ?",
      )
      .get(graphId, sourceId, targetId, kind) as RawEdgeRow | undefined;
    if (existing) {
      return this.hydrateEdge(existing);
    }

    const id = inputId?.trim() || `e_${randomUUID().slice(0, 10)}`;
    const weight =
      typeof suppliedWeight === "number" && Number.isFinite(suppliedWeight) && suppliedWeight > 0
        ? suppliedWeight
        : DEFAULT_EDGE_WEIGHT[kind];
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO edges (id, graph_id, source_id, target_id, kind, weight, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        graphId,
        sourceId,
        targetId,
        kind,
        weight,
        JSON.stringify(metadata),
        now,
      );

    if (kind === "supersedes") {
      const nextVersion = Math.max(srcRow.version, tgtRow.version + 1);
      if (!internalEdgeOpts?.skipSupersededNodeUpdate) {
        this.db
          .prepare(
            `UPDATE nodes
             SET status = 'superseded', superseded_by = ?,
                 frozen_render = CASE WHEN valid_to IS NOT NULL THEN NULL ELSE frozen_render END,
                 valid_to = COALESCE(valid_to, ?), invalidated_at = COALESCE(invalidated_at, ?),
                 updated_at = ?
             WHERE graph_id = ? AND id = ?`,
          )
          .run(sourceId, srcRow.valid_from ?? now, now, now, graphId, targetId);
      }
      if (nextVersion > srcRow.version) {
        this.db
          .prepare("UPDATE nodes SET version = ?, updated_at = ? WHERE graph_id = ? AND id = ?")
          .run(nextVersion, now, graphId, sourceId);
      }
    }

    this.db.prepare("UPDATE graphs SET updated_at = ? WHERE id = ?").run(now, graphId);
    const created = this.db
      .prepare("SELECT * FROM edges WHERE graph_id = ? AND id = ?")
      .get(graphId, id) as RawEdgeRow;
    return this.hydrateEdge(created);
  }

  addEdge(graphId: string, input: AddEdgeInput, opts?: ExpandNodeOptions): GraphEdge {
    this.ensureGraphExists(graphId);
    const viewerAccess = this.resolveWriteViewerAccess(opts);
    return this.runInTransaction(() => this.addEdgeInternal(graphId, input, viewerAccess));
  }

  /**
   * One-click structured or raw conversational/tool turn ingestion into the DAG.
   */
  ingestTurn(
    graphId: string,
    input: IngestTurnInput & Pick<AddNodeInput, "authorId">,
    opts?: ExpandNodeOptions,
  ): IngestTurnResult {
    this.ensureGraphExists(graphId);
    const { allowUntrustedContent } = input;
    validateAllowUntrustedContent(allowUntrustedContent);
    assertSafeWriteContent(
      { scope: input.scope, authorId: input.authorId },
      { allowUntrustedContent },
    );
    const viewerAccess = this.resolveWriteViewerAccess(opts);
    const policy = viewerAccess.policy;
    const isNodeVisible = (node: Pick<GraphNode, "aclScopes">): boolean =>
      isNodeVisibleToScopes(node, viewerAccess.viewerScopes, viewerAccess.policy);
    return this.runInTransaction(() => {
      const turn =
        typeof input.turn === "number" && input.turn >= 1
          ? Math.floor(input.turn)
          : this.maxVisibleTurn(graphId, viewerAccess) + 1;
      const explicitScope = input.scope?.trim() || null;
      const scope = explicitScope || "global";

      const addedNodes: GraphNode[] = [];
      const addedEdges: GraphEdge[] = [];
      const supersededSet = new Set<string>();
      const retractedIds: string[] = [];

      type TurnAddNodeOptions = Omit<InternalAddNodeOptions, "viewerAccess" | "enforceEdgeVisibility">;
      const addTurnNode = (node: AddNodeInput, internalOpts?: TurnAddNodeOptions) =>
        this.addNodeInternal(
          graphId,
          { ...node, allowUntrustedContent },
          { ...internalOpts, viewerAccess, enforceEdgeVisibility: true },
        );

      const recordAdded = (res: { node: GraphNode; autoEdges: GraphEdge[]; supersededIds: string[] }) => {
        addedNodes.push(res.node);
        addedEdges.push(...res.autoEdges);
        for (const sid of res.supersededIds) supersededSet.add(sid);
        return res.node;
      };

      let activeFrameId = input.taskFrameId;
      let activeTaskScope = this.getActiveTaskScope(graphId);

      const upsertActiveTaskFrame = (
        switchedScope: string,
        taskName: string,
        turnNum: number,
        guard: SecurityGuardMetadata | undefined,
      ): GraphNode | undefined => {
        const nowIso = new Date().toISOString();
        this.setActiveTaskScope(graphId, switchedScope, nowIso);
        activeTaskScope = switchedScope;

        const existingFrames = this.db
          .prepare(
            "SELECT * FROM nodes WHERE graph_id = ? AND resource_key = 'task_frame:active' AND status = 'active' ORDER BY seq DESC",
          )
          .all(graphId) as unknown as RawNodeRow[];
        const existingFrame = existingFrames
          .map((row) => this.hydrateNode(row))
          .find((frame) => isNodeVisible(frame));
        if (existingFrame && existingFrame.scope === switchedScope) {
          return existingFrame;
        }
        return recordAdded(
          addTurnNode(
            {
              turn: turnNum,
              kind: "task_frame",
              role: "system",
              scope: switchedScope,
              tier: "stable_frame",
              content: `Task: ${taskName}`,
              resourceKey: "task_frame:active",
              metadata: guard ? { securityGuard: guard } : undefined,
            },
            { skipAutoCorrection: true },
          ),
        );
      };

      const ingestDecomposedUtterance = (
        text: string,
        opts: {
          turn: number;
          baseScope: string;
          defaultKind: NodeKind;
          defaultRole: MessageRole;
          defaultTier: ContextTier;
          defaultSalience?: number;
          scopedTo?: string[];
          requireMultiOrCorrection?: boolean;
        },
      ): boolean => {
        const dec = decomposeDirectiveUtterance(text);
        if (!dec.hasStructuredSemantics) {
          return false;
        }
        if (
          opts.requireMultiOrCorrection &&
          dec.corrections.length === 0 &&
          dec.clauses.length <= 1
        ) {
          return false;
        }

        const guard = assertSafeWriteContent({ content: text }, { allowUntrustedContent });
        const addDecomposedNode = (node: AddNodeInput, opts: TurnAddNodeOptions) => {
          if (guard) {
            node.metadata = { ...node.metadata, securityGuard: guard };
          }
          return addTurnNode(node, opts);
        };
        let effectiveScope = opts.baseScope;
        if (dec.switchedScope && dec.switchedTaskName) {
          effectiveScope = dec.switchedScope;
          upsertActiveTaskFrame(dec.switchedScope, dec.switchedTaskName, opts.turn, guard);
        } else if (!explicitScope && activeTaskScope) {
          effectiveScope = activeTaskScope;
        }

        // 1. Apply structured directives (goals / constraints / decisions) first so intra-turn corrections can also resolve
        for (const dir of dec.directives) {
          const dirTier: ContextTier =
            dir.kind === "decision" ? "working_subgraph" : "pinned_prefix";
          const dirRole: MessageRole =
            dir.kind === "decision" ? "assistant" : opts.defaultRole;
          const dirResourceKey =
            dir.kind === "constraint" && dir.attributeKey
              ? `constraint:${effectiveScope}:${dir.attributeKey}`
              : null;
          recordAdded(
            addDecomposedNode(
              {
                turn: opts.turn,
                kind: dir.kind,
                role: dirRole,
                scope: effectiveScope,
                tier: dirTier,
                content: dir.content,
                resourceKey: dirResourceKey,
                scopedTo: dirTier === "working_subgraph" ? opts.scopedTo : undefined,
              },
              { skipAutoCorrection: true },
            ),
          );
        }

        // 2. Apply explicit corrections with targeted graph supersession
        for (const op of dec.corrections) {
          const matchedTargets = this.findCorrectionTargets(
            graphId,
            [op],
            effectiveScope,
            activeTaskScope,
            viewerAccess,
            [],
            true,
          );
          if (matchedTargets.length > 0) {
            // Group targets producing identical patched text AND identical ACL scopes
            // so protected targets never leak into public or differently-scoped nodes.
            const grouped = new Map<
              string,
              { primary: GraphNode; updatedContent: string; targetIds: string[]; aclScopes: string[] }
            >();
            for (const mt of matchedTargets) {
              const norm = normalizeMatchKey(mt.updatedContent);
              const aclScopes = normalizeScopeSet(mt.node.aclScopes);
              const groupKey = `${norm}\0${JSON.stringify(aclScopes)}`;
              const existing = grouped.get(groupKey);
              if (existing) {
                existing.targetIds.push(mt.node.id);
                if (TIER_PRIORITY[mt.node.tier] > TIER_PRIORITY[existing.primary.tier]) {
                  existing.primary = mt.node;
                }
              } else {
                grouped.set(groupKey, {
                  primary: mt.node,
                  updatedContent: mt.updatedContent,
                  targetIds: [mt.node.id],
                  aclScopes,
                });
              }
            }

            for (const grp of grouped.values()) {
              const primary = grp.primary;
              const promotedTier = higherPriorityTier(opts.defaultTier, primary.tier);
              const promotedKind: NodeKind =
                opts.defaultKind === "fact" ? primary.kind : opts.defaultKind;
              const targetScope = primary.scope || effectiveScope;
              const targetKv = parseKeyValueClause(grp.updatedContent);
              const fallbackRk =
                promotedKind === "constraint" && targetKv
                  ? `constraint:${targetScope}:${targetKv.normalizedField}`
                  : null;
              recordAdded(
                addDecomposedNode(
                  {
                    turn: opts.turn,
                    kind: promotedKind,
                    role: primary.role,
                    scope: targetScope,
                    tier: promotedTier,
                    salience: Math.max(opts.defaultSalience ?? DEFAULT_SALIENCE_BY_KIND[promotedKind], primary.salience),
                    content: grp.updatedContent,
                    resourceKey: primary.resourceKey ?? fallbackRk,
                    aclScopes: [...grp.aclScopes],
                    metadata: {
                      autoSupersededCorrection: true,
                      originalCorrectionText: op.rawClause,
                      supersededTargetIds: grp.targetIds,
                    },
                  },
                  {
                    skipAutoCorrection: true,
                    explicitSupersedeIds: grp.targetIds,
                    skipResourceSupersession: true,
                  },
                ),
              );
            }
          } else {
            // No matching prior active node: persist the declarative replacement cleanly so it is never lost
            const standaloneContent = formatStandaloneCorrectionContent(op);
            const standaloneKv = parseKeyValueClause(standaloneContent);
            const standaloneKind: NodeKind =
              op.kind === "typed_correction"
                ? op.targetKind
                : standaloneKv || opts.defaultKind === "constraint"
                  ? "constraint"
                  : opts.defaultKind;
            const standaloneTier: ContextTier =
              standaloneKind === "constraint" || standaloneKind === "goal"
                ? "pinned_prefix"
                : opts.defaultTier;
            const standaloneScope = op.targetScopeHint ?? effectiveScope;
            const standaloneRk =
              standaloneKind === "constraint" && standaloneKv
                ? `constraint:${standaloneScope}:${standaloneKv.normalizedField}`
                : null;
            recordAdded(
              addDecomposedNode(
                {
                  turn: opts.turn,
                  kind: standaloneKind,
                  role: opts.defaultRole,
                  scope: standaloneScope,
                  tier: standaloneTier,
                  content: standaloneContent,
                  resourceKey: standaloneRk,
                  metadata: {
                    autoSupersededCorrection: false,
                    originalCorrectionText: op.rawClause,
                  },
                },
                { skipAutoCorrection: true },
              ),
            );
          }
        }

        // 3. Preserve any non-directive, non-ack residual user text (e.g. questions)
        if (dec.residualClauses.length > 0) {
          recordAdded(
            addDecomposedNode(
              {
                turn: opts.turn,
                kind: opts.defaultKind,
                role: opts.defaultRole,
                scope: effectiveScope,
                tier: opts.defaultTier,
                salience: opts.defaultSalience,
                content: dec.residualClauses.join("；"),
                scopedTo: opts.scopedTo,
              },
              { skipAutoCorrection: true },
            ),
          );
        }

        return true;
      };

      if (input.system) {
        recordAdded(
          addTurnNode({
            turn,
            kind: "system",
            role: "system",
            scope: "global",
            tier: "pinned_prefix",
            content: input.system,
            resourceKey: "system:primary",
          }),
        );
      }

      if (input.goal) {
        recordAdded(
          addTurnNode({
            turn,
            kind: "goal",
            role: "user",
            scope: "global",
            tier: "pinned_prefix",
            content: input.goal,
          }),
        );
      }

      for (const c of input.constraints ?? []) {
        const item = typeof c === "string" ? { content: c } : c;
        const decomposedHandled =
          !item.id &&
          !item.resourceKey &&
          ingestDecomposedUtterance(item.content, {
            turn,
            baseScope: scope,
            defaultKind: "constraint",
            defaultRole: "system",
            defaultTier: "pinned_prefix",
            requireMultiOrCorrection: true,
          });
        if (!decomposedHandled) {
          recordAdded(
            addTurnNode({
              id: item.id,
              turn,
              kind: "constraint",
              role: "system",
              scope: !explicitScope && activeTaskScope ? activeTaskScope : scope,
              tier: "pinned_prefix",
              content: item.content,
              resourceKey: item.resourceKey ?? null,
            }),
          );
        }
      }

      if (input.taskFrame) {
        const frameNode = recordAdded(
          addTurnNode({
            id: input.taskFrame.id,
            turn,
            kind: "task_frame",
            role: "system",
            scope: input.taskFrame.scope ?? scope,
            tier: "stable_frame",
            content: input.taskFrame.content,
            summary: input.taskFrame.summary,
          }),
        );
        activeFrameId = frameNode.id;
      }

      const scopedTo = activeFrameId ? [activeFrameId] : undefined;

      if (input.userMessage) {
        const handled = ingestDecomposedUtterance(input.userMessage, {
          turn,
          baseScope: scope,
          defaultKind: "fact",
          defaultRole: "user",
          defaultTier: "working_subgraph",
          defaultSalience: 0.8,
          scopedTo,
        });
        if (!handled) {
          recordAdded(
            addTurnNode({
              turn,
              kind: "fact",
              role: "user",
              scope,
              tier: "working_subgraph",
              salience: 0.8,
              content: input.userMessage,
              scopedTo,
            }),
          );
        }
      }

      for (const f of input.facts ?? []) {
        const item = typeof f === "string" ? { content: f } : f;
        recordAdded(
          addTurnNode({
            id: item.id,
            turn,
            kind: "fact",
            role: "user",
            scope,
            tier: "working_subgraph",
            content: item.content,
            resourceKey: item.resourceKey ?? null,
            dependsOn: item.dependsOn,
            scopedTo,
          }),
        );
      }

      for (const d of input.decisions ?? []) {
        recordAdded(
          addTurnNode({
            id: d.id,
            turn,
            kind: "decision",
            role: "assistant",
            scope,
            tier: d.tier ?? "working_subgraph",
            salience: d.salience ?? 0.88,
            content: d.content,
            summary: d.summary,
            resourceKey: d.resourceKey ?? null,
            dependsOn: d.dependsOn,
            conflictsWith: d.conflictsWith,
            scopedTo,
            metadata: d.metadata,
          }),
        );
      }

      for (const art of input.artifacts ?? []) {
        const normPath = art.path.replace(/^\.\//, "").trim();
        recordAdded(
          addTurnNode({
            id: art.id,
            turn,
            kind: "artifact",
            role: "tool",
            scope,
            tier: "working_subgraph",
            salience: art.salience ?? 0.86,
            content: art.content,
            summary: art.summary,
            stub: art.stub,
            resourceKey: `file:${normPath}`,
            dependsOn: art.dependsOn,
            scopedTo,
            metadata: { path: normPath, ...(art.metadata ?? {}) },
          }),
        );
      }

      for (const tc of input.toolCalls ?? []) {
        const isFileArtifact =
          Boolean(tc.path) &&
          !tc.isError &&
          /^(read|write|edit|view|cat|create)/i.test(tc.toolName);
        const resourceKey =
          tc.resourceKey ?? (isFileArtifact && tc.path ? `file:${tc.path.replace(/^\.\//, "")}` : null);
        const metadata = {
          toolName: tc.toolName,
          args: tc.args ?? {},
          isError: Boolean(tc.isError),
          ...(tc.metadata ?? {}),
        };
        const guard = assertSafeWriteContent({ args: tc.args }, { allowUntrustedContent });
        if (guard) attachSecurityGuard(metadata, guard);
        recordAdded(
          addTurnNode({
            id: tc.id,
            turn,
            kind: isFileArtifact ? "artifact" : "observation",
            role: "tool",
            scope,
            tier: isFileArtifact ? "working_subgraph" : "ephemeral_leaf",
            salience: tc.salience ?? (tc.isError ? 0.35 : isFileArtifact ? 0.84 : 0.48),
            content: `[tool:${tc.toolName}] ${tc.output}`,
            summary: tc.summary,
            resourceKey,
            dependsOn: tc.dependsOn,
            scopedTo,
            metadata,
          }),
        );
      }

      if (input.assistantMessage) {
        recordAdded(
          addTurnNode({
            turn,
            kind: "fact",
            role: "assistant",
            scope,
            tier: "working_subgraph",
            salience: 0.72,
            content: input.assistantMessage,
            scopedTo,
          }),
        );
      }

      for (const raw of input.rawMessages ?? []) {
        const inferredKind: NodeKind =
          raw.kind ??
          (raw.role === "system"
            ? "system"
            : raw.role === "tool"
              ? "observation"
              : "fact");
        const rawHandled =
          raw.role === "user" &&
          !raw.hidden &&
          !raw.id &&
          !raw.resourceKey &&
          (!raw.kind || raw.kind === "fact" || raw.kind === "constraint") &&
          ingestDecomposedUtterance(raw.content, {
            turn,
            baseScope: scope,
            defaultKind: inferredKind,
            defaultRole: "user",
            defaultTier: raw.tier ?? DEFAULT_TIER_BY_KIND[inferredKind],
            scopedTo,
          });
        if (!rawHandled) {
          recordAdded(
            addTurnNode({
              id: raw.id,
              turn,
              kind: inferredKind,
              role: raw.role,
              scope,
              tier: raw.tier,
              status: raw.hidden ? "retracted" : "active",
              resourceKey: raw.resourceKey ?? null,
              content: raw.content,
              scopedTo,
            }),
          );
        }
      }

      for (const sum of input.summaries ?? []) {
        recordAdded(
          addTurnNode({
            id: sum.id,
            turn,
            kind: "summary",
            role: "assistant",
            scope: sum.scope ?? scope,
            tier: "working_subgraph",
            salience: 0.82,
            content: sum.content,
            summarizes: sum.targetNodeIds,
            scopedTo,
          }),
        );
      }

      const now = new Date().toISOString();
      for (const retractId of input.retractNodeIds ?? []) {
        this.requireVisibleNodeRaw(graphId, retractId, viewerAccess.viewerScopes, viewerAccess.policy);
        const res = this.db
          .prepare(
            `UPDATE nodes
             SET status = 'retracted',
                 frozen_render = CASE WHEN valid_to IS NOT NULL THEN NULL ELSE frozen_render END,
                 valid_to = COALESCE(valid_to, ?), invalidated_at = COALESCE(invalidated_at, ?),
                 updated_at = ?
             WHERE graph_id = ? AND id = ? AND status != 'retracted'`,
          )
          .run(now, now, now, graphId, retractId);
        if (Number(res.changes) > 0) {
          retractedIds.push(retractId);
        }
      }

      for (const retractScope of input.retractScopes ?? []) {
        const rows = this.db
          .prepare(
            "SELECT id, acl_scopes_json FROM nodes WHERE graph_id = ? AND scope = ? AND status = 'active'",
          )
          .all(graphId, retractScope) as Array<{ id: string; acl_scopes_json?: string | null }>;
        for (const r of rows) {
          if (!isNodeVisible({ aclScopes: this.parseJsonArray(r.acl_scopes_json) as string[] })) {
            continue;
          }
          this.db
            .prepare(
              `UPDATE nodes
               SET status = 'retracted',
                   frozen_render = CASE WHEN valid_to IS NOT NULL THEN NULL ELSE frozen_render END,
                   valid_to = COALESCE(valid_to, ?), invalidated_at = COALESCE(invalidated_at, ?),
                   updated_at = ?
               WHERE graph_id = ? AND id = ?`,
            )
            .run(now, now, now, graphId, r.id);
          retractedIds.push(r.id);
        }
      }

      return {
        graphId,
        turn,
        addedNodes,
        addedEdges,
        supersededNodeIds: Array.from(supersededSet),
        retractedNodeIds: retractedIds,
      };
    });
  }

  resolveConflict(
    graphId: string,
    input: ResolveConflictInput,
    opts?: ExpandNodeOptions,
  ): ResolveConflictResult {
    this.ensureGraphExists(graphId);
    const viewerAccess = this.resolveWriteViewerAccess(opts);
    return this.runInTransaction(() => {
      const winner = this.requireVisibleNodeRaw(
        graphId,
        input.winnerNodeId,
        viewerAccess.viewerScopes,
        viewerAccess.policy,
      );
      const loser = this.requireVisibleNodeRaw(
        graphId,
        input.loserNodeId,
        viewerAccess.viewerScopes,
        viewerAccess.policy,
      );
      if (winner.id === loser.id) {
        throw new ContextGraphError("Conflict winner and loser must differ", "VALIDATION_ERROR", 400);
      }
      const now = new Date().toISOString();
      if (loser.status !== "superseded" || loser.supersededBy !== winner.id) {
        this.db.prepare(
          `UPDATE nodes
           SET status = 'superseded', superseded_by = ?,
               frozen_render = CASE WHEN valid_to IS NOT NULL THEN NULL ELSE frozen_render END,
               valid_to = COALESCE(valid_to, ?), invalidated_at = COALESCE(invalidated_at, ?),
               updated_at = ?
           WHERE graph_id = ? AND id = ?`,
        ).run(winner.id, now, now, now, graphId, loser.id);
      }
      const edge = this.addEdgeInternal(
        graphId,
        {
          sourceId: winner.id,
          targetId: loser.id,
          kind: "supersedes",
          metadata: { reason: "conflict_resolution", resolvedAt: now },
        },
        viewerAccess,
        // The loser already received the conflict-resolution boundary above.
        { skipSecurityGuard: true, skipSupersededNodeUpdate: true },
      );
      this.db.prepare(
        `DELETE FROM edges WHERE graph_id = ? AND kind = 'conflicts_with'
         AND ((source_id = ? AND target_id = ?) OR (source_id = ? AND target_id = ?))`,
      ).run(graphId, winner.id, loser.id, loser.id, winner.id);
      return {
        winner: this.requireVisibleNodeRaw(
          graphId,
          winner.id,
          viewerAccess.viewerScopes,
          viewerAccess.policy,
        ),
        loser: this.requireVisibleNodeRaw(
          graphId,
          loser.id,
          viewerAccess.viewerScopes,
          viewerAccess.policy,
        ),
        supersedesEdge: edge,
      };
    });
  }

  queryTimeline(graphId: string, opts: TimelineQueryOptions = {}): TimelineEntry[] {
    const policy = this.getEffectiveAclPolicy();
    const nodes = this.listAllNodesRaw(graphId).filter((node) => {
      if (opts.resourceKey !== undefined && node.resourceKey !== opts.resourceKey) return false;
      if (!isNodeVisibleToScopes(node, opts.viewerScopes, policy)) return false;
      if (opts.asOfValidTime !== undefined) {
        const startsBy = compareTimestamps(node.validFrom, opts.asOfValidTime) <= 0;
        const endsAfter =
          node.validTo === null || compareTimestamps(node.validTo, opts.asOfValidTime) > 0;
        if (!startsBy || !endsAfter) return false;
      }
      if (opts.asOfRecordedTime !== undefined) {
        const recordedBy = compareTimestamps(node.recordedAt, opts.asOfRecordedTime) <= 0;
        const invalidatedAfter =
          node.invalidatedAt === null ||
          compareTimestamps(node.invalidatedAt, opts.asOfRecordedTime) > 0;
        if (!recordedBy || !invalidatedAfter) return false;
      }
      return true;
    });
    return nodes
      .sort((a, b) => compareTimestamps(a.validFrom, b.validFrom) || compareTimestamps(a.recordedAt, b.recordedAt) || a.seq - b.seq)
      .map((node) => this.redactHiddenNodeReferences(node, opts.viewerScopes, policy));
  }

  forkGraph(parentGraphId: string, input: ForkGraphInput = {}): ForkGraphResult {
    const parent = this.getGraph(parentGraphId);
    const policy = this.getEffectiveAclPolicy();
    return this.runInTransaction(() => {
      const child = this.createGraph({
        id: input.id ?? input.graphId ?? input.childGraphId,
        name: input.name ?? `${parent.name} fork`,
        description: input.description ?? parent.description,
        defaultBudget: parent.defaultBudget,
        metadata: { forkedFromGraphId: parentGraphId },
      });
      const sourceNodes = this.listAllNodesRaw(parentGraphId, { status: "active" }).filter((node) =>
        isNodeVisibleToScopes(node, input.viewerScopes, policy) &&
        ((node.tier === "pinned_prefix" || node.tier === "stable_frame") ||
          (input.scope !== undefined && node.scope === input.scope)),
      );
      const idMap = new Map<string, string>();
      for (const source of sourceNodes) {
        const metadata = {
          ...source.metadata,
          originNodeId: source.id,
          originVersion: source.version,
          originContent: source.content,
          forkedFromGraphId: parentGraphId,
        };
        const copied = this.addNodeInternal(child.id, {
          id: source.id,
          turn: source.turn,
          kind: source.kind,
          role: source.role,
          scope: source.scope,
          tier: source.tier,
          content: source.content,
          summary: source.summary,
          stub: source.stub,
          salience: source.salience,
          status: source.status,
          resourceKey: source.resourceKey,
          authorId: source.authorId,
          authority: source.authority,
          aclScopes: source.aclScopes,
          validFrom: source.validFrom,
          validTo: source.validTo,
          evidenceRefs: source.evidenceRefs,
          metadata,
        }, {
          skipAutoCorrection: true,
          skipSecurityGuard: true,
          viewerAccess: { viewerScopes: input.viewerScopes, policy },
        });
        idMap.set(source.id, copied.node.id);
      }
      for (const edge of this.listAllEdgesRaw(parentGraphId)) {
        const sourceId = idMap.get(edge.sourceId);
        const targetId = idMap.get(edge.targetId);
        if (!sourceId || !targetId) continue;
        this.addEdgeInternal(child.id, {
          sourceId, targetId, kind: edge.kind, weight: edge.weight, metadata: edge.metadata,
        }, undefined, { endpointsFromStoredNodes: true });
      }
      const graph = this.getGraph(child.id);
      return {
        graph,
        graphId: graph.id,
        childGraph: graph,
        childGraphId: graph.id,
        nodeIdMap: Object.fromEntries(idMap),
        copiedNodeIds: [...idMap.values()],
      };
    });
  }

  mergeGraph(targetGraphId: string, input: MergeGraphInput): MergeGraphResult {
    this.ensureGraphExists(targetGraphId);
    this.ensureGraphExists(input.sourceGraphId);
    const policy = this.getEffectiveAclPolicy();
    return this.runInTransaction(() => {
      const sourceNodes = this.listAllNodesRaw(input.sourceGraphId, { status: "active" }).filter(
        (node) => isNodeVisibleToScopes(node, input.viewerScopes, policy),
      );
      const targetNodes = this.listAllNodesRaw(targetGraphId);
      const targetById = new Map(targetNodes.map((node) => [node.id, node]));
      const addedNodes: GraphNode[] = [];
      const skippedNodeIds: string[] = [];
      const conflicts: GraphEdge[] = [];
      const addedEdges: GraphEdge[] = [];
      const idMap = new Map<string, string>();
      for (const source of sourceNodes) {
        const originId = typeof source.metadata.originNodeId === "string" ? source.metadata.originNodeId : null;
        const targetOrigin = originId ? targetById.get(originId) : undefined;
        const origin = targetOrigin && isNodeVisibleToScopes(targetOrigin, input.viewerScopes, policy)
          ? targetOrigin
          : undefined;
        const hiddenOrigin = targetOrigin !== undefined && origin === undefined;
        const originVersion = typeof source.metadata.originVersion === "number" ? source.metadata.originVersion : undefined;
        const originContent = typeof source.metadata.originContent === "string"
          ? source.metadata.originContent
          : origin?.content;
        const childUnchanged = Boolean(
          originId &&
          originVersion !== undefined &&
          source.version === originVersion &&
          originContent === source.content,
        );
        if (childUnchanged && origin) {
          skippedNodeIds.push(source.id);
          idMap.set(source.id, origin.id);
          continue;
        }
        const newId = targetById.has(source.id) || originId === source.id
          ? `merge_${source.id}_${randomUUID().slice(0, 8)}`
          : source.id;
        const metadata: Record<string, unknown> = {
          ...source.metadata,
          mergedFromGraphId: input.sourceGraphId,
          originNodeId: originId ?? source.id,
        };
        if (hiddenOrigin) {
          metadata.originNodeId = source.id;
          delete metadata.originContent;
          delete metadata.originVersion;
        }
        const addInput: AddNodeInput = {
          id: newId,
          turn: source.turn,
          kind: source.kind,
          role: source.role,
          scope: source.scope,
          tier: source.tier,
          content: source.content,
          summary: source.summary,
          stub: source.stub,
          salience: source.salience,
          resourceKey: source.resourceKey,
          authorId: source.authorId,
          authority: source.authority,
          aclScopes: source.aclScopes,
          validFrom: source.validFrom,
          validTo: source.validTo,
          evidenceRefs: source.evidenceRefs,
          expectedParentNodeId: hiddenOrigin ? undefined : originId ?? undefined,
          expectedVersion: hiddenOrigin ? undefined : originVersion,
          onConflict: "fork_conflict",
          metadata,
        };
        const result = this.addNodeInternal(targetGraphId, addInput, {
          skipAutoCorrection: true,
          skipSecurityGuard: true,
          viewerAccess: { viewerScopes: input.viewerScopes, policy },
        });
        addedNodes.push(result.node);
        idMap.set(source.id, result.node.id);
        addedEdges.push(...result.autoEdges);
        conflicts.push(...result.autoEdges.filter((edge) => edge.kind === "conflicts_with"));
      }
      for (const edge of this.listAllEdgesRaw(input.sourceGraphId)) {
        if (edge.kind === "supersedes" || edge.kind === "conflicts_with") continue;
        const sourceId = idMap.get(edge.sourceId);
        const targetId = idMap.get(edge.targetId);
        if (!sourceId || !targetId || sourceId === targetId) continue;
        addedEdges.push(this.addEdgeInternal(targetGraphId, {
          sourceId, targetId, kind: edge.kind, weight: edge.weight, metadata: edge.metadata,
        }, undefined, { endpointsFromStoredNodes: true }));
      }
      return {
        graphId: targetGraphId,
        addedNodes,
        skippedNodeIds,
        conflicts,
        addedEdges,
        mergedNodeIds: addedNodes.map((node) => node.id),
        conflictEdges: conflicts,
      };
    });
  }

  exportKnowledgeBundle(graphId: string, opts: KnowledgeBundleOptions = {}): KnowledgeBundle {
    const allowedKinds = new Set(opts.kinds ?? ["decision", "fact", "artifact", "constraint"]);
    const minRank = AUTHORITY_RANK[opts.minAuthority ?? "agent_proposal"] ?? 1;
    const policy = this.getEffectiveAclPolicy();
    const nodes = this.listAllNodesRaw(graphId, { status: "active" }).filter((node) =>
      allowedKinds.has(node.kind) && (AUTHORITY_RANK[node.authority] ?? 1) >= minRank &&
      isNodeVisibleToScopes(node, opts.viewerScopes, policy),
    );
    const nodeSet = new Set(nodes.map((node) => node.id));
    const dependsOn = new Map<string, string[]>();
    for (const edge of this.listAllEdgesRaw(graphId, { kind: "depends_on" })) {
      if (!nodeSet.has(edge.sourceId)) continue;
      const list = dependsOn.get(edge.sourceId) ?? [];
      if (nodeSet.has(edge.targetId)) list.push(edge.targetId);
      dependsOn.set(edge.sourceId, list);
    }
    const items: KnowledgeBundleItem[] = nodes.sort((a, b) => a.seq - b.seq).map((node) => ({
      nodeId: node.id,
      id: node.id,
      content: node.content,
      summary: node.summary,
      kind: node.kind,
      authorId: node.authorId,
      authority: node.authority,
      evidenceRefs: node.evidenceRefs,
      dependsOn: (dependsOn.get(node.id) ?? []).sort(),
      validFrom: node.validFrom,
    }));
    const markdown = items.map((item) => {
      const evidence = item.evidenceRefs.map((ref) => `${ref.kind}:${ref.ref}`).sort().join(", ");
      const lineage = item.dependsOn.length > 0 ? `\n- Depends on: ${item.dependsOn.join(", ")}` : "";
      return `## ${item.kind} ${item.nodeId}\n\n${item.content}\n\n- Authority: ${item.authority}\n- Valid from: ${item.validFrom}${lineage}${evidence ? `\n- Evidence: ${evidence}` : ""}`;
    }).join("\n\n");
    return { graphId, generatedAt: new Date().toISOString(), items, markdown, summary: markdown };
  }

  getStats(graphId: string, opts?: GraphStatsOptions): GraphStats {
    const policy = this.getEffectiveAclPolicy();
    const nodes = this.listAllNodesRaw(graphId).filter(
      (node) => isNodeVisibleToScopes(node, opts?.viewerScopes, policy),
    );
    return this.computeStats(nodes, edgesBetweenNodes(this.listAllEdgesRaw(graphId), nodes));
  }

  private computeStats(nodes: GraphNode[], edges: GraphEdge[]): GraphStats {
    let activeNodes = 0;
    let supersededNodes = 0;
    let retractedNodes = 0;
    let zone1ActiveNodes = 0;
    let zone2ActiveNodes = 0;
    let totalRawTokens = 0;
    let activeFullTokens = 0;

    for (const n of nodes) {
      totalRawTokens += n.tokens;
      if (n.status === "active") {
        activeNodes++;
        activeFullTokens += n.tokens;
        if (n.tier === "pinned_prefix" || n.tier === "stable_frame") {
          zone1ActiveNodes++;
        } else {
          zone2ActiveNodes++;
        }
      } else if (n.status === "superseded") {
        supersededNodes++;
      } else {
        retractedNodes++;
      }
    }

    return {
      totalNodes: nodes.length,
      activeNodes,
      supersededNodes,
      retractedNodes,
      totalEdges: edges.length,
      zone1ActiveNodes,
      zone2ActiveNodes,
      totalRawTokens,
      activeFullTokens,
    };
  }

  getGraphSnapshot(graphId: string, opts?: GraphSnapshotOptions): GraphSnapshot {
    const graph = this.getGraph(graphId);
    const allNodes = this.listAllNodesRaw(graphId);
    const policy = this.getEffectiveAclPolicy();
    const visibleNodes = allNodes.filter((node) => isNodeVisibleToScopes(node, opts?.viewerScopes, policy));
    const edges = edgesBetweenNodes(this.listAllEdgesRaw(graphId), visibleNodes);
    const stats = this.computeStats(visibleNodes, edges);
    if (visibleNodes.length === allNodes.length) {
      return { graph, stats, nodes: visibleNodes, edges };
    }
    const visibleIds = new Set(visibleNodes.map((node) => node.id));
    const nodes = visibleNodes.map((node) =>
      this.redactHiddenNodeReferences(node, opts?.viewerScopes, policy, visibleIds),
    );
    // Tokens from an earlier compile may encode a wider view than this snapshot.
    return { graph: { ...graph, lastCompiledTokenIds: [] }, stats, nodes, edges };
  }

  /** Unfiltered snapshot for trusted internal callers such as the compiler. */
  getRawGraphSnapshot(graphId: string): GraphSnapshot {
    const graph = this.getGraph(graphId);
    const nodes = this.listAllNodesRaw(graphId);
    const edges = this.listAllEdgesRaw(graphId);
    return { graph, stats: this.computeStats(nodes, edges), nodes, edges };
  }

  /**
   * Exports the Property DAG topology as a GitHub-Flavored Mermaid flowchart.
   */
  toMermaid(graphId: string, options?: ToMermaidOptions): string {
    const includeInactive = options?.includeInactive ?? true;
    const policy = this.getEffectiveAclPolicy();
    const nodes = this.listAllNodesRaw(graphId, { status: includeInactive ? undefined : "active" }).filter(
      (node) => isNodeVisibleToScopes(node, options?.viewerScopes, policy),
    );
    const edges = edgesBetweenNodes(this.listAllEdgesRaw(graphId), nodes);

    const safeId = (id: string) => `N_${id.replace(/[^A-Za-z0-9_]/g, "_")}`;

    const zone1 = nodes.filter((n) => n.tier === "pinned_prefix" || n.tier === "stable_frame");
    const zone2 = nodes.filter((n) => n.tier !== "pinned_prefix" && n.tier !== "stable_frame");

    const lines: string[] = [
      "flowchart TD",
      "  classDef pinned fill:#eef6ff,stroke:#1d4ed8,stroke-width:2px,color:#0f172a;",
      "  classDef active fill:#ecfdf5,stroke:#059669,stroke-width:1.5px,color:#064e3b;",
      "  classDef superseded fill:#f8fafc,stroke:#94a3b8,stroke-dasharray: 4 4,color:#64748b;",
      "  classDef retracted fill:#fef2f2,stroke:#fca5a5,stroke-dasharray: 2 2,color:#991b1b;",
    ];

    const renderNodeLine = (n: GraphNode) => {
      const resInfo = n.resourceKey ? ` ${n.resourceKey} v${n.version}` : "";
      const snippet = sanitizeMermaidLabel(n.summary).slice(0, 48);
      const label = `${n.kind}#${n.seq}${resInfo} (${n.status}): ${snippet}`;
      const cls =
        n.status === "superseded"
          ? "superseded"
          : n.status === "retracted"
            ? "retracted"
            : n.tier === "pinned_prefix" || n.tier === "stable_frame"
              ? "pinned"
              : "active";
      return `    ${safeId(n.id)}["${label}"]:::${cls}`;
    };

    lines.push('  subgraph Zone1["Zone 1: Append-Mostly Stable Prefix Spine"]');
    if (zone1.length === 0) {
      lines.push('    Z1_EMPTY["(empty)"]');
    } else {
      for (const n of zone1) lines.push(renderNodeLine(n));
    }
    lines.push("  end");

    lines.push('  subgraph Zone2["Zone 2: Dynamic Working Subgraph"]');
    if (zone2.length === 0) {
      lines.push('    Z2_EMPTY["(empty)"]');
    } else {
      for (const n of zone2) lines.push(renderNodeLine(n));
    }
    lines.push("  end");

    for (const e of edges) {
      const s = safeId(e.sourceId);
      const t = safeId(e.targetId);
      if (e.kind === "supersedes") {
        lines.push(`  ${s} -.->|supersedes| ${t}`);
      } else if (e.kind === "summarizes") {
        lines.push(`  ${s} ==>|summarizes| ${t}`);
      } else if (e.kind === "conflicts_with") {
        lines.push(`  ${s} <-->|conflicts_with| ${t}`);
      } else {
        lines.push(`  ${s} -->|${e.kind}| ${t}`);
      }
    }

    return lines.join("\n");
  }
}
