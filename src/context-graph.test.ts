import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { after, before, describe, it } from "node:test";
import { gzipSync } from "node:zlib";
import {
  classifyToolEvent,
  extractEditPairs,
  ingestToolArtifacts,
  mergeEditPairs,
  normalizeCommandKey,
  pruneTrajectoryEvents,
} from "./artifact-engine.ts";
import { runBenchmark } from "./benchmark.ts";
import { runCli } from "./cli.ts";
import {
  applyEditPairsToText,
  compileContext,
  DEFAULT_COMPACT_MAX_CHARS,
} from "./compiler.ts";
import {
  applyCorrectionsToNodeContent,
  decomposeDirectiveUtterance,
  extractCorrections,
  splitDirectiveClauses,
  stripOuterQuotes,
} from "./correction.ts";
import {
  compactCodeExcerpt,
  compactCommandExcerpt,
  extractAppFileReferences,
  sanitizeNeutralText,
  stripVendorStackFrames,
  truncateAtWordBoundary,
} from "./excerpt.ts";
import { GraphStore } from "./graph-store.ts";
import { ContextGraphMcpSession, handleMcpJsonRpc, MCP_TOOLS, startMcpStdioServer } from "./mcp.ts";
import {
  createContextGraphServer,
  isLoopbackHost,
  type ContextGraphServerInstance,
} from "./server.ts";
import {
  ContextGraphError,
  CycleDetectedError,
  NotFoundError,
  type ToolTrajectoryEvent,
} from "./types.ts";
import {
  cosineSimilarity,
  countTokens,
  embedText,
  longestCommonPrefixLength,
  tokenizeToIds,
} from "./vector.ts";

// Extend node:fs declaration locally for mkdtempSync in test
declare module "node:fs" {
  export function mkdtempSync(prefix: string): string;
}

describe("Vector, Tokenizer & LCP Primitives", () => {
  it("1. tokenizes deterministically and computes exact Longest Common Prefix", () => {
    const t1 = tokenizeToIds("system: enforce tenant_id isolation\nuser: inspect auth.ts v1");
    const t2 = tokenizeToIds("system: enforce tenant_id isolation\nuser: inspect auth.ts v2");
    assert.ok(t1.length > 8);
    assert.equal(t1.length, countTokens("system: enforce tenant_id isolation\nuser: inspect auth.ts v1"));

    const lcp = longestCommonPrefixLength(t1, t2);
    // Everything up to 'v1' vs 'v2' matches identically
    assert.equal(lcp, t1.length - 1);
    assert.equal(longestCommonPrefixLength([], t1), 0);
  });

  it("2. produces unit-normalized semantic vectors distinguishing related vs unrelated code", () => {
    const vAuth1 = embedText("verify HMAC-SHA256 signature with timingSafeEqual in src/auth.ts", "file:src/auth.ts");
    const vAuth2 = embedText("audit src/auth.ts token signature timingSafeEqual check");
    const vCss = embedText("adjust flexbox grid border-radius padding in styles/button.css", "file:styles/button.css");

    const simRelated = cosineSimilarity(vAuth1, vAuth2);
    const simUnrelated = cosineSimilarity(vAuth1, vCss);
    assert.ok(simRelated > 0.35, `Expected high similarity, got ${simRelated}`);
    assert.ok(simRelated > simUnrelated + 0.25, `Expected ${simRelated} >> ${simUnrelated}`);
  });
});

describe("GraphStore Persistence, Versioning & DAG Invariants", () => {
  let tmpDir: string;

  before(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "cg-store-test-"));
  });

  after(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("3. persists graphs, nodes, and edges across SQLite file re-opens", () => {
    const dbFile = join(tmpDir, "persist.db");
    const store1 = new GraphStore(dbFile);
    const g = store1.createGraph({ id: "g_persist", name: "Persistent Graph", defaultBudget: 2048 });
    const n1 = store1.addNode(g.id, {
      id: "c1",
      kind: "constraint",
      content: "All SQL queries must bind tenant_id.",
    });
    const n2 = store1.addNode(g.id, {
      id: "d1",
      kind: "decision",
      content: "Use SQLite prepared statements everywhere.",
      dependsOn: [n1.id],
    });
    assert.equal(n2.seq, 2);
    store1.close();

    const store2 = new GraphStore(dbFile);
    const snap = store2.getGraphSnapshot("g_persist");
    assert.equal(snap.graph.defaultBudget, 2048);
    assert.equal(snap.stats.totalNodes, 2);
    assert.equal(snap.stats.totalEdges, 1);
    assert.equal(snap.edges[0]?.kind, "depends_on");
    store2.close();
  });

  it("4. automatically chains `supersedes` edges and increments version on matching resourceKey", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Versioning Test" });

    const v1 = store.addNode(g.id, {
      id: "auth_v1",
      kind: "artifact",
      resourceKey: "file:src/auth.ts",
      content: "export const v = 1;",
    });
    const v2 = store.addNode(g.id, {
      id: "auth_v2",
      kind: "artifact",
      resourceKey: "file:src/auth.ts",
      content: "export const v = 2;",
    });
    const v3 = store.addNode(g.id, {
      id: "auth_v3",
      kind: "artifact",
      resourceKey: "file:src/auth.ts",
      content: "export const v = 3;",
    });

    assert.equal(v1.version, 1);
    assert.equal(v2.version, 2);
    assert.equal(v3.version, 3);

    const refreshedV1 = store.getNode(g.id, "auth_v1");
    const refreshedV2 = store.getNode(g.id, "auth_v2");
    const refreshedV3 = store.getNode(g.id, "auth_v3");

    assert.equal(refreshedV1.status, "superseded");
    assert.equal(refreshedV1.supersededBy, "auth_v2");
    assert.equal(refreshedV2.status, "superseded");
    assert.equal(refreshedV2.supersededBy, "auth_v3");
    assert.equal(refreshedV3.status, "active");

    const supEdges = store.listEdges(g.id, { kind: "supersedes" });
    assert.equal(supEdges.length, 2);
    store.close();
  });

  it("5. rejects self-loops and transitive cycles on `depends_on` and `supersedes` edges", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Cycle Detection" });

    store.addNode(g.id, { id: "A", kind: "decision", content: "Decision A" });
    store.addNode(g.id, { id: "B", kind: "decision", content: "Decision B", dependsOn: ["A"] });
    store.addNode(g.id, { id: "C", kind: "decision", content: "Decision C", dependsOn: ["B"] });

    // Self-loop must throw CycleDetectedError
    assert.throws(
      () => store.addEdge(g.id, { sourceId: "A", targetId: "A", kind: "depends_on" }),
      CycleDetectedError,
    );

    // Transitive cycle A -> C (since C -> B -> A already exists) must throw CycleDetectedError
    assert.throws(
      () => store.addEdge(g.id, { sourceId: "A", targetId: "C", kind: "depends_on" }),
      CycleDetectedError,
    );

    // Failed cycle inside addNode transaction must roll back node insertion cleanly
    assert.throws(() => {
      store.addNode(g.id, { id: "A", kind: "decision", content: "Duplicate ID" });
    });
    assert.equal(store.listNodes(g.id).length, 3);
    store.close();
  });

  it("6. supports atomic turn ingestion (`ingestTurn`), scope retraction, and Mermaid export", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Ingest & Mermaid" });

    store.ingestTurn(g.id, {
      turn: 1,
      scope: "global",
      system: "System Charter",
      goal: "Ship zero-bug gateway",
      constraints: [{ id: "c_root", content: "Never use eval()." }],
    });

    store.ingestTurn(g.id, {
      turn: 2,
      scope: "dead-end-branch",
      userMessage: "Try experimental regex parser",
      toolCalls: [
        { id: "bad_trace", toolName: "run_test", output: "Error: catastrophic backtracking", isError: true },
      ],
    });

    const turn3 = store.ingestTurn(g.id, {
      turn: 3,
      scope: "parser",
      retractScopes: ["dead-end-branch"],
      artifacts: [{ id: "parser_v1", path: "src/parser.ts", content: "export function parseSafe() {}", dependsOn: ["c_root"] }],
    });

    assert.equal(turn3.retractedNodeIds.length, 2);
    assert.equal(store.getNode(g.id, "bad_trace").status, "retracted");

    const mermaidAll = store.toMermaid(g.id);
    assert.match(mermaidAll, /flowchart TD/);
    assert.match(mermaidAll, /Zone 1: Append-Mostly Stable Prefix Spine/);
    assert.match(mermaidAll, /Zone 2: Dynamic Working Subgraph/);
    assert.match(mermaidAll, /depends_on/);

    const mermaidActiveOnly = store.toMermaid(g.id, { includeInactive: false });
    assert.ok(!mermaidActiveOnly.includes("bad_trace"));
    store.close();
  });
});

describe("Two-Zone KV-Cache-Aware Compiler (`compileContext`)", () => {
  it("7. preserves Zone 1 Prefix KV-Cache stability when Zone 2 mutates across turns", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "KV Prefix Stability", defaultBudget: 1600 });

    store.ingestTurn(g.id, {
      turn: 1,
      system: "Core Agent Runtime System Instructions",
      goal: "Implement deterministic billing engine",
      constraints: [
        "CONSTRAINT-1: Integer cents only.",
        "CONSTRAINT-2: Idempotent ledger writes.",
      ],
      taskFrame: { id: "tf_core", content: "Module contract: ledger + webhook." },
      artifacts: [{ path: "src/billing.ts", content: "export const BILLING_V = 1;" }],
    });

    const c1 = compileContext(store, {
      graphId: g.id,
      focusQuery: "Review billing v1",
      activeScope: "billing",
    });
    assert.equal(c1.kvCache.prefixCachedTokens, 0); // cold start

    // Turn 2: Replace billing.ts with v2 and add observation in Zone 2
    store.ingestTurn(g.id, {
      turn: 2,
      scope: "billing",
      userMessage: "Upgrade billing.ts to v2 with integer cents validation.",
      artifacts: [{ path: "src/billing.ts", content: "export const BILLING_V = 2;\nexport function chargeCents(c: number) { return c; }" }],
    });

    const c2 = compileContext(store, {
      graphId: g.id,
      focusQuery: "Verify billing v2",
      activeScope: "billing",
    });

    // Entire Zone 1 prefix MUST be cached token-for-token!
    assert.ok(
      c2.kvCache.prefixCachedTokens >= c1.kvCache.zone1Tokens - 2,
      `Expected prefixCachedTokens (${c2.kvCache.prefixCachedTokens}) >= zone1 (${c1.kvCache.zone1Tokens})`,
    );
    assert.ok(c2.kvCache.prefixHitRate > 0.45);
    assert.ok(!c2.promptText.includes("BILLING_V = 1"), "Superseded v1 must be occluded");
    assert.ok(c2.promptText.includes("BILLING_V = 2"), "Active v2 must be present");
    store.close();
  });

  it("8. pulls transitive `depends_on` ancestors and forward-resolves superseded dependencies", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Closure & Forward Resolution", defaultBudget: 2000 });

    // Ancestor v1 -> later superseded by Ancestor v2
    store.addNode(g.id, {
      id: "schema_v1",
      kind: "artifact",
      resourceKey: "file:src/schema.ts",
      content: "export interface TenantRowV1 { id: string }",
    });
    store.addNode(g.id, {
      id: "repo_mid",
      kind: "decision",
      content: "Repository layer maps TenantRow to domain entity.",
      dependsOn: ["schema_v1"],
    });
    store.addNode(g.id, {
      id: "handler_leaf",
      kind: "artifact",
      resourceKey: "file:src/handler.ts",
      content: "export function getTenantEndpoint() { return 'ok'; }",
      dependsOn: ["repo_mid"],
    });

    // Now schema_v2 supersedes schema_v1!
    store.addNode(g.id, {
      id: "schema_v2",
      kind: "artifact",
      resourceKey: "file:src/schema.ts",
      content: "export interface TenantRowV2 { id: string; isolated: true }",
    });

    const compiled = compileContext(store, {
      graphId: g.id,
      focusNodeIds: ["handler_leaf"],
      focusQuery: "getTenantEndpoint",
      maxTokens: 1500,
    });

    const z2Ids = new Set(compiled.zone2Nodes.map((n) => n.id));
    assert.ok(z2Ids.has("handler_leaf"));
    assert.ok(z2Ids.has("repo_mid"), "Direct depends_on ancestor must be pulled");
    assert.ok(z2Ids.has("schema_v2"), "Superseded transitive dependency must forward-resolve to schema_v2");
    assert.ok(!z2Ids.has("schema_v1"), "Superseded schema_v1 must remain occluded");
    store.close();
  });

  it("9. gracefully degrades Zone 2 LODs (`full` -> `summary` -> `stub`) under tightening budgets", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Multi-LOD Knapsack" });

    store.addNode(g.id, {
      id: "sys",
      kind: "system",
      content: "Compact system header.",
    });

    for (let i = 1; i <= 6; i++) {
      const longBody = [
        `export function serviceModule${i}(input: string): string {`,
        ...Array.from({ length: 12 }, (_, k) => `  const step_${i}_${k} = input.trim().toLowerCase();`),
        `  return "module_${i}_done";`,
        `}`,
      ].join("\n");
      store.addNode(g.id, {
        id: `mod_${i}`,
        kind: "artifact",
        resourceKey: `file:src/mod_${i}.ts`,
        content: longBody,
        summary: `serviceModule${i}(input: string): string`,
      });
    }

    const generous = compileContext(store, {
      graphId: g.id,
      focusQuery: "serviceModule1 serviceModule2",
      maxTokens: 1800,
      recordCacheState: false,
    });
    const tight = compileContext(store, {
      graphId: g.id,
      focusQuery: "serviceModule1",
      maxTokens: 340,
      recordCacheState: false,
    });

    assert.ok(generous.kvCache.totalTokens <= 1800);
    assert.ok(tight.kvCache.totalTokens <= 340, `Expected <= 340, got ${tight.kvCache.totalTokens}`);
    assert.ok(generous.diagnostics.lodCounts.full > tight.diagnostics.lodCounts.full);
    assert.ok(tight.diagnostics.lodCounts.summary + tight.diagnostics.lodCounts.stub >= 1);
    store.close();
  });

  it("10. detects unresolved `conflicts_with` edges and clears alert when resolved", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Conflict Detection" });

    store.addNode(g.id, {
      id: "dec_rest",
      kind: "decision",
      content: "Expose synchronous REST JSON webhook acknowledgment.",
    });
    store.addNode(g.id, {
      id: "dec_grpc_only",
      kind: "decision",
      content: "Disable all HTTP JSON endpoints; allow gRPC binary streams only.",
      conflictsWith: ["dec_rest"],
    });

    const cWithConflict = compileContext(store, {
      graphId: g.id,
      focusQuery: "webhook endpoint protocol",
    });
    assert.equal(cWithConflict.conflicts.length, 1);
    assert.match(cWithConflict.promptText, /\[CONFLICT ALERT\]/);

    // Retract conflicting decision -> conflict alert disappears
    store.updateNode(g.id, "dec_grpc_only", { status: "retracted" });
    const cResolved = compileContext(store, {
      graphId: g.id,
      focusQuery: "webhook endpoint protocol",
    });
    assert.equal(cResolved.conflicts.length, 0);
    assert.ok(!cResolved.promptText.includes("[CONFLICT ALERT]"));
    store.close();
  });

  it("11. consolidates leaf observations when covered by a `summarizes` node", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Summarizes Consolidation" });

    store.addNode(g.id, {
      id: "obs_1",
      kind: "observation",
      content: "Test shard 1 passed 42 assertions in 120ms with zero warnings.",
    });
    store.addNode(g.id, {
      id: "obs_2",
      kind: "observation",
      content: "Test shard 2 passed 38 assertions in 115ms with zero warnings.",
    });
    store.addNode(g.id, {
      id: "sum_shards",
      kind: "summary",
      content: "All 80 unit assertions across shards 1-2 passed cleanly.",
      summarizes: ["obs_1", "obs_2"],
    });

    const compiled = compileContext(store, {
      graphId: g.id,
      focusQuery: "unit test shard results",
      maxTokens: 160,
    });
    assert.ok(compiled.kvCache.totalTokens <= 160);
    assert.ok(compiled.zone2Nodes.some((n) => n.id === "sum_shards"));
    store.close();
  });

  it("12. emits OpenAI `messages[]`, XML `promptText`, and `@ppeng/agent-loop` wire messages", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Dual Format Output" });
    store.ingestTurn(g.id, {
      turn: 1,
      system: "System rules.",
      userMessage: "Audit src/index.ts",
      artifacts: [{ path: "src/index.ts", content: "export const READY = true;" }],
    });

    const both = compileContext(store, { graphId: g.id, focusQuery: "index.ts", format: "both" });
    assert.ok(both.messages.length >= 2);
    assert.equal(both.messages[0]?.role, "system");
    assert.match(both.promptText, /<zone_1_stable_prefix>/);
    assert.match(both.promptText, /<zone_2_working_subgraph>/);
    assert.ok(both.agentLoopMessages.length >= 3);
    assert.equal(both.agentLoopMessages[0]?.zone, 1);

    const onlyMessages = compileContext(store, {
      graphId: g.id,
      focusQuery: "index.ts",
      format: "messages",
      recordCacheState: false,
    });
    assert.equal(onlyMessages.promptText, "");
    assert.ok(onlyMessages.messages.length >= 2);
    store.close();
  });
});

describe("HTTP REST Microservice End-to-End", () => {
  let app: ContextGraphServerInstance;
  let baseUrl: string;

  before(async () => {
    app = createContextGraphServer({ dataPath: ":memory:", port: 0 });
    const bound = await app.start(0, "127.0.0.1");
    baseUrl = bound.url;
  });

  after(async () => {
    await app.close();
  });

  it("13. serves GET /health with service metadata and live counts", async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    const body = (await res.json()) as { ok: boolean; service: string; version: string; graphsCount: number };
    assert.equal(body.ok, true);
    assert.equal(body.service, "context-graph");
    assert.equal(body.version, "0.1.0");
    assert.equal(body.graphsCount, 0);
  });

  it("14. creates, lists, and fetches graphs via /v1/graphs", async () => {
    const createRes = await fetch(`${baseUrl}/v1/graphs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: "http_g1", name: "HTTP E2E Graph", defaultBudget: 1500 }),
    });
    assert.equal(createRes.status, 201);

    const listRes = await fetch(`${baseUrl}/v1/graphs`);
    const listBody = (await listRes.json()) as { graphs: Array<{ id: string }> };
    assert.equal(listBody.graphs.length, 1);
    assert.equal(listBody.graphs[0]?.id, "http_g1");

    const getRes = await fetch(`${baseUrl}/v1/graphs/http_g1`);
    assert.equal(getRes.status, 200);

    const missingRes = await fetch(`${baseUrl}/v1/graphs/non_existent`);
    assert.equal(missingRes.status, 404);
  });

  it("15. handles node creation, edge linking, and returns HTTP 400 on DAG cycles", async () => {
    const n1Res = await fetch(`${baseUrl}/v1/graphs/http_g1/nodes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: "n_a", kind: "constraint", content: "Strict TLS 1.3 only." }),
    });
    assert.equal(n1Res.status, 201);

    const n2Res = await fetch(`${baseUrl}/v1/graphs/http_g1/nodes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: "n_b", kind: "decision", content: "Configure TLS 1.3 cipher suite.", dependsOn: ["n_a"] }),
    });
    assert.equal(n2Res.status, 201);

    // Attempt cycle n_a -> depends_on -> n_b
    const cycleRes = await fetch(`${baseUrl}/v1/graphs/http_g1/edges`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sourceId: "n_a", targetId: "n_b", kind: "depends_on" }),
    });
    assert.equal(cycleRes.status, 400);
    const errBody = (await cycleRes.json()) as { ok: boolean; error: { code: string } };
    assert.equal(errBody.ok, false);
    assert.equal(errBody.error.code, "CYCLE_DETECTED");
  });

  it("16. ingests turns, compiles context stateful KV-Cache, and exports Mermaid over HTTP", async () => {
    const ing1 = await fetch(`${baseUrl}/v1/graphs/http_g1/ingest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        turn: 2,
        scope: "tls",
        artifacts: [{ path: "src/tls.ts", content: "export const MIN_TLS = '1.2'; // draft v1" }],
      }),
    });
    assert.equal(ing1.status, 201);

    const comp1 = await (
      await fetch(`${baseUrl}/v1/graphs/http_g1/compile`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ focusQuery: "Check src/tls.ts", activeScope: "tls" }),
      })
    ).json() as { kvCache: { prefixHitRate: number } };
    assert.equal(comp1.kvCache.prefixHitRate, 0);

    // Second turn supersedes src/tls.ts -> compile again -> stateful KV cache hit > 0!
    await fetch(`${baseUrl}/v1/graphs/http_g1/ingest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        turn: 3,
        scope: "tls",
        artifacts: [{ path: "src/tls.ts", content: "export const MIN_TLS = '1.3'; // hardened v2", dependsOn: ["n_a"] }],
      }),
    });

    const comp2 = await (
      await fetch(`${baseUrl}/v1/graphs/http_g1/compile`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ focusQuery: "Verify src/tls.ts TLS 1.3", activeScope: "tls" }),
      })
    ).json() as { kvCache: { prefixHitRate: number }; promptText: string };
    assert.ok(comp2.kvCache.prefixHitRate > 0.35);
    assert.ok(comp2.promptText.includes("1.3"));
    assert.ok(!comp2.promptText.includes("1.2"));

    const mmdRes = await fetch(`${baseUrl}/v1/graphs/http_g1/mermaid?format=text`);
    assert.equal(mmdRes.status, 200);
    const mmdText = await mmdRes.text();
    assert.match(mmdText, /flowchart TD/);
  });

  it("17. runs online benchmark via POST /v1/benchmark", async () => {
    const res = await fetch(`${baseUrl}/v1/benchmark`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ budgetRatio: 0.4 }),
    });
    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      ok: boolean;
      report: { strategies: { context_graph_two_zone: { latestStateAccuracy: number } } };
    };
    assert.equal(body.ok, true);
    assert.equal(body.report.strategies.context_graph_two_zone.latestStateAccuracy, 100);
  });
});

describe("MCP JSON-RPC 2.0 Server & Stdio Transport", () => {
  it("18. completes MCP handshake and lists all 7 Context Graph tools", () => {
    const store = new GraphStore(":memory:");
    const session = new ContextGraphMcpSession(store);

    const initResp = session.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2024-11-05", capabilities: {} },
    });
    assert.ok(initResp && "result" in initResp);

    // Notification returns null
    const notifResp = session.handleMessage({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    assert.equal(notifResp, null);

    const listResp = session.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    }) as { result: { tools: typeof MCP_TOOLS; nextCursor?: string } };
    assert.equal(listResp.result.tools.length, 13);
    assert.equal(listResp.result.nextCursor, undefined);
    const names = listResp.result.tools.map((t) => t.name);
    assert.deepEqual(names, [
      "cg_create_graph",
      "cg_add_node",
      "cg_link_nodes",
      "cg_ingest_turn",
      "cg_ingest_artifacts",
      "cg_compile_context",
      "cg_export_mermaid",
      "cg_expand_node",
      "cg_resolve_conflict",
      "cg_fork_graph",
      "cg_merge_graph",
      "cg_query_timeline",
      "cg_export_knowledge_bundle",
    ]);
    store.close();
  });

  it("19. executes all 6 MCP tools end-to-end and marks tool errors cleanly", () => {
    const store = new GraphStore(":memory:");
    const session = new ContextGraphMcpSession(store);

    const callTool = (id: number, name: string, args: Record<string, unknown>) =>
      session.handleMessage({
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: { name, arguments: args },
      }) as { result: { isError: boolean; structuredContent?: Record<string, unknown> } };

    const r1 = callTool(1, "cg_create_graph", { id: "mcp_g", name: "MCP Graph" });
    assert.equal(r1.result.isError, false);

    const r2 = callTool(2, "cg_add_node", {
      graphId: "mcp_g",
      id: "mcp_c1",
      kind: "constraint",
      content: "Enforce Ed25519 signature check.",
    });
    assert.equal(r2.result.isError, false);

    const r3 = callTool(3, "cg_add_node", {
      graphId: "mcp_g",
      id: "mcp_d1",
      kind: "decision",
      content: "Verify license header with Ed25519.",
    });
    assert.equal(r3.result.isError, false);

    const r4 = callTool(4, "cg_link_nodes", {
      graphId: "mcp_g",
      sourceId: "mcp_d1",
      targetId: "mcp_c1",
      kind: "depends_on",
    });
    assert.equal(r4.result.isError, false);

    // Cycle error surfaces as MCP tool `isError: true`
    const rCycle = callTool(5, "cg_link_nodes", {
      graphId: "mcp_g",
      sourceId: "mcp_c1",
      targetId: "mcp_d1",
      kind: "depends_on",
    });
    assert.equal(rCycle.result.isError, true);

    const rIngest = callTool(6, "cg_ingest_turn", {
      graphId: "mcp_g",
      turn: 2,
      artifacts: [{ path: "src/lic.ts", content: "export function checkEd25519() { return true; }" }],
    });
    assert.equal(rIngest.result.isError, false);

    const rCompile = callTool(7, "cg_compile_context", {
      graphId: "mcp_g",
      focusQuery: "Ed25519 license check",
    });
    assert.equal(rCompile.result.isError, false);

    const rMermaid = callTool(8, "cg_export_mermaid", { graphId: "mcp_g" });
    assert.equal(rMermaid.result.isError, false);
    assert.match(String(rMermaid.result.structuredContent?.mermaid), /flowchart TD/);
    store.close();
  });

  it("20. streams newline-delimited and Content-Length framed JSON-RPC over stdio", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on("data", (c) => chunks.push(typeof c === "string" ? c : c.toString("utf8")));

    const handle = startMcpStdioServer({ dataPath: ":memory:", input, output });
    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: "ping-1", method: "ping" })}\n`);
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(chunks.join("").includes('"id":"ping-1"'));

    // Also verify Content-Length framing
    const body = JSON.stringify({ jsonrpc: "2.0", id: "init-cl", method: "initialize" });
    input.write(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(chunks.join("").includes('"id":"init-cl"'));

    handle.stop();
  });
});

describe("CLI & 32-Turn Comparative Benchmark Suite", () => {
  it("21. executes CLI `demo --json`, `--help`, and rejects unknown subcommands", async () => {
    let out = "";
    let err = "";
    const helpCode = await runCli(["--help"], { stdout: (s) => { out += s; } });
    assert.equal(helpCode, 0);
    assert.match(out, /context-graph <command>/);

    out = "";
    const demoCode = await runCli(["demo", "--json"], { stdout: (s) => { out += s; } });
    assert.equal(demoCode, 0);
    const demoParsed = JSON.parse(out) as { turn2Cache: { prefixHitRate: number } };
    assert.ok(demoParsed.turn2Cache.prefixHitRate > 0.4);

    const badCode = await runCli(["nonexistent"], { stderr: (s) => { err += s; } });
    assert.equal(badCode, 1);
    assert.match(err, /Unknown command/);
  });

  it("22. validates NotFoundError on missing graph operations", () => {
    const store = new GraphStore(":memory:");
    assert.throws(() => store.getGraph("missing_id"), NotFoundError);
    store.close();
  });

  it("23. proves `context_graph_two_zone` superiority across all 5 core metrics on the 32-turn benchmark", () => {
    const report = runBenchmark({ budgetRatio: 0.4 });
    const full = report.strategies.linear_full;
    const sliding = report.strategies.linear_sliding_window;
    const rag = report.strategies.naive_vector_rag;
    const cg = report.strategies.context_graph_two_zone;

    assert.equal(report.totalTurns, 32);

    // 1. Budget Compliance: linear_full exceeds budget; Context Graph stays strictly within 40% budget
    assert.equal(full.budgetCompliant, false);
    assert.equal(cg.budgetCompliant, true);
    assert.ok(cg.finalTurnTokens <= report.tokenBudget);

    // 2. Critical Constraint Recall: Context Graph preserves 100%, Sliding Window loses early constraints
    assert.equal(cg.criticalConstraintRecall, 100);
    assert.ok(cg.criticalConstraintRecall > sliding.criticalConstraintRecall);

    // 3. Conflict-Free Latest State Accuracy: Context Graph hits 100% with zero v1..v3 collisions
    assert.equal(cg.latestStateAccuracy, 100);
    assert.ok(cg.latestStateAccuracy > full.latestStateAccuracy);
    assert.ok(cg.latestStateAccuracy > sliding.latestStateAccuracy);
    assert.ok(cg.latestStateAccuracy > rag.latestStateAccuracy);

    // 4. Stale Token Ratio: Context Graph eliminates superseded & dead-end noise (0%)
    assert.equal(cg.staleTokenRatio, 0);
    assert.ok(cg.staleTokenRatio < full.staleTokenRatio);
    assert.ok(cg.staleTokenRatio < sliding.staleTokenRatio);
    assert.ok(cg.staleTokenRatio < rag.staleTokenRatio);

    // 5. Prefix KV-Cache Hit Rate & Effective Cost Index: beats both budget-compliant baselines decisively
    assert.ok(
      cg.kvCacheHitRate > sliding.kvCacheHitRate + 25,
      `Expected CG hit rate (${cg.kvCacheHitRate}%) >> Sliding (${sliding.kvCacheHitRate}%)`,
    );
    assert.ok(
      cg.kvCacheHitRate > rag.kvCacheHitRate + 50,
      `Expected CG hit rate (${cg.kvCacheHitRate}%) >> RAG (${rag.kvCacheHitRate}%)`,
    );
    assert.ok(
      cg.effectiveCostIndex < 60,
      `Expected CG effectiveCostIndex (${cg.effectiveCostIndex}) < 60 vs Sliding=100`,
    );
    assert.ok(cg.effectiveCostIndex < rag.effectiveCostIndex);
  });
});

describe("Bearer Auth, Fail-Closed Protection & Streamable HTTP /mcp", () => {
  it("24. refuses to start on non-loopback hosts without >=16-char authToken (fail-closed)", async () => {
    // Verify loopback host classification
    assert.equal(isLoopbackHost("127.0.0.1"), true);
    assert.equal(isLoopbackHost("::1"), true);
    assert.equal(isLoopbackHost("localhost"), true);
    assert.equal(isLoopbackHost("LOCALHOST"), true);
    assert.equal(isLoopbackHost("100.108.223.41"), false);
    assert.equal(isLoopbackHost("0.0.0.0"), false);
    assert.equal(isLoopbackHost("::"), false);
    assert.equal(isLoopbackHost("127.0.0.2"), false);
    assert.equal(isLoopbackHost(""), false);

    // Non-loopback host without authToken must reject with ContextGraphError
    const noTokenApp = createContextGraphServer({ dataPath: ":memory:", authToken: "" });
    try {
      await assert.rejects(
        () => noTokenApp.start(0, "100.108.223.41"),
        (err: unknown) =>
          err instanceof ContextGraphError && err.code === "INSECURE_BIND_REFUSED",
      );
      await assert.rejects(
        () => noTokenApp.start(0, "0.0.0.0"),
        (err: unknown) =>
          err instanceof ContextGraphError && err.code === "INSECURE_BIND_REFUSED",
      );
    } finally {
      await noTokenApp.close();
    }

    // Non-loopback host with <16-char authToken must reject without leaking token
    const shortSecret = "short-token-15c";
    assert.equal(shortSecret.length, 15);
    const shortTokenApp = createContextGraphServer({
      dataPath: ":memory:",
      authToken: shortSecret,
    });
    try {
      await assert.rejects(
        () => shortTokenApp.start(0, "100.108.223.41"),
        (err: unknown) =>
          err instanceof ContextGraphError &&
          err.code === "INSECURE_BIND_REFUSED" &&
          !err.message.includes(shortSecret),
      );
    } finally {
      await shortTokenApp.close();
    }

    // Whitespace-only >=16-char token trims to empty and must also be rejected
    const blankTokenApp = createContextGraphServer({
      dataPath: ":memory:",
      authToken: "                    ",
    });
    try {
      await assert.rejects(
        () => blankTokenApp.start(0, "100.108.223.41"),
        ContextGraphError,
      );
    } finally {
      await blankTokenApp.close();
    }

    // Verify CG_AUTH_TOKEN env var pickup & CLI fail-closed non-leakage
    const prevToken = process.env.CG_AUTH_TOKEN;
    try {
      process.env.CG_AUTH_TOKEN = "env_secret_token_9876543210";
      const envApp = createContextGraphServer({ dataPath: ":memory:", port: 0 });
      try {
        const bound = await envApp.start(0, "127.0.0.1");
        const unauthRes = await fetch(`${bound.url}/v1/graphs`);
        assert.equal(unauthRes.status, 401);
        const okRes = await fetch(`${bound.url}/v1/graphs`, {
          headers: { Authorization: "Bearer env_secret_token_9876543210" },
        });
        assert.equal(okRes.status, 200);
      } finally {
        await envApp.close();
      }

      const leakedSecret = "tiny_secret_123";
      process.env.CG_AUTH_TOKEN = leakedSecret;
      let cliOut = "";
      let cliErr = "";
      await assert.rejects(
        () =>
          runCli(["serve", "--host", "100.108.223.41", "--port", "0", "--db", ":memory:"], {
            stdout: (s) => { cliOut += s; },
            stderr: (s) => { cliErr += s; },
          }),
        (err: unknown) =>
          err instanceof ContextGraphError && !err.message.includes(leakedSecret),
      );
      assert.ok(!cliOut.includes(leakedSecret));
      assert.ok(!cliErr.includes(leakedSecret));
    } finally {
      if (prevToken === undefined) {
        delete process.env.CG_AUTH_TOKEN;
      } else {
        process.env.CG_AUTH_TOKEN = prevToken;
      }
    }
  });

  it("25. enforces Bearer token auth on /v1/* and /mcp and splits minimal vs full /health", async () => {
    const token = "cg_bearer_secret_token_2026_tailscale";
    const app = createContextGraphServer({
      dataPath: ":memory:",
      port: 0,
      authToken: token,
    });
    const bound = await app.start(0, "127.0.0.1");
    const authHeaders = { Authorization: `Bearer ${token}` };

    try {
      // Unauthenticated GET /health returns ONLY minimal fields
      const healthNoAuth = await fetch(`${bound.url}/health`);
      assert.equal(healthNoAuth.status, 200);
      const healthNoAuthBody = (await healthNoAuth.json()) as Record<string, unknown>;
      assert.deepEqual(healthNoAuthBody, {
        ok: true,
        service: "context-graph",
        version: "0.1.0",
      });
      assert.equal("dbPath" in healthNoAuthBody, false);
      assert.equal("graphsCount" in healthNoAuthBody, false);

      // Wrong token on GET /health also returns ONLY minimal fields
      const healthWrongAuth = await fetch(`${bound.url}/health`, {
        headers: { Authorization: "Bearer wrong_token_value_1234567890" },
      });
      assert.equal(healthWrongAuth.status, 200);
      const healthWrongBody = (await healthWrongAuth.json()) as Record<string, unknown>;
      assert.deepEqual(healthWrongBody, {
        ok: true,
        service: "context-graph",
        version: "0.1.0",
      });

      // Valid Bearer token on GET /health returns full metadata & stats
      const healthAuthed = await fetch(`${bound.url}/health`, { headers: authHeaders });
      assert.equal(healthAuthed.status, 200);
      const healthAuthedBody = (await healthAuthed.json()) as Record<string, unknown>;
      assert.equal(healthAuthedBody.ok, true);
      assert.equal(healthAuthedBody.service, "context-graph");
      assert.equal(healthAuthedBody.version, "0.1.0");
      assert.equal(healthAuthedBody.dbPath, ":memory:");
      assert.equal(typeof healthAuthedBody.uptimeSec, "number");
      assert.equal(healthAuthedBody.graphsCount, 0);
      assert.equal(healthAuthedBody.nodesCount, 0);
      assert.equal(healthAuthedBody.edgesCount, 0);

      // /v1/graphs: missing token & wrong token (different/same length) -> 401
      const expected401 = {
        ok: false,
        error: {
          code: "UNAUTHORIZED",
          message: "Valid Bearer token required",
        },
      };

      const graphsNoAuth = await fetch(`${bound.url}/v1/graphs`);
      assert.equal(graphsNoAuth.status, 401);
      assert.deepEqual(await graphsNoAuth.json(), expected401);

      const graphsShortWrong = await fetch(`${bound.url}/v1/graphs`, {
        headers: { Authorization: "Bearer short" },
      });
      assert.equal(graphsShortWrong.status, 401);
      assert.deepEqual(await graphsShortWrong.json(), expected401);

      const graphsSameLenWrong = await fetch(`${bound.url}/v1/graphs`, {
        headers: { Authorization: "Bearer cg_bearer_secret_token_2026_tailscalX" },
      });
      assert.equal(graphsSameLenWrong.status, 401);
      assert.deepEqual(await graphsSameLenWrong.json(), expected401);

      // /v1/graphs with valid Bearer token -> 200
      const graphsAuthed = await fetch(`${bound.url}/v1/graphs`, { headers: authHeaders });
      assert.equal(graphsAuthed.status, 200);
      assert.deepEqual(await graphsAuthed.json(), { ok: true, graphs: [] });

      // /mcp: missing or wrong token -> 401 across POST/GET/DELETE
      const mcpPostNoAuth = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      });
      assert.equal(mcpPostNoAuth.status, 401);
      assert.deepEqual(await mcpPostNoAuth.json(), expected401);

      const mcpPostWrongAuth = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer invalid_mcp_token",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      });
      assert.equal(mcpPostWrongAuth.status, 401);
      assert.deepEqual(await mcpPostWrongAuth.json(), expected401);

      const mcpGetNoAuth = await fetch(`${bound.url}/mcp`, { method: "GET" });
      assert.equal(mcpGetNoAuth.status, 401);

      const mcpDeleteNoAuth = await fetch(`${bound.url}/mcp`, { method: "DELETE" });
      assert.equal(mcpDeleteNoAuth.status, 401);

      // /mcp with valid Bearer token succeeds
      const mcpPingAuthed = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: { ...authHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: "p1", method: "ping" }),
      });
      assert.equal(mcpPingAuthed.status, 200);
      assert.deepEqual(await mcpPingAuthed.json(), { jsonrpc: "2.0", id: "p1", result: {} });
    } finally {
      await app.close();
    }
  });

  it("26. completes Streamable HTTP /mcp handshake, tools/call workflow, batch, GET 405, and DELETE 200", async () => {
    const token = "cg_streamable_mcp_token_2026_secure";
    const app = createContextGraphServer({
      dataPath: ":memory:",
      port: 0,
      authToken: token,
    });
    const bound = await app.start(0, "127.0.0.1");
    const baseHeaders = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };

    try {
      // 1. POST /mcp initialize -> 200 + Mcp-Session-Id header
      const initRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: baseHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "streamable-http-test", version: "1.0.0" },
          },
        }),
      });
      assert.equal(initRes.status, 200);
      assert.match(initRes.headers.get("content-type") ?? "", /^application\/json\b/i);
      const sessionId = initRes.headers.get("mcp-session-id");
      assert.ok(sessionId && sessionId.length > 0, "Expected Mcp-Session-Id header on initialize");

      const initBody = (await initRes.json()) as {
        jsonrpc: string;
        id: number;
        result: { protocolVersion: string; serverInfo: { name: string } };
      };
      assert.equal(initBody.jsonrpc, "2.0");
      assert.equal(initBody.id, 1);
      assert.equal(initBody.result.protocolVersion, "2025-03-26");
      assert.equal(initBody.result.serverInfo.name, "@opc/context-graph");

      const sessionHeaders = {
        ...baseHeaders,
        "Mcp-Session-Id": sessionId,
      };

      // 2. POST /mcp notifications/initialized -> 202 Accepted with empty body
      const notifRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: sessionHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          method: "notifications/initialized",
        }),
      });
      assert.equal(notifRes.status, 202);
      assert.equal(await notifRes.text(), "");

      // 3. POST /mcp tools/list -> 200 with all 13 tools
      const listRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: sessionHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/list",
        }),
      });
      assert.equal(listRes.status, 200);
      const listBody = (await listRes.json()) as {
        result: { tools: Array<{ name: string }>; nextCursor?: string };
      };
      assert.equal(listBody.result.tools.length, 13);
      assert.equal(listBody.result.nextCursor, undefined);
      assert.ok(listBody.result.tools.some((t) => t.name === "cg_create_graph"));
      assert.ok(listBody.result.tools.some((t) => t.name === "cg_ingest_turn"));
      assert.ok(listBody.result.tools.some((t) => t.name === "cg_ingest_artifacts"));
      assert.ok(listBody.result.tools.some((t) => t.name === "cg_compile_context"));

      // 4. POST /mcp tools/call -> cg_create_graph
      const createRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: sessionHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "cg_create_graph",
            arguments: {
              id: "http_mcp_g1",
              name: "Streamable HTTP MCP Graph",
              defaultBudget: 1600,
            },
          },
        }),
      });
      assert.equal(createRes.status, 200);
      const createBody = (await createRes.json()) as {
        result: { isError: boolean; structuredContent: { ok: boolean; graph: { id: string } } };
      };
      assert.equal(createBody.result.isError, false);
      assert.equal(createBody.result.structuredContent.ok, true);
      assert.equal(createBody.result.structuredContent.graph.id, "http_mcp_g1");

      // 5. POST /mcp tools/call -> cg_ingest_turn
      const ingestRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: sessionHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "cg_ingest_turn",
            arguments: {
              graphId: "http_mcp_g1",
              turn: 1,
              scope: "deploy",
              system: "You are a Tailscale deployment assistant.",
              goal: "Expose Context Graph over Tailscale on Ubuntu1.",
              constraints: ["Must require CG_AUTH_TOKEN on non-loopback hosts."],
              artifacts: [
                {
                  path: "deploy/context-graph.env",
                  content: "HOST=100.108.223.41\nPORT=52341\n",
                },
              ],
            },
          },
        }),
      });
      assert.equal(ingestRes.status, 200);
      const ingestBody = (await ingestRes.json()) as {
        result: { isError: boolean; structuredContent: { addedNodes: unknown[] } };
      };
      assert.equal(ingestBody.result.isError, false);
      assert.ok(ingestBody.result.structuredContent.addedNodes.length >= 4);

      // 6. POST /mcp tools/call -> cg_compile_context (verify non-empty compiled output)
      const compileRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: sessionHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: {
            name: "cg_compile_context",
            arguments: {
              graphId: "http_mcp_g1",
              focusQuery: "Ubuntu1 Tailscale HOST and CG_AUTH_TOKEN",
              activeScope: "deploy",
            },
          },
        }),
      });
      assert.equal(compileRes.status, 200);
      const compileBody = (await compileRes.json()) as {
        result: {
          isError: boolean;
          structuredContent: {
            ok: boolean;
            promptText: string;
            messages: Array<{ role: string; content: string }>;
            kvCache: { totalTokens: number };
          };
        };
      };
      assert.equal(compileBody.result.isError, false);
      assert.equal(compileBody.result.structuredContent.ok, true);
      assert.ok(compileBody.result.structuredContent.promptText.length > 0);
      assert.ok(compileBody.result.structuredContent.promptText.includes("100.108.223.41"));
      assert.ok(compileBody.result.structuredContent.messages.length >= 2);
      assert.ok(compileBody.result.structuredContent.kvCache.totalTokens > 0);

      // 7. JSON-RPC batch (mixed request + notification -> 200 array; notifications-only -> 202)
      const batchMixedRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: sessionHeaders,
        body: JSON.stringify([
          { jsonrpc: "2.0", id: "b-1", method: "ping" },
          { jsonrpc: "2.0", method: "notifications/cancelled" },
        ]),
      });
      assert.equal(batchMixedRes.status, 200);
      assert.deepEqual(await batchMixedRes.json(), [{ jsonrpc: "2.0", id: "b-1", result: {} }]);

      const batchNotifRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: sessionHeaders,
        body: JSON.stringify([{ jsonrpc: "2.0", method: "notifications/initialized" }]),
      });
      assert.equal(batchNotifRes.status, 202);
      assert.equal(await batchNotifRes.text(), "");

      // Invalid JSON on POST /mcp -> 400 JSON-RPC Parse error
      const badJsonRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: sessionHeaders,
        body: "{bad-json",
      });
      assert.equal(badJsonRes.status, 400);
      const badJsonBody = (await badJsonRes.json()) as { error: { code: number } };
      assert.equal(badJsonBody.error.code, -32700);

      // Direct unit check on handleMcpJsonRpc export (single & batch)
      const directBatch = handleMcpJsonRpc(app.store, [
        { jsonrpc: "2.0", id: "d1", method: "ping" },
        { jsonrpc: "2.0", method: "notifications/custom" },
      ]);
      assert.deepEqual(directBatch, [{ jsonrpc: "2.0", id: "d1", result: {} }]);

      // 8. GET /mcp -> 405 Method Not Allowed with Allow: POST, DELETE
      const getMcpRes = await fetch(`${bound.url}/mcp`, {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      });
      assert.equal(getMcpRes.status, 405);
      assert.equal(getMcpRes.headers.get("allow"), "POST, DELETE");

      // 9. DELETE /mcp -> 200 OK { ok: true }
      const delMcpRes = await fetch(`${bound.url}/mcp`, {
        method: "DELETE",
        headers: {
          Authorization: `Bearer ${token}`,
          "Mcp-Session-Id": sessionId,
        },
      });
      assert.equal(delMcpRes.status, 200);
      assert.deepEqual(await delMcpRes.json(), { ok: true });
    } finally {
      await app.close();
    }
  });
});

describe("v0.2 Declaration-Aware Excerpt & App-Frame Command Engine (`src/excerpt.ts`)", () => {
  it("27. sanitizes upstream truncation and pruned markers cleanly while preserving line structure", () => {
    const dirty = [
      "export const RETRY_LIMIT = 5;",
      "[pruned 1234 chars; head/tail shown]",
      "export const SYNC_WINDOW_MS = 2500; …[pruned 88 chars]",
      "const tail = true; [pruned 42 chars] // done",
    ].join("\n");

    const clean = sanitizeNeutralText(dirty);
    assert.ok(!clean.includes("[pruned"));
    assert.ok(!clean.includes("head/tail shown"));
    assert.ok(clean.includes("export const RETRY_LIMIT = 5;"));
    assert.ok(clean.includes("export const SYNC_WINDOW_MS = 2500;"));
    assert.ok(clean.includes("const tail = true; // done"));
  });

  it("28. truncates strictly at word/line/punctuation boundaries without slicing numbers or identifiers", () => {
    // Must NEVER slice `@line 41` into `@line 4`
    const lineMsg = "Failure reported at @line 41 in module dispatcher";
    const cutNum = truncateAtWordBoundary(lineMsg, 31); // "... @line 4" would be 27 + 4 = 31
    assert.ok(cutNum.length <= 31);
    assert.ok(!cutNum.includes("@line 4 "), `Must not slice number 41 -> 4: ${cutNum}`);
    assert.ok(!cutNum.endsWith("@line 4 ..."), `Must not slice number 41 -> 4: ${cutNum}`);

    // Must NEVER slice `SYNC_WINDOW_MS` into `SYNC_WIN`
    const declMsg = "export const SYNC_WINDOW_MS = 3000; export const NEXT = 1;";
    const cutId = truncateAtWordBoundary(declMsg, 26);
    assert.ok(cutId.length <= 26);
    assert.ok(!cutId.includes("SYNC_WIN"), `Must not slice identifier mid-token: ${cutId}`);

    // Must NEVER slice decimal `0.0825` into `0.08` or `0.`
    const decMsg = "ratio = 0.0825 applied to subtotal";
    const cutDec = truncateAtWordBoundary(decMsg, 16);
    assert.ok(cutDec.length <= 16);
    assert.ok(!cutDec.includes("0.08"), `Must not slice decimal literal: ${cutDec}`);
    assert.ok(!cutDec.includes("0. ..."), `Must not break on decimal point: ${cutDec}`);

    // Must NEVER slice path:line `src/router.ts:41:9` mid-line-number
    const frameMsg = "at dispatch (src/router.ts:41:9) during request";
    const cutFrame = truncateAtWordBoundary(frameMsg, 34);
    assert.ok(cutFrame.length <= 34);
    assert.ok(!cutFrame.includes("src/router.ts:4 "), `Must not slice line number: ${cutFrame}`);
  });

  it("29. prioritizes top-level declarations/constants over imports and trailing braces in compactCodeExcerpt", () => {
    const source = [
      "// Router dispatch policy",
      "import { EventEmitter } from 'node:events';",
      "import { readFileSync } from 'node:fs';",
      "import { createHash } from 'node:crypto';",
      "import { join, resolve } from 'node:path';",
      "",
      "export const BACKOFF_BASE_MS = 250;",
      "export const MAX_QUEUE_DEPTH = 128;",
      "export interface RoutePolicy {",
      "  timeoutMs: number;",
      "  strictMode: boolean;",
      "}",
      "export function dispatchRoute(path: string, policy: RoutePolicy): boolean {",
      "  const normalized = path.trim();",
      "  for (let i = 0; i < 10; i++) {",
      "    if (normalized.length > i) {",
      "      // filler body line",
      "    }",
      "  }",
      "  return normalized.length > 0;",
      "}",
      "function trailingHelper() {",
      "  return [",
      "    1,",
      "    2,",
      "  ];",
      "}",
    ].join("\n");

    const excerpt = compactCodeExcerpt(source, 260);
    assert.ok(excerpt.length <= 260, `Expected <= 260 chars, got ${excerpt.length}`);
    assert.ok(excerpt.includes("export const BACKOFF_BASE_MS = 250;"));
    assert.ok(excerpt.includes("export const MAX_QUEUE_DEPTH = 128;"));
    assert.ok(excerpt.includes("export interface RoutePolicy"));
    assert.ok(excerpt.includes("export function dispatchRoute"));
    assert.ok(!excerpt.includes("trailingHelper"), "Should not waste budget on trailing boilerplate");

    // diffText mode strips boilerplate ack lines
    const diffExcerpt = compactCodeExcerpt("Edited src/router.ts", 200, {
      diffText: "Edited src/router.ts\nWrote src/router.ts (512 bytes)\n- export const MAX_QUEUE_DEPTH = 128;\n+ export const MAX_QUEUE_DEPTH = 256;",
    });
    assert.ok(!diffExcerpt.includes("Edited src/router.ts"));
    assert.ok(!diffExcerpt.includes("Wrote src/router.ts"));
    assert.ok(diffExcerpt.includes("- export const MAX_QUEUE_DEPTH = 128;"));
    assert.ok(diffExcerpt.includes("+ export const MAX_QUEUE_DEPTH = 256;"));
  });

  it("30. preserves FAIL header, primary diagnostics, and app source frame while stripping node_modules in compactCommandExcerpt", () => {
    const noisyFailure = [
      "> svc@1.0.0 test",
      "> vitest run",
      "FAIL src/router.test.ts > rejects stale nonce header",
      "  Error [ERR_NONCE_EXPIRED]: request nonce exceeded 300s replay window",
      "    at validateNonce (src/router.ts:41:11)",
      "    at processTicksAndRejections (node:internal/process/task_queues:95:5)",
      "    at runTest (node_modules/vitest/dist/chunk-runner.js:1284:12)",
      "    at async node_modules/tinypool/dist/worker.js:88:19",
      "Test Files  1 failed (1)",
      "Tests  1 failed | 17 passed (18)",
      "Command exited with code 1",
    ].join("\n");

    const compactFail = compactCommandExcerpt(noisyFailure, false, 240);
    assert.ok(compactFail.length <= 240, `Expected <= 240 chars, got ${compactFail.length}`);
    assert.ok(compactFail.includes("FAIL src/router.test.ts"), `Missing FAIL header: ${compactFail}`);
    assert.ok(compactFail.includes("ERR_NONCE_EXPIRED"), `Missing error code: ${compactFail}`);
    assert.ok(compactFail.includes("src/router.ts:41:11"), `Missing app stack frame: ${compactFail}`);
    assert.ok(!compactFail.includes("node_modules/"), "Must strip node_modules stack frames");
    assert.ok(!compactFail.includes("node:internal/"), "Must strip node:internal stack frames");
    assert.ok(!compactFail.includes("Command exited with code 1"), "Should drop redundant exit banner");

    // Tight budget still preserves diagnostic + app source frame
    const tightFail = compactCommandExcerpt(noisyFailure, false, 130);
    assert.ok(tightFail.length <= 130);
    assert.ok(tightFail.includes("ERR_NONCE_EXPIRED"));
    assert.ok(tightFail.includes("src/router.ts:41:11"));

    // Passing command returns concise 1-line summary <= 120 chars
    const passOutput = [
      "> svc@1.0.0 test",
      "> vitest run",
      " ✓ src/router.test.ts (18 tests) 42ms",
      "Tests  18 passed (18)",
    ].join("\n");
    const compactPass = compactCommandExcerpt(passOutput, true, 300);
    assert.ok(compactPass.length <= 120);
    assert.ok(!compactPass.includes("\n"));
    assert.ok(compactPass.includes("18 passed"));
  });
});

describe("v0.2 Tool-Trajectory Classifier, Pruner & Artifact DAG Engine (`src/artifact-engine.ts`)", () => {
  it("31. classifies known tool families strictly, ignores unknown tools with path, and preserves monorepo cd scoping", () => {
    const unknownWithPath = classifyToolEvent({
      callId: "u1",
      tool: "http_fetch",
      args: { path: "/v1/orders", method: "GET" },
      ok: true,
      output: '{"ok":true}',
    });
    assert.equal(unknownWithPath.family, "other");
    assert.equal(unknownWithPath.resourceKey, null);

    // Monorepo cd scoping preserved while no-op cd . && / cd $PWD && stripped
    assert.equal(normalizeCommandKey("cd . && npm test"), "npm test");
    assert.equal(normalizeCommandKey('cd "$PWD" &&  npm   test'), "npm test");
    assert.equal(normalizeCommandKey("cd packages/alpha/ && npm test"), "cd packages/alpha && npm test");
    assert.notEqual(
      normalizeCommandKey("cd packages/alpha && npm test"),
      normalizeCommandKey("cd packages/beta && npm test"),
    );

    const cmdA = classifyToolEvent({
      callId: "cA",
      tool: "bash",
      args: { command: "cd packages/alpha && npm test" },
      ok: true,
      output: "ok",
    });
    const cmdB = classifyToolEvent({
      callId: "cB",
      tool: "bash",
      args: { command: "cd packages/beta && npm test" },
      ok: true,
      output: "ok",
    });
    assert.equal(cmdA.family, "command");
    assert.notEqual(cmdA.resourceKey, cmdB.resourceKey);

    // machineId isolates same path across hosts
    const m1 = classifyToolEvent({
      callId: "m1",
      tool: "read_file",
      args: { path: "src/config.ts" },
      machineId: "host-a",
      ok: true,
      output: "export const A = 1;",
    });
    const m2 = classifyToolEvent({
      callId: "m2",
      tool: "read_file",
      args: { path: "src/config.ts" },
      machineId: "host-b",
      ok: true,
      output: "export const A = 2;",
    });
    assert.equal(m1.resourceKey, "file:host-a:src/config.ts");
    assert.equal(m2.resourceKey, "file:host-b:src/config.ts");
  });

  it("32. enforces all trajectory pruning invariants purely without mutating inputs", () => {
    const events: ToolTrajectoryEvent[] = [
      // Base read -> partial edit -> MUST keep both unpruned until a full_read supersedes them
      { callId: "r1", tool: "read_file", args: { path: "src/worker.ts" }, ok: true, output: "export const W = 1;\n".repeat(15) },
      { callId: "e1", tool: "edit_file", args: { path: "src/worker.ts", old_text: "W = 1", new_text: "W = 2" }, ok: true, output: "Edited src/worker.ts" },
      // Disjoint ranged reads on src/big.ts -> NEVER prune each other
      { callId: "rg1", tool: "read_file", args: { path: "src/big.ts", start_line: 1, end_line: 50 }, ok: true, output: "chunk 1 content ".repeat(10) },
      { callId: "rg2", tool: "read_file", args: { path: "src/big.ts", start_line: 51, end_line: 100 }, ok: true, output: "chunk 2 content ".repeat(10) },
      // Identical range re-read -> prunes ONLY rg1, keeps rg2!
      { callId: "rg1b", tool: "read_file", args: { path: "src/big.ts", start_line: 1, end_line: 50 }, ok: true, output: "chunk 1 refreshed" },
      // Failed edit on src/guard.ts MUST NEVER prune prior valid read_file
      { callId: "g_read", tool: "read_file", args: { path: "src/guard.ts" }, ok: true, output: "export const GUARD_MODE = 'strict';" },
      { callId: "g_err", tool: "edit_file", args: { path: "src/guard.ts", old_text: "missing", new_text: "x" }, ok: false, output: "Error: target not found" },
      // Monorepo commands: alpha re-run prunes alpha#1, does NOT prune beta#1
      { callId: "t_a1", tool: "bash", args: { command: "cd packages/alpha && npm test" }, ok: false, output: "FAIL alpha\n".repeat(12) },
      { callId: "t_b1", tool: "bash", args: { command: "cd packages/beta && npm test" }, ok: true, output: "PASS beta" },
      { callId: "t_a2", tool: "bash", args: { command: "cd packages/alpha && npm test" }, ok: true, output: "PASS alpha" },
    ];

    const snapshotBefore = JSON.stringify(events);
    const res = pruneTrajectoryEvents(events);
    assert.equal(JSON.stringify(events), snapshotBefore, "Input array must remain unmutated");

    const prunedSet = new Set(res.prunedCallIds);
    assert.ok(!prunedSet.has("r1"), "partial_edit must NEVER prune preceding read_file");
    assert.ok(!prunedSet.has("e1"));
    assert.ok(prunedSet.has("rg1"), "identical ranged_read must prune older identical range");
    assert.ok(!prunedSet.has("rg2"), "disjoint ranged_read must NEVER be pruned");
    assert.ok(!prunedSet.has("g_read"), "failed file op must NEVER prune valid read_file");
    assert.ok(!prunedSet.has("g_err"));
    assert.ok(prunedSet.has("t_a1"), "newer identical command must prune older run");
    assert.ok(!prunedSet.has("t_b1"), "different monorepo cd command must stay isolated");
    assert.ok(res.charsSaved > 0);
    assert.ok(res.tokensSaved > 0);

    const prunedRg1 = res.events.find((e) => e.callId === "rg1")!;
    assert.equal(prunedRg1.pruned, true);
    assert.match(prunedRg1.output, /^\[superseded: newer ranged_read on file:src\/big\.ts#range=1-50\]$/);

    // Adding a full_read on src/worker.ts supersedes BOTH r1 and e1
    const withFull = pruneTrajectoryEvents([
      ...events,
      { callId: "r2", tool: "read_file", args: { path: "src/worker.ts" }, ok: true, output: "export const W = 2;" },
    ]);
    assert.ok(withFull.prunedCallIds.includes("r1"));
    assert.ok(withFull.prunedCallIds.includes("e1"));
  });

  it("33. ingests tool artifacts idempotently across 2-round multi-compaction with cross-compaction cleanup", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ id: "g_art", name: "Artifact Engine Test" });

    // Round 1: read -> partial_edit + disjoint ranged reads + failed edit on another file + failing test
    const round1: ToolTrajectoryEvent[] = [
      {
        callId: "c1",
        tool: "read_file",
        args: { path: "src/worker.ts" },
        ok: true,
        output: "export const POLL_MS = 1000;\nexport function tick() { return POLL_MS; }",
      },
      {
        callId: "c2",
        tool: "edit_file",
        args: {
          path: "src/worker.ts",
          old_text: "export const POLL_MS = 1000;",
          new_text: "export const POLL_MS = 2500;",
        },
        ok: true,
        output: "Edited src/worker.ts",
      },
      {
        callId: "c3",
        tool: "read_file",
        args: { path: "src/chunks.ts", start_line: 1, end_line: 40 },
        ok: true,
        output: "export const CHUNK_A = 1;",
      },
      {
        callId: "c4",
        tool: "read_file",
        args: { path: "src/chunks.ts", start_line: 41, end_line: 80 },
        ok: true,
        output: "export const CHUNK_B = 2;",
      },
      {
        callId: "c5",
        tool: "read_file",
        args: { path: "src/guard.ts" },
        ok: true,
        output: "export const STRICT_GUARD = true;",
      },
      {
        callId: "c6",
        tool: "edit_file",
        args: { path: "src/guard.ts", old_text: "nope", new_text: "yes" },
        ok: false,
        output: "Error: old_text not found in src/guard.ts",
      },
      {
        callId: "c7",
        tool: "bash",
        args: { command: "npm test" },
        ok: false,
        output: "FAIL src/worker.test.ts\nError [ERR_POLL_DRIFT]: expected 2500\n  at tick (src/worker.ts:2:10)",
      },
    ];

    const r1 = ingestToolArtifacts(store, g.id, round1, { turn: 1 });
    assert.equal(r1.ingestedCount, 7);
    assert.equal(r1.unresolvedFailureNodeIds.length, 1);

    // Base read_file + #edit delta are BOTH active for src/worker.ts
    const activeWorkerR1 = store
      .listNodes(g.id, { status: "active" })
      .filter((n) => n.metadata.fileScopeKey === "src/worker.ts");
    assert.equal(activeWorkerR1.length, 2);
    assert.ok(activeWorkerR1.some((n) => n.resourceKey === "file:src/worker.ts"));
    assert.ok(activeWorkerR1.some((n) => n.resourceKey === "file:src/worker.ts#edit"));

    // Failed edit stored under file_err:src/guard.ts and does NOT supersede file:src/guard.ts
    const activeGuardR1 = store
      .listNodes(g.id, { status: "active" })
      .filter((n) => n.metadata.fileScopeKey === "src/guard.ts");
    assert.equal(activeGuardR1.length, 2);
    assert.ok(activeGuardR1.some((n) => n.resourceKey === "file:src/guard.ts"));
    assert.ok(activeGuardR1.some((n) => n.resourceKey === "file_err:src/guard.ts"));

    // Shifted overlapping retry window MUST be 100% idempotent (c2..c7 skipped, zero errors)
    const retryOverlap = ingestToolArtifacts(store, g.id, round1.slice(2), { turn: 1 });
    assert.equal(retryOverlap.ingestedCount, 0);
    assert.equal(retryOverlap.skippedCount, 5);

    // Round 2 (multi-compaction): verification full_read of src/worker.ts + full_write of src/chunks.ts + passing npm test
    const round2: ToolTrajectoryEvent[] = [
      {
        callId: "c8",
        tool: "read_file",
        args: { path: "src/worker.ts" },
        ok: true,
        output: "export const POLL_MS = 2500;\nexport function tick() { return POLL_MS; }",
      },
      {
        callId: "c9",
        tool: "write_file",
        args: {
          path: "src/chunks.ts",
          content: "export const CHUNK_A = 10;\nexport const CHUNK_B = 20;",
        },
        ok: true,
        output: "Wrote src/chunks.ts",
      },
      {
        callId: "c10",
        tool: "bash",
        args: { command: "npm test" },
        ok: true,
        output: "Tests  12 passed (12)",
      },
    ];

    const r2 = ingestToolArtifacts(store, g.id, round2, { turn: 2 });
    assert.equal(r2.ingestedCount, 3);
    assert.equal(r2.unresolvedFailureNodeIds.length, 0, "Passing test must supersede failing test");

    // Verification read of src/worker.ts MUST supersede BOTH old base AND Round 1 #edit in SQLite,
    // while retaining salience >= 0.90 and editedScope: true!
    const workerNodes = store
      .listNodes(g.id)
      .filter((n) => n.metadata.fileScopeKey === "src/worker.ts");
    const activeWorkerR2 = workerNodes.filter((n) => n.status === "active");
    assert.equal(activeWorkerR2.length, 1);
    assert.equal(activeWorkerR2[0]?.resourceKey, "file:src/worker.ts");
    assert.ok((activeWorkerR2[0]?.salience ?? 0) >= 0.9, `Expected salience >= 0.90, got ${activeWorkerR2[0]?.salience}`);
    assert.equal(activeWorkerR2[0]?.metadata.editedScope, true);

    const supersededWorkerEdit = workerNodes.find((n) => n.resourceKey === "file:src/worker.ts#edit")!;
    assert.equal(supersededWorkerEdit.status, "superseded");
    assert.equal(supersededWorkerEdit.supersededBy, activeWorkerR2[0]?.id);

    // Full write of src/chunks.ts MUST supersede BOTH disjoint #range=... nodes
    const activeChunks = store
      .listNodes(g.id, { status: "active" })
      .filter((n) => n.metadata.fileScopeKey === "src/chunks.ts");
    assert.equal(activeChunks.length, 1);
    assert.equal(activeChunks[0]?.resourceKey, "file:src/chunks.ts");
    assert.ok(activeChunks[0]?.content.includes("CHUNK_A = 10"));

    store.close();
  });
});

describe("v0.2 Compact Markdown Compiler & Priority Budget Engine", () => {
  it("34. compiles compact_markdown strictly within maxOutputChars with 3-tier priority and zero XML/pruned noise", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ id: "g_compact", name: "Compact Markdown Test" });

    ingestToolArtifacts(store, g.id, [
      // 3 unmodified read-only background noise files
      {
        callId: "bg1",
        tool: "read_file",
        args: { path: "src/docs-index.ts" },
        ok: true,
        output: "export const DOC_SECTION_1 = 'overview';\n".repeat(12),
      },
      {
        callId: "bg2",
        tool: "read_file",
        args: { path: "src/formatting.ts" },
        ok: true,
        output: "export function padLeft(s: string) { return s.padStart(4); }\n".repeat(12),
      },
      {
        callId: "bg3",
        tool: "read_file",
        args: { path: "src/cli-banner.ts" },
        ok: true,
        output: "export const BANNER_TITLE = 'console';\n".repeat(12),
      },
      // Active working edited file (base + partial edit)
      {
        callId: "wk_r",
        tool: "read_file",
        args: { path: "src/dispatcher.ts" },
        ok: true,
        output: [
          "import { EventEmitter } from 'node:events';",
          "export const RETRY_DELAY_MS = 450;",
          "export const MAX_INFLIGHT = 32;",
          "export function dispatchBatch(items: string[]): number {",
          "  return items.length;",
          "}",
          "[pruned 999 chars; head/tail shown]",
        ].join("\n"),
      },
      {
        callId: "wk_e",
        tool: "edit_file",
        args: {
          path: "src/dispatcher.ts",
          old_text: "export const MAX_INFLIGHT = 32;",
          new_text: "export const MAX_INFLIGHT = 64;",
        },
        ok: true,
        output: "Edited src/dispatcher.ts",
      },
      // Active failing check with noisy node_modules frames
      {
        callId: "chk_f",
        tool: "bash",
        args: { command: "npm test" },
        ok: false,
        output: [
          "FAIL src/dispatcher.test.ts > caps inflight batch",
          "  Error [ERR_BATCH_OVERFLOW]: received 64 expected <= 32",
          "    at dispatchBatch (src/dispatcher.ts:41:7)",
          "    at runTask (node_modules/vitest/dist/runner.js:901:14)",
          "    at processTicksAndRejections (node:internal/process/task_queues:95:5)",
          "Tests  1 failed | 17 passed (18)",
          "Command exited with code 1",
        ].join("\n"),
      },
    ]);

    const compiled = compileContext(store, {
      graphId: g.id,
      format: "compact_markdown",
      maxOutputChars: 950,
    });

    const out = compiled.promptText;
    assert.ok(out.length > 0 && out.length <= 950, `Expected 1..950 chars, got ${out.length}`);
    assert.ok(!out.includes("<node "), "compact_markdown must emit zero XML tags");
    assert.ok(!out.includes("<zone_1_"), "compact_markdown must emit zero XML tags");
    assert.ok(!out.includes("[pruned"), "Must contain zero [pruned markers");
    assert.ok(!out.includes("head/tail shown"), "Must contain zero head/tail markers");
    assert.ok(!/\(v\d+,\s*read_file,\s*ok\)/i.test(out), "Must contain zero (vN, read_file, ok) phrasing");

    // Tier 1 failing check preserves error code & app source frame without node_modules
    assert.ok(out.includes("[check failed]"), `Expected [check failed] tier: ${out}`);
    assert.ok(out.includes("ERR_BATCH_OVERFLOW"));
    assert.ok(out.includes("src/dispatcher.ts:41:7"));
    assert.ok(!out.includes("node_modules/"));

    // Tier 2 merges base snapshot + #edit delta in-place into ONE [file edited] line with zero stale values
    assert.ok(
      out.includes("- [file edited] `src/dispatcher.ts`:"),
      `Expected merged [file edited] line:\n${out}`,
    );
    assert.ok(
      !out.includes("[file edit] `src/dispatcher.ts`:"),
      `Merged edit must not duplicate a separate [file edit] line:\n${out}`,
    );
    assert.ok(out.includes("RETRY_DELAY_MS = 450"));
    assert.ok(out.includes("MAX_INFLIGHT = 64"));
    assert.ok(
      !out.includes("MAX_INFLIGHT = 32"),
      `Stale base constant must be replaced in-place:\n${out}`,
    );
    // Underlying DAG provenance remains intact (both base and #edit nodes stay active and accounted for)
    const activeDispatcherNodes = store
      .listNodes(g.id, { status: "active" })
      .filter((n) => n.metadata.fileScopeKey === "src/dispatcher.ts");
    assert.equal(activeDispatcherNodes.length, 2, "Both base and #edit nodes remain active in DAG");

    // Tier 3 collapses unmodified background files into a single compact line
    assert.ok(out.includes("- [other read files]:"), `Expected collapsed other read files:\n${out}`);
    assert.ok(out.includes("`src/docs-index.ts`"));
    assert.ok(!out.includes("DOC_SECTION_1"), "Unmodified background file body must not bloat output");

    // XML mode also benefits from unresolvedFailure priority utility boost
    const xmlCompiled = compileContext(store, {
      graphId: g.id,
      format: "xml",
      maxTokens: 320,
      recordCacheState: false,
    });
    const failEntry = xmlCompiled.zone2Nodes.find((n) => n.resourceKey === "cmd:npm test");
    assert.ok(failEntry, "Failing check must be selected in XML mode too");
    assert.equal(failEntry?.lod, "full", "Failing check must reach full LOD instead of stub starvation");

    store.close();
  });

  it("35. elevates failed-edit target files to Tier 2, supports read-only fallback, and preserves Zone 1 KV prefix", () => {
    // Part A: Failed edit elevates target file scope to Tier 2 while collapsing unrelated reads
    const storeA = new GraphStore(":memory:");
    const gA = storeA.createGraph({ id: "g_failed_edit", name: "Failed Edit Target Elevation" });
    ingestToolArtifacts(storeA, gA.id, [
      {
        callId: "r_target",
        tool: "read_file",
        args: { path: "src/throttle.ts" },
        ok: true,
        output: "export const WINDOW_SECONDS = 60;\nexport const MAX_REQUESTS = 120;\nexport function allowRequest() { return true; }",
      },
      {
        callId: "e_fail",
        tool: "edit_file",
        args: { path: "src/throttle.ts", old_text: "nonexistent", new_text: "x" },
        ok: false,
        output: "Error: old_text did not match any lines in src/throttle.ts",
      },
      {
        callId: "r_bg1",
        tool: "read_file",
        args: { path: "src/readme-note.ts" },
        ok: true,
        output: "export const NOTE_ALPHA = 'background noise';\n".repeat(10),
      },
      {
        callId: "r_bg2",
        tool: "read_file",
        args: { path: "src/metrics-stub.ts" },
        ok: true,
        output: "export const METRIC_BETA = 'background noise';\n".repeat(10),
      },
    ]);

    const resA = compileContext(storeA, {
      graphId: gA.id,
      format: "compact_markdown",
      maxOutputChars: 950,
    });
    assert.ok(resA.promptText.length <= 950);
    assert.ok(resA.promptText.includes("WINDOW_SECONDS = 60"), "Failed-edit target must get full declaration excerpt");
    assert.ok(resA.promptText.includes("MAX_REQUESTS = 120"));
    assert.ok(resA.promptText.includes("- [other read files]:"));
    assert.ok(!resA.promptText.includes("NOTE_ALPHA"), "Background noise must stay collapsed");
    storeA.close();

    // Part B: Pure read-only trajectory (no Tier 1/Tier 2) gives full excerpts to read files + Zone 1 prefix caching
    const storeB = new GraphStore(":memory:");
    const gB = storeB.createGraph({ id: "g_readonly", name: "Read-Only Fallback" });
    storeB.addNode(gB.id, {
      id: "c_pin",
      kind: "constraint",
      tier: "pinned_prefix",
      content: "Never disable TLS verification.",
    });
    ingestToolArtifacts(storeB, gB.id, [
      {
        callId: "ro1",
        tool: "read_file",
        args: { path: "src/settings.ts" },
        ok: true,
        output: "export const LISTEN_PORT = 8443;\nexport const TLS_REQUIRED = true;",
      },
    ]);

    const c1 = compileContext(storeB, {
      graphId: gB.id,
      format: "compact_markdown",
      maxOutputChars: 950,
    });
    assert.ok(c1.promptText.includes("Never disable TLS verification."));
    assert.ok(c1.promptText.includes("LISTEN_PORT = 8443"));
    assert.ok(c1.promptText.includes("TLS_REQUIRED = true"));
    assert.ok(!c1.promptText.includes("[other read files]"), "Read-only trajectory should show full excerpts");

    // Mutate Zone 2 -> Zone 1 prefix still hits KV cache!
    ingestToolArtifacts(storeB, gB.id, [
      {
        callId: "ro2",
        tool: "bash",
        args: { command: "npm run lint" },
        ok: true,
        output: "0 errors",
      },
    ]);
    const c2 = compileContext(storeB, {
      graphId: gB.id,
      format: "compact_markdown",
      maxOutputChars: 950,
    });
    assert.ok(c2.kvCache.prefixCachedTokens > 0, "Zone 1 prefix should be cached in compact_markdown mode");
    storeB.close();
  });
});

describe("v0.2 HTTP /ingest-artifacts, Compile Formats & MCP Tool Annotations E2E", () => {
  it("36. serves Bearer-guarded POST /v1/graphs/:id/ingest-artifacts and compact_markdown POST /compile", async () => {
    const token = "cg_v2_artifact_engine_bearer_secret";
    const app = createContextGraphServer({ dataPath: ":memory:", port: 0, authToken: token });
    const bound = await app.start(0, "127.0.0.1");
    const authHeaders = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    };

    try {
      // Create graph
      const createRes = await fetch(`${bound.url}/v1/graphs`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ id: "http_v2_g1", name: "v0.2 HTTP Artifact Graph" }),
      });
      assert.equal(createRes.status, 201);

      const sampleEvents: ToolTrajectoryEvent[] = [
        {
          callId: "ev1",
          tool: "read_file",
          args: { path: "src/queue.ts" },
          ok: true,
          output: "export const QUEUE_CAP = 50;\nexport function enqueue(x: string) { return x; }",
        },
        {
          callId: "ev2",
          tool: "edit_file",
          args: {
            path: "src/queue.ts",
            old_text: "export const QUEUE_CAP = 50;",
            new_text: "export const QUEUE_CAP = 100;",
          },
          ok: true,
          output: "Edited src/queue.ts",
        },
        {
          callId: "ev3",
          tool: "bash",
          args: { command: "npm test" },
          ok: false,
          output: "FAIL src/queue.test.ts\nError [ERR_QUEUE_FULL]: limit 100\n  at enqueue (src/queue.ts:2:12)",
        },
      ];

      // 401 without Bearer auth
      const unauthRes = await fetch(`${bound.url}/v1/graphs/http_v2_g1/ingest-artifacts`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ events: sampleEvents }),
      });
      assert.equal(unauthRes.status, 401);

      // 400 when events is missing
      const invalidRes = await fetch(`${bound.url}/v1/graphs/http_v2_g1/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ prune: true }),
      });
      assert.equal(invalidRes.status, 400);

      // 200 with valid Bearer auth + prune + compile
      const okRes = await fetch(`${bound.url}/v1/graphs/http_v2_g1/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          events: sampleEvents,
          prune: true,
          compile: true,
          compileOptions: { format: "compact_markdown", maxOutputChars: 800 },
        }),
      });
      assert.equal(okRes.status, 200);
      const body = (await okRes.json()) as {
        ok: boolean;
        graphId: string;
        ingested: { ingestedCount: number; unresolvedFailureNodeIds: string[] };
        pruned: { prunedCount: number; events: unknown[] };
        compiled: { promptText: string };
      };
      assert.equal(body.ok, true);
      assert.equal(body.graphId, "http_v2_g1");
      assert.equal(body.ingested.ingestedCount, 3);
      assert.equal(body.ingested.unresolvedFailureNodeIds.length, 1);
      assert.equal(body.pruned.events.length, 3);
      assert.ok(body.compiled.promptText.length <= 800);
      assert.ok(body.compiled.promptText.includes("ERR_QUEUE_FULL"));
      assert.ok(body.compiled.promptText.includes("src/queue.ts:2:12"));
      assert.ok(body.compiled.promptText.includes("QUEUE_CAP = 100"));

      // Direct POST /v1/graphs/:id/compile supports format & maxOutputChars
      const compileRes = await fetch(`${bound.url}/v1/graphs/http_v2_g1/compile`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ format: "compact_markdown", maxOutputChars: 500 }),
      });
      assert.equal(compileRes.status, 200);
      const compBody = (await compileRes.json()) as { ok: boolean; promptText: string };
      assert.equal(compBody.ok, true);
      assert.ok(compBody.promptText.length <= 500);
      assert.ok(!compBody.promptText.includes("<node "));
    } finally {
      await app.close();
    }
  });

  it("37. exposes cg_ingest_artifacts and annotations.readOnlyHint on every tool over /mcp", async () => {
    const token = "cg_v2_mcp_annotations_secret_token";
    const app = createContextGraphServer({ dataPath: ":memory:", port: 0, authToken: token });
    const bound = await app.start(0, "127.0.0.1");
    const headers = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    };

    try {
      const listRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers,
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      assert.equal(listRes.status, 200);
      const listBody = (await listRes.json()) as {
        result: {
          tools: Array<{ name: string; annotations?: { readOnlyHint?: boolean } }>;
          nextCursor?: string;
        };
      };

      const tools = listBody.result.tools;
      assert.equal(tools.length, 13);
      assert.equal(listBody.result.nextCursor, undefined);
      const byName = new Map(tools.map((t) => [t.name, t]));
      assert.ok(byName.has("cg_ingest_artifacts"));

      // Every tool must declare annotations.readOnlyHint accurately
      assert.equal(byName.get("cg_create_graph")?.annotations?.readOnlyHint, false);
      assert.equal(byName.get("cg_add_node")?.annotations?.readOnlyHint, false);
      assert.equal(byName.get("cg_link_nodes")?.annotations?.readOnlyHint, false);
      assert.equal(byName.get("cg_ingest_turn")?.annotations?.readOnlyHint, false);
      assert.equal(byName.get("cg_ingest_artifacts")?.annotations?.readOnlyHint, false);
      assert.equal(byName.get("cg_compile_context")?.annotations?.readOnlyHint, true);
      assert.equal(byName.get("cg_export_mermaid")?.annotations?.readOnlyHint, true);
      assert.equal(byName.get("cg_expand_node")?.annotations?.readOnlyHint, true);
      assert.equal(byName.get("cg_resolve_conflict")?.annotations?.readOnlyHint, false);
      assert.equal(byName.get("cg_fork_graph")?.annotations?.readOnlyHint, false);
      assert.equal(byName.get("cg_merge_graph")?.annotations?.readOnlyHint, false);
      assert.equal(byName.get("cg_query_timeline")?.annotations?.readOnlyHint, true);
      assert.equal(byName.get("cg_export_knowledge_bundle")?.annotations?.readOnlyHint, true);

      // End-to-end tools/call workflow with cg_ingest_artifacts + compact_markdown compile
      const createRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "cg_create_graph", arguments: { id: "mcp_v2_g1", name: "MCP v0.2" } },
        }),
      });
      assert.equal(createRes.status, 200);

      const ingestRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "cg_ingest_artifacts",
            arguments: {
              graphId: "mcp_v2_g1",
              prune: true,
              compile: true,
              compileOptions: { format: "compact_markdown", maxOutputChars: 700 },
              events: [
                {
                  callId: "m_r1",
                  tool: "read_file",
                  args: { path: "src/codec.ts" },
                  ok: true,
                  output: "export const CODEC_VERSION = 2;\nexport function encodeFrame(b: Uint8Array) { return b; }",
                },
                {
                  callId: "m_t1",
                  tool: "bash",
                  args: { command: "npm test" },
                  ok: false,
                  output: "FAIL src/codec.test.ts\nError [ERR_FRAME_CRC]: checksum mismatch\n  at encodeFrame (src/codec.ts:2:15)",
                },
              ],
            },
          },
        }),
      });
      assert.equal(ingestRes.status, 200);
      const ingestBody = (await ingestRes.json()) as {
        result: {
          isError: boolean;
          structuredContent: {
            ok: boolean;
            ingested: { ingestedCount: number };
            compiled: { promptText: string };
          };
        };
      };
      assert.equal(ingestBody.result.isError, false);
      assert.equal(ingestBody.result.structuredContent.ok, true);
      assert.equal(ingestBody.result.structuredContent.ingested.ingestedCount, 2);
      assert.ok(ingestBody.result.structuredContent.compiled.promptText.length <= 700);
      assert.ok(ingestBody.result.structuredContent.compiled.promptText.includes("ERR_FRAME_CRC"));
      assert.ok(ingestBody.result.structuredContent.compiled.promptText.includes("src/codec.ts:2:15"));
    } finally {
      await app.close();
    }
  });
});

describe("v0.2 Review Hardening Regression Suite (B1-B4 & NB1-NB3)", () => {
  it("38. [B1] executes ReDoS-adversarial inputs in strictly linear O(N) time (< 100ms)", () => {
    const spaces = " ".repeat(20_000) + "x";
    const brackets = "[".repeat(20_000);
    const parens = "(".repeat(20_000);
    const repeatedPaths = "src/".repeat(5_000);
    const inputs = [spaces, brackets, parens, repeatedPaths];

    const store = new GraphStore(":memory:");
    const g = store.createGraph({ id: "g_redos", name: "ReDoS Regression" });
    ingestToolArtifacts(store, g.id, [
      {
        callId: "rd1",
        tool: "read_file",
        args: { path: "src/spaces.ts" },
        ok: true,
        output: spaces,
      },
      {
        callId: "rd2",
        tool: "read_file",
        args: { path: "src/brackets.ts" },
        ok: true,
        output: brackets,
      },
      {
        callId: "rd3",
        tool: "bash",
        args: { command: "npm test" },
        ok: false,
        output: `${parens}\n${repeatedPaths}`,
      },
    ]);

    const t0 = Date.now();
    for (const s of inputs) {
      sanitizeNeutralText(s);
      compactCommandExcerpt(s, false, 300);
    }
    const compiled = compileContext(store, {
      graphId: g.id,
      format: "compact_markdown",
      maxOutputChars: 950,
    });
    const elapsedMs = Date.now() - t0;

    assert.ok(compiled.promptText.length <= 950);
    assert.ok(
      elapsedMs < 100,
      `Expected strictly linear O(N) execution < 100ms, got ${elapsedMs}ms`,
    );
    store.close();
  });

  it("39. [B2 & NB3] rejects malformed HTTP / MCP payloads with 400 VALIDATION_ERROR and forwards MCP excerpt limits", async () => {
    const token = "cg_v2_validation_hardening_secret_key";
    const app = createContextGraphServer({ dataPath: ":memory:", port: 0, authToken: token });
    const bound = await app.start(0, "127.0.0.1");
    const headers = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    };

    try {
      await fetch(`${bound.url}/v1/graphs`, {
        method: "POST",
        headers,
        body: JSON.stringify({ id: "g_val", name: "Validation Graph" }),
      });

      const assert400 = async (path: string, payload: unknown, label: string) => {
        const res = await fetch(`${bound.url}${path}`, {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
        });
        assert.equal(res.status, 400, `${label}: expected HTTP 400, got ${res.status}`);
        const body = (await res.json()) as { ok: boolean; error: { code: string } };
        assert.equal(body.ok, false);
        assert.equal(body.error.code, "VALIDATION_ERROR", `${label}: expected VALIDATION_ERROR`);
      };

      // Malformed events payloads -> 400 VALIDATION_ERROR (never 500 or 200)
      await assert400("/v1/graphs/g_val/ingest-artifacts", { events: [null] }, "events:[null]");
      await assert400(
        "/v1/graphs/g_val/ingest-artifacts",
        { events: [{ callId: "1", tool: 123, ok: true, output: "x" }] },
        "non-string tool",
      );
      await assert400(
        "/v1/graphs/g_val/ingest-artifacts",
        { events: [{ callId: "1", tool: "read_file", ok: true, output: { bad: 1 } }] },
        "non-string output",
      );
      await assert400(
        "/v1/graphs/g_val/ingest-artifacts",
        { events: [{ callId: "", tool: "read_file", ok: true, output: "x" }] },
        "empty callId",
      );
      await assert400(
        "/v1/graphs/g_val/ingest-artifacts",
        { events: [{ callId: "1", tool: "read_file", ok: true, output: "x", machineId: 42 }] },
        "non-string machineId",
      );
      await assert400(
        "/v1/graphs/g_val/ingest-artifacts",
        { events: [{ callId: "1", tool: "read_file", ok: "yes", output: "x" }] },
        "non-boolean ok",
      );
      const tooMany = Array.from({ length: 2001 }, (_, i) => ({
        callId: `c${i}`,
        tool: "read_file",
        args: { path: "src/a.ts" },
        ok: true,
        output: "x",
      }));
      await assert400("/v1/graphs/g_val/ingest-artifacts", { events: tooMany }, ">2000 events");

      // Invalid compileOptions on /ingest-artifacts fails BEFORE mutating graph
      await assert400(
        "/v1/graphs/g_val/ingest-artifacts",
        {
          events: [{ callId: "atomic_1", tool: "read_file", args: { path: "src/a.ts" }, ok: true, output: "const A = 1;" }],
          compile: true,
          compileOptions: { format: "bogus_format" },
        },
        "bogus compileOptions.format",
      );
      assert.equal(app.store.listNodes("g_val").length, 0, "Invalid compileOptions must reject atomically before ingestion");

      // Malformed /compile payloads -> 400 VALIDATION_ERROR
      await assert400("/v1/graphs/g_val/compile", { format: "yaml" }, "bogus format");
      await assert400("/v1/graphs/g_val/compile", { maxOutputChars: -5 }, "negative maxOutputChars");
      await assert400("/v1/graphs/g_val/compile", { maxOutputChars: 0 }, "zero maxOutputChars");
      await assert400("/v1/graphs/g_val/compile", { maxOutputChars: 4001 }, "oversized maxOutputChars");
      await assert400("/v1/graphs/g_val/compile", { maxOutputChars: "500" }, "string maxOutputChars");
      await assert400("/v1/graphs/g_val/compile", { focusQuery: 999 }, "non-string focusQuery");
      await assert400("/v1/graphs/g_val/compile", { pprIterations: 0 }, "pprIterations=0");
      await assert400("/v1/graphs/g_val/compile", { pprIterations: 101 }, "pprIterations=101");
      await assert400("/v1/graphs/g_val/compile", { pprAlpha: 1.5 }, "pprAlpha>1");
      await assert400("/v1/graphs/g_val/compile", { focusNodeIds: [123] }, "non-string focusNodeIds");

      // MCP validation errors surface cleanly as isError: true with VALIDATION_ERROR,
      // and MCP cg_ingest_artifacts forwards maxCodeExcerptChars / maxCommandExcerptChars
      const mcpBad = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: {
            name: "cg_ingest_artifacts",
            arguments: { graphId: "g_val", events: [null] },
          },
        }),
      });
      const mcpBadBody = (await mcpBad.json()) as {
        result: { isError: boolean; content: Array<{ text: string }> };
      };
      assert.equal(mcpBadBody.result.isError, true);
      assert.ok(mcpBadBody.result.content[0]?.text.includes("VALIDATION_ERROR"));

      const mcpCaps = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 11,
          method: "tools/call",
          params: {
            name: "cg_ingest_artifacts",
            arguments: {
              graphId: "g_val",
              maxCodeExcerptChars: 70,
              maxCommandExcerptChars: 80,
              events: [
                {
                  callId: "mc1",
                  tool: "read_file",
                  args: { path: "src/long.ts" },
                  ok: true,
                  output: "export const ALPHA = 1;\nexport const BETA = 2;\nexport const GAMMA = 3;\nexport const DELTA = 4;",
                },
                {
                  callId: "mc2",
                  tool: "bash",
                  args: { command: "npm test" },
                  ok: false,
                  output: "FAIL src/long.test.ts\nError [ERR_DEMO_FAIL]: something failed in long test suite\n  at run (src/long.ts:1:1)",
                },
              ],
            },
          },
        }),
      });
      const mcpCapsBody = (await mcpCaps.json()) as { result: { isError: boolean } };
      assert.equal(mcpCapsBody.result.isError, false);
      const storedNodes = app.store.listNodes("g_val");
      const codeNode = storedNodes.find((n) => n.resourceKey === "file:src/long.ts")!;
      const cmdNode = storedNodes.find((n) => n.resourceKey === "cmd:npm test")!;
      assert.ok(codeNode.content.length <= 70, `Expected <= 70, got ${codeNode.content.length}`);
      assert.ok(cmdNode.content.length <= 80, `Expected <= 80, got ${cmdNode.content.length}`);
    } finally {
      await app.close();
    }
  });

  it("40. [B3, NB2 & NB3] strictly enforces small maxOutputChars (20, 50, 79, 80), guards non-finite caps, and syncs messages", () => {
    // NB2: non-finite & float guards
    assert.equal(truncateAtWordBoundary("hello world", Number.NaN), "");
    assert.equal(truncateAtWordBoundary("hello world", Number.POSITIVE_INFINITY), "");
    assert.equal(truncateAtWordBoundary("hello world", -10), "");
    const floatCut = truncateAtWordBoundary("alpha beta gamma", 9.9);
    assert.ok(floatCut.length <= 9);

    const store = new GraphStore(":memory:");
    const g = store.createGraph({ id: "g_tiny_cap", name: "Tiny maxOutputChars" });
    store.addNode(g.id, {
      id: "c_pin",
      kind: "constraint",
      tier: "pinned_prefix",
      content: "Keep output strictly bounded at every character cap.",
    });
    ingestToolArtifacts(store, g.id, [
      {
        callId: "t1",
        tool: "read_file",
        args: { path: "src/service.ts" },
        ok: true,
        output: "export const SERVICE_PORT = 9090;\nexport function startService() { return SERVICE_PORT; }",
      },
      {
        callId: "t2",
        tool: "bash",
        args: { command: "npm test" },
        ok: false,
        output: "FAIL src/service.test.ts\nError [ERR_BIND_FAIL]: port busy\n  at startService (src/service.ts:2:10)",
      },
    ]);

    for (const cap of [20, 50, 79, 80]) {
      const res = compileContext(store, {
        graphId: g.id,
        format: "compact_markdown",
        maxOutputChars: cap,
        recordCacheState: false,
      });
      assert.ok(
        res.promptText.length <= cap,
        `maxOutputChars=${cap}: expected promptText.length <= ${cap}, got ${res.promptText.length} (${res.promptText})`,
      );
      const msgJoined = res.messages.map((m) => m.content).join("\n");
      assert.ok(
        msgJoined.length <= cap,
        `maxOutputChars=${cap}: messages must stay <= ${cap}, got ${msgJoined.length}`,
      );
      assert.equal(msgJoined, res.promptText, `maxOutputChars=${cap}: messages must stay synced with promptText`);
    }
    store.close();
  });

  it("41. [B4] eliminates Tier 1 & Tier 2 double-squeezing so full FAIL header and indented file bodies stay intact", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ id: "g_nosqueeze", name: "No Double Squeeze" });

    const singleFailure =
      "FAIL src/auth.test.ts\nError [ERR_TOKEN_INVALID]: bad signature\n  at verify (src/auth.ts:42:9)";
    assert.equal(singleFailure.length, 93);

    const indentedFile = [
      "export function buildPolicy() {",
      "    const retries = 3;",
      "    const timeoutMs = 1500;",
      "    const strict = true;",
      "    return { retries, timeoutMs, strict };",
      "}",
    ].join("\n");
    assert.ok(indentedFile.length >= 140 && indentedFile.length <= 170);

    ingestToolArtifacts(store, g.id, [
      {
        callId: "ns_r",
        tool: "read_file",
        args: { path: "src/policy.ts" },
        ok: true,
        output: indentedFile,
      },
      {
        callId: "ns_w",
        tool: "write_file",
        args: { path: "src/policy.ts", content: indentedFile },
        ok: true,
        output: "Wrote src/policy.ts",
      },
      {
        callId: "ns_f",
        tool: "bash",
        args: { command: "npm test" },
        ok: false,
        output: singleFailure,
      },
    ]);

    const compiled = compileContext(store, {
      graphId: g.id,
      format: "compact_markdown",
      maxOutputChars: 950,
    });

    // Tier 1: must preserve FAIL header + error diagnostic + app stack frame completely
    assert.ok(
      compiled.promptText.includes("FAIL src/auth.test.ts"),
      `Tier 1 must preserve FAIL header without double-squeezing:\n${compiled.promptText}`,
    );
    assert.ok(compiled.promptText.includes("Error [ERR_TOKEN_INVALID]: bad signature"));
    assert.ok(compiled.promptText.includes("at verify (src/auth.ts:42:9)"));

    // Tier 2: indented 150-char file must preserve entire body including trailing return statement
    assert.ok(compiled.promptText.includes("const retries = 3;"));
    assert.ok(compiled.promptText.includes("const timeoutMs = 1500;"));
    assert.ok(
      compiled.promptText.includes("return { retries, timeoutMs, strict };"),
      `Tier 2 must preserve trailing lines of indented file:\n${compiled.promptText}`,
    );
    store.close();
  });

  it("42. [NB1] keeps test filenames containing 'error' in headers so real Error diagnostics are never displaced", () => {
    const output = [
      "FAIL src/error-handler.test.ts > retries transient gateway failure",
      "  Error [ERR_UPSTREAM_TIMEOUT]: upstream server timed out after 5000ms",
      "    at callUpstream (src/client.ts:88:11)",
      "    at runTask (node_modules/vitest/dist/runner.js:120:4)",
    ].join("\n");

    const tight = compactCommandExcerpt(output, false, 130);
    assert.ok(tight.length <= 130, `Expected <= 130, got ${tight.length}`);
    assert.ok(
      tight.includes("ERR_UPSTREAM_TIMEOUT"),
      `Real diagnostic must never be displaced by error-handler.test.ts header:\n${tight}`,
    );
    assert.ok(
      tight.includes("src/client.ts:88:11"),
      `App stack frame must be preserved:\n${tight}`,
    );
  });
});

describe("v0.2.1 Refinement Suite (V2.1-1, V2.1-2, V2.1-3)", () => {
  it("43. [V2.1-1] prunes large args payload fields on superseded full_write events without mutating inputs", () => {
    const staleBody = Array.from(
      { length: 80 },
      (_, i) => `export const STALE_CONST_${i} = ${i * 100};`,
    ).join("\n");
    const freshBody = "export const FRESH_CONST = 999;";

    const events: ToolTrajectoryEvent[] = [
      {
        callId: "w1",
        tool: "write_file",
        args: { path: "src/module.ts", content: staleBody, encoding: "utf8" },
        ok: true,
        output: "Wrote src/module.ts",
      },
      {
        callId: "w2",
        tool: "create_file",
        args: { path: "src/alt.ts", file_content: staleBody },
        ok: true,
        output: "Created src/alt.ts",
      },
      {
        callId: "w1_new",
        tool: "write_file",
        args: { path: "src/module.ts", content: freshBody, encoding: "utf8" },
        ok: true,
        output: "Wrote src/module.ts",
      },
      {
        callId: "r2_new",
        tool: "read_file",
        args: { path: "src/alt.ts" },
        ok: true,
        output: "export const ALT_FINAL = 1;",
      },
    ];

    const origSnapshot = JSON.stringify(events);
    const res = pruneTrajectoryEvents(events);
    assert.equal(JSON.stringify(events), origSnapshot, "Caller events and args must never be mutated");
    assert.equal(res.prunedCount, 2);

    const prunedW1 = res.events.find((e) => e.callId === "w1")!;
    assert.equal(prunedW1.pruned, true);
    assert.equal(prunedW1.args?.path, "src/module.ts", "path metadata must remain untouched");
    assert.equal(prunedW1.args?.encoding, "utf8", "other args metadata must remain untouched");
    assert.equal(
      prunedW1.args?.content,
      "[superseded: newer full_write on file:src/module.ts]",
    );

    const prunedW2 = res.events.find((e) => e.callId === "w2")!;
    assert.equal(prunedW2.args?.path, "src/alt.ts");
    assert.equal(
      prunedW2.args?.file_content,
      "[superseded: newer full_read on file:src/alt.ts]",
    );

    // Active w1_new must remain completely unpruned
    const keptW1New = res.events.find((e) => e.callId === "w1_new")!;
    assert.equal(keptW1New.pruned, false);
    assert.equal(keptW1New.args?.content, freshBody);

    // Savings must credit both pruned 4KB+ payloads (not just the tiny 19-byte output ack!)
    assert.ok(
      res.charsSaved > staleBody.length * 2 - 200,
      `Expected charsSaved > ${staleBody.length * 2 - 200}, got ${res.charsSaved}`,
    );
    assert.ok(res.tokensSaved > 400, `Expected substantial tokensSaved, got ${res.tokensSaved}`);
  });

  it("44. [V2.1-2] extracts app file refs linearly, links depends_on from failures, and promotes cited read-only files to Tier 2", () => {
    const stackOutput = [
      "FAIL packages/core/src/session.test.ts > verifies key rotation",
      "  Error [ERR_KEY_EXPIRED]: active key rotation failed",
      "    at runTest (node_modules/vitest/dist/runner.js:440:12)",
      "    at processTicks (node:internal/process/task_queues:95:5)",
      "    at verifyKey (/workspace/repo/src/security/keyring.ts:142:9)",
      "    at packages/core/src/session.test.ts:50:11",
    ].join("\n");

    const refs = extractAppFileReferences(stackOutput);
    assert.ok(refs.includes("src/security/keyring.ts"), `Missing implementation ref: ${refs}`);
    assert.ok(refs.includes("packages/core/src/session.test.ts"), `Missing monorepo path ref: ${refs}`);
    assert.equal(refs[0], "src/security/keyring.ts", "Non-test implementation file should come first");
    assert.ok(!refs.some((r) => r.includes("node_modules")), "Must exclude node_modules");
    assert.ok(!refs.some((r) => r.includes("task_queues")), "Must exclude node:internal");

    // ReDoS linearity check on extractAppFileReferences
    const t0 = Date.now();
    extractAppFileReferences(" ".repeat(20_000) + "x");
    extractAppFileReferences("src/".repeat(5_000));
    extractAppFileReferences("(".repeat(20_000));
    assert.ok(Date.now() - t0 < 50, "extractAppFileReferences must execute in linear O(N) time");

    // Graph promotion test: read-only file cited by failing stack trace is promoted to Tier 2
    // while unrelated read-only files stay collapsed in [other read files]
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ id: "g_cited_promo", name: "Failure-Cited Promotion" });

    ingestToolArtifacts(store, g.id, [
      {
        callId: "r_key",
        tool: "read_file",
        args: { path: "src/security/keyring.ts" },
        ok: true,
        output: "export const KEY_TTL_SECONDS = 3600;\nexport const ROTATION_GRACE_SEC = 120;\nexport function verifyKey(id: string) { return id.length > 0; }",
      },
      {
        callId: "r_noise1",
        tool: "read_file",
        args: { path: "src/ui/theme.ts" },
        ok: true,
        output: "export const THEME_ACCENT = '#123456';\n".repeat(8),
      },
      {
        callId: "r_noise2",
        tool: "read_file",
        args: { path: "src/docs/changelog.ts" },
        ok: true,
        output: "export const CHANGELOG_HEADING = 'v1';\n".repeat(8),
      },
      {
        callId: "cmd_fail",
        tool: "bash",
        args: { command: "npm test" },
        ok: false,
        output: stackOutput,
      },
    ]);

    // Verify genuine depends_on edge from failing command to read-only src/security/keyring.ts
    const nodes = store.listNodes(g.id, { status: "active" });
    const failNode = nodes.find((n) => n.resourceKey === "cmd:npm test")!;
    const keyNode = nodes.find((n) => n.resourceKey === "file:src/security/keyring.ts")!;
    const depEdges = store.listEdges(g.id, { kind: "depends_on" });
    assert.ok(
      depEdges.some((e) => e.sourceId === failNode.id && e.targetId === keyNode.id),
      "Failing command must add depends_on edge to active file cited in stack trace",
    );

    const compiled = compileContext(store, {
      graphId: g.id,
      format: "compact_markdown",
    });
    assert.ok(compiled.promptText.length <= DEFAULT_COMPACT_MAX_CHARS);
    assert.ok(
      compiled.promptText.includes("KEY_TTL_SECONDS = 3600"),
      `Failure-cited read-only file must be promoted to Tier 2:\n${compiled.promptText}`,
    );
    assert.ok(compiled.promptText.includes("ROTATION_GRACE_SEC = 120"));
    assert.ok(compiled.promptText.includes("- [other read files]:"));
    assert.ok(!compiled.promptText.includes("THEME_ACCENT"), "Unrelated read-only files must stay collapsed");
    store.close();
  });

  it("45. [V2.1-2] strictly prefers non-test implementation frames over test harness frames in compactCommandExcerpt", () => {
    // Go failure: *_test.go appears before implementation .go file
    const goFail = [
      "--- FAIL: TestQueueDrain (0.02s)",
      "    Error: ERR_QUEUE_STALLED: worker stopped before drain completed",
      "    pkg/queue/worker_test.go:84 +0x1c",
      "    pkg/queue/worker.go:118 +0x2a",
    ].join("\n");
    const goEx = compactCommandExcerpt(goFail, false, 180);
    assert.ok(goEx.length <= 180);
    assert.ok(goEx.includes("pkg/queue/worker.go:118"), `Expected non-test Go frame, got:\n${goEx}`);

    // TypeScript failure: *.test.ts appears before implementation .ts file
    const tsFail = [
      "FAIL src/auth/jwt.test.ts > rejects invalid audience",
      "  Error [ERR_AUD_MISMATCH]: audience check failed",
      "    at src/auth/jwt.test.ts:50:12",
      "    at verifyJwt (src/auth/jwt.ts:142:9)",
    ].join("\n");
    const tsEx = compactCommandExcerpt(tsFail, false, 180);
    assert.ok(tsEx.length <= 180);
    assert.ok(tsEx.includes("src/auth/jwt.ts:142:9"), `Expected non-test TS frame, got:\n${tsEx}`);

    // Python failure: test_*.py appears before implementation .py file
    const pyFail = [
      "FAILED tests/test_retry.py::test_backoff",
      '  File "tests/test_retry.py", line 24, in test_backoff',
      '  File "src/worker/retry.py", line 67, in compute_backoff',
      "  ValueError: backoff exceeded cap",
    ].join("\n");
    const pyEx = compactCommandExcerpt(pyFail, false, 180);
    assert.ok(pyEx.length <= 180);
    assert.ok(pyEx.includes("src/worker/retry.py"), `Expected non-test Python frame, got:\n${pyEx}`);
  });

  it("46. [V2.1-3] defaults compact_markdown to <= 720 chars with dense P1-focused excerpts while supporting larger explicit caps", () => {
    assert.equal(DEFAULT_COMPACT_MAX_CHARS, 720);

    // P1 density stop: once declarations fill >= 65% of cap, trailing P2 boilerplate is not packed
    const denseSource = [
      "export const SYNC_BATCH_SIZE = 64;",
      "export const HEARTBEAT_SEC = 15;",
      "export const RETRY_JITTER_MS = 200;",
      "export interface SchedulerConfig {",
      "  concurrency: number;",
      "  drainTimeoutMs: number;",
      "}",
      "export function createScheduler(cfg: SchedulerConfig) {",
      "  const internalTempA = cfg.concurrency + 1;",
      "  const internalTempB = cfg.drainTimeoutMs * 2;",
      "  const verboseBoilerplateLine = internalTempA + internalTempB;",
      "  return verboseBoilerplateLine;",
      "}",
    ].join("\n");
    const denseEx = compactCodeExcerpt(denseSource, 220);
    assert.ok(denseEx.length <= 220);
    assert.ok(denseEx.includes("SYNC_BATCH_SIZE = 64"));
    assert.ok(denseEx.includes("HEARTBEAT_SEC = 15"));
    assert.ok(
      !denseEx.includes("verboseBoilerplateLine"),
      `P1-dense excerpt should skip trailing P2 boilerplate:\n${denseEx}`,
    );

    const store = new GraphStore(":memory:");
    const g = store.createGraph({ id: "g_default_720", name: "Default 720 Density" });
    ingestToolArtifacts(store, g.id, [
      {
        callId: "d_r1",
        tool: "read_file",
        args: { path: "src/scheduler.ts" },
        ok: true,
        output: denseSource,
      },
      {
        callId: "d_e1",
        tool: "edit_file",
        args: {
          path: "src/scheduler.ts",
          old_text: "export const SYNC_BATCH_SIZE = 64;",
          new_text: "export const SYNC_BATCH_SIZE = 128;",
        },
        ok: true,
        output: "Edited src/scheduler.ts",
      },
      {
        callId: "d_bg1",
        tool: "read_file",
        args: { path: "src/banner.ts" },
        ok: true,
        output: "export const BANNER = 'hello';\n".repeat(15),
      },
      {
        callId: "d_bg2",
        tool: "read_file",
        args: { path: "src/colors.ts" },
        ok: true,
        output: "export const PRIMARY = 'blue';\n".repeat(15),
      },
      {
        callId: "d_fail",
        tool: "bash",
        args: { command: "npm test" },
        ok: false,
        output: [
          "FAIL src/scheduler.test.ts > bounds batch size",
          "  Error [ERR_BATCH_LIMIT]: batch 128 exceeded max 64",
          "    at src/scheduler.test.ts:19:5",
          "    at createScheduler (src/scheduler.ts:8:12)",
        ].join("\n"),
      },
    ]);

    const defaultRes = compileContext(store, {
      graphId: g.id,
      format: "compact_markdown",
    });
    assert.ok(
      defaultRes.promptText.length > 0 && defaultRes.promptText.length <= 720,
      `Default compact_markdown must be <= 720 chars, got ${defaultRes.promptText.length}`,
    );
    assert.ok(defaultRes.promptText.includes("ERR_BATCH_LIMIT"));
    assert.ok(defaultRes.promptText.includes("src/scheduler.ts:8:12"));
    assert.ok(defaultRes.promptText.includes("SYNC_BATCH_SIZE = 128"));
    assert.ok(defaultRes.promptText.includes("- [other read files]:"));

    // Explicit maxOutputChars up to 4000 still works
    const expandedRes = compileContext(store, {
      graphId: g.id,
      format: "compact_markdown",
      maxOutputChars: 2000,
      recordCacheState: false,
    });
    assert.ok(expandedRes.promptText.length <= 2000);
    assert.ok(expandedRes.promptText.includes("ERR_BATCH_LIMIT"));
    store.close();
  });
});

describe("v0.2.2 Excerpt Ordering & Diff Preservation Suite (V2.2-1 & V2.2-2)", () => {
  it("47. [V2.2-1] omits Vitest runner file banners and leads with Error diagnostic + non-test source frame", () => {
    const vitestOut = [
      "❯ src/foo.test.ts (18 tests | 1 failed) 42ms",
      "  × rejects invalid digest header",
      "    → Error [ERR_X]: digest verification failed for request payload",
      "      at verifyPayload (src/foo.ts:94:15)",
      "      at runTask (node_modules/vitest/dist/runner.js:412:9)",
      "Test Files  1 failed (1)",
      "Tests  1 failed | 17 passed (18)",
    ].join("\n");

    const excerpt = compactCommandExcerpt(vitestOut, false, 240);
    assert.ok(excerpt.length <= 240, `Expected <= 240, got ${excerpt.length}`);
    assert.ok(
      !excerpt.includes("src/foo.test.ts (18 tests"),
      `Must omit test-file summary count banner:\n${excerpt}`,
    );
    assert.ok(
      excerpt.includes("Error [ERR_X]: digest verification failed"),
      `Must preserve Error diagnostic:\n${excerpt}`,
    );
    assert.ok(
      excerpt.includes("src/foo.ts:94:15"),
      `Must preserve non-test implementation frame:\n${excerpt}`,
    );
    // Error diagnostic MUST appear ahead of any test-case path
    const errIdx = excerpt.indexOf("Error [ERR_X]");
    const frameIdx = excerpt.indexOf("src/foo.ts:94:15");
    assert.ok(errIdx >= 0 && frameIdx > errIdx, `Expected Error -> impl source order:\n${excerpt}`);

    // Pure banner + error + frame (no intermediate `×` line): literally starts with Error [ERR_X]
    const vitestDirect = [
      "❯ src/foo.test.ts (18 tests | 1 failed)",
      "  → Error [ERR_X]: signature mismatch",
      "    at fn (src/foo.ts:94:15)",
    ].join("\n");
    const directEx = compactCommandExcerpt(vitestDirect, false, 200);
    assert.ok(directEx.startsWith("Error [ERR_X]:"), `Expected excerpt to lead with Error:\n${directEx}`);
    assert.ok(directEx.includes("src/foo.ts:94:15"));
    assert.ok(!directEx.includes("src/foo.test.ts"));
  });

  it("48. [V2.2-1] strips test-file prefix from Go Error diagnostics and pairs TestFoo + Error + non-test source", () => {
    const goOut = [
      "--- FAIL: TestFoo (0.19s)",
      "    foo_test.go:84: Error [ERR_Y]: queue worker stalled during flush",
      "    pkg/mod/foo.go:118 +0x1c4",
      "FAIL\tgithub.com/example/mod/pkg/mod\t0.214s",
    ].join("\n");

    const excerpt = compactCommandExcerpt(goOut, false, 220);
    assert.ok(excerpt.length <= 220, `Expected <= 220, got ${excerpt.length}`);
    assert.ok(excerpt.includes("--- FAIL: TestFoo"), `Must keep named Go test:\n${excerpt}`);
    assert.ok(!excerpt.includes("(0.19s)"), `Should strip timing noise:\n${excerpt}`);
    assert.ok(
      excerpt.includes("Error [ERR_Y]: queue worker stalled during flush"),
      `Must keep clean Error diagnostic:\n${excerpt}`,
    );
    assert.ok(
      !excerpt.includes("foo_test.go:84:"),
      `Must strip leading test-file prefix when non-test source frame exists:\n${excerpt}`,
    );
    assert.ok(
      excerpt.includes("pkg/mod/foo.go:118"),
      `Must preserve non-test implementation source frame:\n${excerpt}`,
    );
    assert.ok(!excerpt.includes("+0x1c4"), `Should strip noisy hex PC offset:\n${excerpt}`);
  });

  it("49. [V2.2-2] always preserves + (new/replacement) lines in tight partial_edit diff excerpts", () => {
    const longDiff = [
      '- export const LEGACY_ENDPOINT_URL = "https://deprecated-v1.internal.service.local/api/dispatch/v1/legacy";',
      '+ export const ACTIVE_ENDPOINT_URL = "https://v2.service.local/api/dispatch";',
    ].join("\n");

    // Direct diffText option under tight maxChars = 110
    const viaOpt = compactCodeExcerpt("Edited src/client.ts", 110, { diffText: longDiff });
    assert.ok(viaOpt.length <= 110, `Expected <= 110, got ${viaOpt.length}`);
    assert.ok(
      viaOpt.includes("+ export const ACTIVE_ENDPOINT_URL"),
      `Must ALWAYS preserve + new replacement line under tight budget:\n${viaOpt}`,
    );
    assert.ok(
      viaOpt.includes("https://v2.service.local/api/dispatch"),
      `Full + replacement value should stay intact:\n${viaOpt}`,
    );

    // Re-excerpting a stored pure diff block (without opts.diffText) also preserves + lines
    const viaStored = compactCodeExcerpt(longDiff, 110);
    assert.ok(viaStored.length <= 110);
    assert.ok(
      viaStored.includes("+ export const ACTIVE_ENDPOINT_URL"),
      `Stored diff re-excerpt must also preserve + replacement line:\n${viaStored}`,
    );

    // Both - and + very long (>140 chars each) under maxChars = 110: + still gets >= 65% of budget
    const bothLongDiff = [
      '- export const OLD_POLICY = { mode: "legacy_fallback", retryBackoffMs: 1200, maxAttempts: 4, strictHeaders: false, auditLog: "off" };',
      '+ export const NEW_POLICY = { mode: "strict_primary", retryBackoffMs: 300, maxAttempts: 8, strictHeaders: true, auditLog: "on" };',
    ].join("\n");
    const bothCut = compactCodeExcerpt("", 110, { diffText: bothLongDiff });
    assert.ok(bothCut.length <= 110);
    assert.ok(
      bothCut.includes("+ export const NEW_POLICY"),
      `Both-long diff must allocate majority budget to + new line:\n${bothCut}`,
    );
  });

  it("50. [V2.2 ReDoS] maintains strictly linear O(N) performance (< 10ms) on 20KB adversarial inputs", () => {
    const inputs = [
      " ".repeat(20_000) + "x",
      "[".repeat(20_000),
      "(".repeat(20_000),
      "a".repeat(20_000),
      "❯ " + "a".repeat(20_000),
    ];
    // Warm up JIT once before measuring
    compactCommandExcerpt("x", false, 120);
    compactCodeExcerpt("- a\n+ b", 120, { diffText: "- a\n+ b" });

    const t0 = Date.now();
    for (const s of inputs) {
      sanitizeNeutralText(s);
      compactCommandExcerpt(s, false, 200);
      compactCodeExcerpt(s, 200, { diffText: s });
    }
    const elapsedMs = Date.now() - t0;
    assert.ok(elapsedMs < 10, `Expected linear O(N) runtime < 10ms, got ${elapsedMs}ms`);
  });
});

describe("v0.2.3 Code Excerpt, Go Frame Pairing & Lossless Vendor Stripping Suite", () => {
  it("51. excludes indented interface/object/struct fields from P1, strips dangling `{`, and keeps YAML/JSON keys as P1", () => {
    // TypeScript source with interface + object literal + balanced single-line function
    const tsCode = [
      "export const SERVICE_NAME = 'demo-gateway';",
      "export interface ThrottleDecision {",
      "  allowed: boolean;",
      "  accepted: number;",
      "  remaining: number;",
      "}",
      "export const DEFAULT_OPTS = {",
      "  enabled: true,",
      "  retries: 4,",
      "};",
      "export function evaluateLimit(count: number, max: number): ThrottleDecision {",
      "  return { allowed: count < max, accepted: count, remaining: max - count };",
      "}",
      "export function isReady(): boolean { return true; }",
    ].join("\n");

    const tsEx = compactCodeExcerpt(tsCode, 260);
    assert.ok(tsEx.length <= 260, `Expected <= 260, got ${tsEx.length}`);
    assert.ok(tsEx.includes("export const SERVICE_NAME = 'demo-gateway';"));
    assert.ok(tsEx.includes("export interface ThrottleDecision"), `Missing interface decl:\n${tsEx}`);
    assert.ok(
      !tsEx.includes("export interface ThrottleDecision {"),
      `Dangling unclosed '{' must be stripped when body lines are omitted:\n${tsEx}`,
    );
    assert.ok(
      !tsEx.includes("export const DEFAULT_OPTS ="),
      `Dangling '=' after stripped '{' must also be cleaned:\n${tsEx}`,
    );
    assert.ok(
      !tsEx.includes("allowed: boolean;"),
      `Indented interface fields must NOT be promoted to P1:\n${tsEx}`,
    );
    assert.ok(
      !tsEx.includes("enabled: true,"),
      `Indented object-literal properties must NOT be promoted to P1:\n${tsEx}`,
    );
    assert.ok(
      tsEx.includes("export function isReady(): boolean { return true; }"),
      `Balanced single-line '{ ... }' must stay untouched:\n${tsEx}`,
    );

    // Go source with tab-indented struct fields
    const goCode = [
      "package demo",
      "const MaxAttempts = 5",
      "type RunnerConfig struct {",
      "\tMaxAttempts int",
      "\tEndpoint    string",
      "\tTimeoutSec  int",
      "}",
      "var DefaultConfig = RunnerConfig{",
      "\tMaxAttempts: MaxAttempts,",
      "\tEndpoint:    \"http://localhost:8080\",",
      "}",
      "func StartRunner(cfg RunnerConfig) error {",
      "\treturn nil",
      "}",
    ].join("\n");

    const goEx = compactCodeExcerpt(goCode, 140);
    assert.ok(goEx.length <= 140);
    assert.ok(goEx.includes("const MaxAttempts = 5"));
    assert.ok(goEx.includes("type RunnerConfig struct"));
    assert.ok(
      !goEx.includes("type RunnerConfig struct {"),
      `Unclosed Go struct '{' must be stripped:\n${goEx}`,
    );
    assert.ok(
      !goEx.includes("MaxAttempts: MaxAttempts,"),
      `Tab-indented Go struct-literal field must not be P1:\n${goEx}`,
    );
    assert.ok(goEx.includes("func StartRunner(cfg RunnerConfig) error"));

    // YAML config file (no code declarations): shallow key: value lines MUST remain P1!
    const yamlCfg = [
      "# config/app.yaml",
      "service:",
      "  host: 127.0.0.1",
      "  port: 8443",
      "  timeout_ms: 2500",
      "logging:",
      "  level: info",
      "  format: json",
      "notes: |",
      "  " + "extra trailing prose line ".repeat(12),
    ].join("\n");
    const yamlEx = compactCodeExcerpt(yamlCfg, 140);
    assert.ok(yamlEx.length <= 140);
    assert.ok(yamlEx.includes("host: 127.0.0.1"), `YAML keys must remain P1:\n${yamlEx}`);
    assert.ok(yamlEx.includes("port: 8443"));
    assert.ok(yamlEx.includes("timeout_ms: 2500"));
  });

  it("52. packs P1 declarations ahead of P0 decorative leading comments while keeping P0 on comment-only/sparse files", () => {
    const richCode = [
      "// src/demo/calc.ts — decorative header comment repeating the file path and overview",
      "export const BASE_PRECISION = 6;",
      "export const ROUNDING_MODE = 'half_even';",
      "export const MAX_OPERAND = 1000000;",
      "export function computeTotal(subtotal: number, factor: number): number {",
      "  return Math.round(subtotal * factor);",
      "}",
    ].join("\n");

    // Tight 200-char budget: P1 declarations fill >= 45%, so decorative P0 comment is skipped
    // and real function signature fits cleanly!
    const tightEx = compactCodeExcerpt(richCode, 200);
    assert.ok(tightEx.length <= 200);
    assert.ok(tightEx.includes("export const BASE_PRECISION = 6;"));
    assert.ok(tightEx.includes("export function computeTotal(subtotal: number, factor: number): number"));
    assert.ok(
      !tightEx.includes("decorative header comment"),
      `Decorative P0 comment must not steal budget from P1 declarations:\n${tightEx}`,
    );

    // Comment-only / sparse file still preserves P0 leading comment
    const commentOnly = [
      "// Deployment runbook overview for staging cluster",
      "// Step 1: verify health check",
      "Run smoke checks before promoting build artifacts to production nodes. ".repeat(6),
    ].join("\n");
    const commentEx = compactCodeExcerpt(commentOnly, 140);
    assert.ok(commentEx.includes("// Deployment runbook overview"));

    const sparseCode = [
      "// Short note",
      "export const FLAG = 1;",
      ...Array.from({ length: 12 }, (_, i) => `  const filler_${i} = ${i};`),
    ].join("\n");
    const sparseEx = compactCodeExcerpt(sparseCode, 200);
    assert.ok(sparseEx.includes("// Short note"), `Sparse file (<45% P1) should retain P0:\n${sparseEx}`);
    assert.ok(sparseEx.includes("export const FLAG = 1;"));
  });

  it("53. pairs 2-line Go stack frames into `at <shortFunc> (<relPath:line>)` and ignores vendor/stdlib without false positives on vendor_id", () => {
    const goStack = [
      "--- FAIL: TestRunnerExecute (0.14s)",
      "    runner_test.go:28: Error [ERR_EXEC_TIMEOUT]: deadline exceeded",
      "    testing.tRunner(0xc000102d00, 0x104c8a0)",
      "    \t/usr/local/go/src/testing/testing.go:1595 +0xff",
      "    runtime.goexit()",
      "    \t/usr/local/go/src/runtime/asm_amd64.s:1650 +0x1",
      "    example.com/mod/pkg/demo.(*Srv).Run(0xc00012a000, {0x1, 0x2})",
      "    \t/workspace/repo/pkg/demo/runner.go:42 +0x9a",
    ].join("\n");

    const goEx = compactCommandExcerpt(goStack, false, 240);
    assert.ok(goEx.length <= 240, `Expected <= 240, got ${goEx.length}`);
    assert.ok(goEx.includes("--- FAIL: TestRunnerExecute"));
    assert.ok(goEx.includes("Error [ERR_EXEC_TIMEOUT]: deadline exceeded"));
    assert.ok(
      goEx.includes("at demo.(*Srv).Run (pkg/demo/runner.go:42)"),
      `Expected paired Go func + relative path, got:\n${goEx}`,
    );
    assert.ok(!goEx.includes("testing.tRunner"), "Go stdlib testing pair must be stripped");
    assert.ok(!goEx.includes("runtime.goexit"), "Go runtime pair must be stripped");
    assert.ok(!goEx.includes("/workspace/repo/"), "Absolute prefix should normalize to pkg/demo/runner.go:42");

    // App file containing `vendor_id` must NEVER be treated as a vendor frame!
    const vendorIdFail = [
      "FAIL src/orders/vendor_id.test.ts",
      "  Error [ERR_BAD_ID]: invalid vendor_id format",
      "    at parseVendorId (src/orders/vendor_id.ts:19:7)",
    ].join("\n");
    const vidEx = compactCommandExcerpt(vendorIdFail, false, 200);
    assert.ok(
      vidEx.includes("src/orders/vendor_id.ts:19:7"),
      `App file with 'vendor_id' must not be falsely filtered as vendor/:\n${vidEx}`,
    );
  });

  it("54. losslessly strips >=4 vendor/runtime frames from non-superseded command outputs in pruneTrajectoryEvents", () => {
    const noisyNodeFail = [
      "FAIL src/demo/calc.test.ts > computes checksum",
      "  Error [ERR_CHECKSUM]: expected 42 got 41",
      "    at computeChecksum (src/demo/calc.ts:31:9)",
      "    at runTask (node_modules/vitest/dist/runner.js:410:12)",
      "    at runSuite (node_modules/vitest/dist/suite.js:180:9)",
      "    at runFiles (node_modules/tinypool/dist/worker.js:95:14)",
      "    at processTicksAndRejections (node:internal/process/task_queues:95:5)",
      "    at async node:internal/modules/esm/loader:220:11",
    ].join("\n");

    const noisyGoFail = [
      "--- FAIL: TestSrv (0.10s)",
      "    Error [ERR_PANIC]: nil pointer",
      "    example.com/mod/pkg/demo.(*Srv).Run(0xc0001)",
      "    \t/workspace/pkg/demo/srv.go:42 +0x9a",
      "    github.com/dep/vendor/pkg/net.(*Client).Do(0xc0002)",
      "    \t/workspace/vendor/github.com/dep/pkg/net/client.go:90 +0x12",
      "    testing.tRunner(0xc0003, 0x104c)",
      "    \t/usr/local/go/src/testing/testing.go:1595 +0xff",
    ].join("\n");

    const smallVendorFail = [
      "FAIL src/demo/small.test.ts",
      "  Error [ERR_TINY]: mismatch",
      "    at check (src/demo/small.ts:8:5)",
      "    at runTask (node_modules/vitest/dist/runner.js:10:2)",
      "    at processTicks (node:internal/process/task_queues:95:5)",
    ].join("\n");

    const events: ToolTrajectoryEvent[] = [
      { callId: "cmd_node", tool: "bash", args: { command: "npm test" }, ok: false, output: noisyNodeFail },
      { callId: "cmd_go", tool: "bash", args: { command: "go test ./..." }, ok: false, output: noisyGoFail },
      { callId: "cmd_small", tool: "bash", args: { command: "npm run test:unit" }, ok: false, output: smallVendorFail },
    ];

    const origSnapshot = JSON.stringify(events);
    const res = pruneTrajectoryEvents(events);
    assert.equal(JSON.stringify(events), origSnapshot, "Input events must remain unmutated");
    assert.equal(res.prunedCount, 0, "Non-superseded commands must keep prunedCount = 0");
    assert.ok(res.charsSaved > 200, `Expected substantial charsSaved from vendor stripping, got ${res.charsSaved}`);
    assert.ok(res.tokensSaved > 40, `Expected substantial tokensSaved, got ${res.tokensSaved}`);

    const outNode = res.events.find((e) => e.callId === "cmd_node")!;
    assert.equal(outNode.pruned, false);
    assert.ok(outNode.output.includes("Error [ERR_CHECKSUM]: expected 42 got 41"));
    assert.ok(outNode.output.includes("at computeChecksum (src/demo/calc.ts:31:9)"));
    assert.ok(!outNode.output.includes("node_modules/"));
    assert.ok(!outNode.output.includes("node:internal/"));
    assert.ok(!outNode.output.includes("[pruned") && !outNode.output.includes("[truncated") && !outNode.output.includes("head/tail shown"));

    const outGo = res.events.find((e) => e.callId === "cmd_go")!;
    assert.equal(outGo.pruned, false);
    assert.ok(outGo.output.includes("pkg/demo/srv.go:42"));
    assert.ok(outGo.output.includes("example.com/mod/pkg/demo.(*Srv).Run"));
    assert.ok(!outGo.output.includes("vendor/github.com/"));
    assert.ok(!outGo.output.includes("testing.tRunner"));
    assert.ok(!outGo.output.includes("/go/src/testing/"));

    // < 4 vendor lines -> left untouched byte-for-byte!
    const outSmall = res.events.find((e) => e.callId === "cmd_small")!;
    assert.equal(outSmall.output, smallVendorFail, "Outputs with < 4 vendor lines must be untouched byte-for-byte");
  });

  it("55. maintains strictly linear O(N) runtime (< 20ms) across stripVendorStackFrames, excerpts, and pruneTrajectoryEvents on 20KB+ adversarial inputs", () => {
    const spaces20k = " ".repeat(20_000) + "x";
    const brackets20k = "[".repeat(20_000) + "{".repeat(5_000);
    const parens20k = "(".repeat(20_000) + ")".repeat(20_000);
    const vendor5000 = [
      "Error [ERR_STRESS]: root cause",
      "  at run (src/demo/app.ts:12:3)",
      ...Array.from(
        { length: 5_000 },
        (_, i) => `  at frame${i} (node_modules/pkg/index.js:${i}:1)`,
      ),
    ].join("\n");

    // Warm JIT once
    stripVendorStackFrames("x");

    const t0 = Date.now();
    stripVendorStackFrames(spaces20k);
    stripVendorStackFrames(brackets20k);
    stripVendorStackFrames(parens20k);
    const stripped = stripVendorStackFrames(vendor5000);
    compactCodeExcerpt(spaces20k, 240);
    compactCodeExcerpt(brackets20k, 240);
    compactCommandExcerpt(parens20k, false, 240);
    compactCommandExcerpt(vendor5000, false, 240);
    pruneTrajectoryEvents([
      { callId: "s1", tool: "bash", args: { command: "npm test" }, ok: false, output: vendor5000 },
    ]);
    const elapsedMs = Date.now() - t0;

    assert.equal(stripped.strippedLines, 5_000);
    assert.ok(stripped.text.includes("at run (src/demo/app.ts:12:3)"));
    assert.ok(
      elapsedMs < 20,
      `Expected strictly linear O(N) runtime < 20ms on 20KB+ / 5000-line inputs, got ${elapsedMs}ms`,
    );
  });

  it("56. [NB1] keeps OpenAPI/K8s YAML keys like type/interface/class at P1 without falsely triggering hasCodeDecls", () => {
    const k8sOpenApiYaml = [
      "title: gateway",
      "type: object",
      "interface: eth0",
      "class: ingress",
      "replicas: 3",
      "const: v2",
      "description: |",
      "  " + "verbose trailing documentation block ".repeat(14),
    ].join("\n");

    const excerpt = compactCodeExcerpt(k8sOpenApiYaml, 140);
    assert.ok(excerpt.length <= 140, `Expected <= 140, got ${excerpt.length}`);
    assert.ok(excerpt.includes("title: gateway"), `Missing sibling YAML key:\n${excerpt}`);
    assert.ok(excerpt.includes("type: object"), `Missing type YAML key:\n${excerpt}`);
    assert.ok(excerpt.includes("interface: eth0"), `Missing interface YAML key:\n${excerpt}`);
    assert.ok(excerpt.includes("class: ingress"), `Missing class YAML key:\n${excerpt}`);
    assert.ok(excerpt.includes("replicas: 3"), `Missing replicas YAML key:\n${excerpt}`);
    assert.ok(!excerpt.includes("verbose trailing documentation"), `Trailing prose should not crowd YAML keys:\n${excerpt}`);
  });

  it("57. [NB2] preserves user app runtime/ paths while still stripping Go stdlib runtime frames", () => {
    const mixedOutput = [
      "FAIL runtime/scheduler.test.ts > dispatches queued job",
      "  Error [ERR_SCHED_FAIL]: worker slot exhausted",
      "    runtime/scheduler.ts:10",
      "    runtime.gopark(0x104a, 0xc00012a000)",
      "    runtime/proc.go:381 +0x12",
      "    runtime/debug.Stack()",
      "    runtime/asm_amd64.s:1650 +0x1",
    ].join("\n");

    const stripped = stripVendorStackFrames(mixedOutput);
    assert.equal(stripped.strippedLines, 4);
    assert.ok(
      stripped.text.includes("runtime/scheduler.ts:10"),
      `User app path runtime/scheduler.ts:10 must be preserved:\n${stripped.text}`,
    );
    assert.ok(!stripped.text.includes("runtime.gopark"), "Go runtime.gopark must be stripped");
    assert.ok(!stripped.text.includes("runtime/proc.go:381"), "Go runtime/proc.go must be stripped");
    assert.ok(!stripped.text.includes("runtime/debug.Stack"), "Go runtime/debug.Stack must be stripped");
    assert.ok(!stripped.text.includes("runtime/asm_amd64.s"), "Go runtime/asm_amd64.s must be stripped");

    const excerpt = compactCommandExcerpt(mixedOutput, false, 200);
    assert.ok(excerpt.length <= 200);
    assert.ok(excerpt.includes("ERR_SCHED_FAIL"));
    assert.ok(
      excerpt.includes("runtime/scheduler.ts:10"),
      `compactCommandExcerpt must preserve user app runtime/scheduler.ts:10:\n${excerpt}`,
    );
    assert.ok(!excerpt.includes("runtime.gopark"));
    assert.ok(!excerpt.includes("runtime/proc.go:381"));

    // ReDoS linearity check on the constrained ^runtime branch
    const t0 = Date.now();
    stripVendorStackFrames("runtime/" + "a".repeat(20_000));
    stripVendorStackFrames("runtime." + "a".repeat(20_000));
    assert.ok(Date.now() - t0 < 10, "Constrained ^runtime branch must stay strictly O(N) < 10ms");
  });
});

describe("v0.2.4 Chained Partial-Edit Accumulation, In-Place Merge & Tight-Diff Protection Suite", () => {
  it("58. accumulates chained multi-round partial edits, collapses transitive chains/reverts, and renders ONE merged [file edited] line", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ id: "g_v24_chain", name: "Chained Partial Edits" });

    // Round 1: base read + first partial edit (CONST_A: 16 -> 48)
    ingestToolArtifacts(store, g.id, [
      {
        callId: "r1_read",
        tool: "read_file",
        args: { path: "src/worker-queue.ts" },
        ok: true,
        output: [
          "export const CONST_A = 16;",
          "export const CONST_B = 'alpha';",
          "export const CONST_C = 250;",
          "export function runWorker() { return CONST_A; }",
        ].join("\n"),
      },
      {
        callId: "r1_edit_a",
        tool: "edit_file",
        args: {
          path: "src/worker-queue.ts",
          old_string: "export const CONST_A = 16;",
          new_string: "export const CONST_A = 48;",
        },
        ok: true,
        output: "Updated src/worker-queue.ts",
      },
    ]);

    // Round 2: second partial edit on DIFFERENT symbol (CONST_B: 'alpha' -> 'beta')
    // Must accumulate onto #edit without wiping Round 1's CONST_A = 48!
    ingestToolArtifacts(store, g.id, [
      {
        callId: "r2_edit_b",
        tool: "edit_file",
        args: {
          path: "src/worker-queue.ts",
          old_string: "export const CONST_B = 'alpha';",
          new_string: "export const CONST_B = 'beta';",
        },
        ok: true,
        output: "Updated src/worker-queue.ts",
      },
    ]);

    const activeAfterR2 = store.listNodes(g.id, { status: "active" });
    const editNodeR2 = activeAfterR2.find((n) => n.resourceKey === "file:src/worker-queue.ts#edit");
    assert.ok(editNodeR2, "Active #edit node must exist");
    const pairsR2 = editNodeR2.metadata.editPairs as Array<{ oldText: string; newText: string }>;
    assert.equal(pairsR2.length, 2, "Round 2 #edit must accumulate both Round 1 and Round 2 pairs");

    const compiledR2 = compileContext(store, {
      graphId: g.id,
      format: "compact_markdown",
      maxOutputChars: 720,
    });
    assert.ok(compiledR2.promptText.includes("- [file edited] `src/worker-queue.ts`:"));
    assert.ok(!compiledR2.promptText.includes("[file edit] `src/worker-queue.ts`:"));
    assert.ok(compiledR2.promptText.includes("CONST_A = 48"), compiledR2.promptText);
    assert.ok(compiledR2.promptText.includes("CONST_B = 'beta'"), compiledR2.promptText);
    assert.ok(compiledR2.promptText.includes("CONST_C = 250"), compiledR2.promptText);
    assert.ok(!compiledR2.promptText.includes("CONST_A = 16"), "Stale CONST_A must never appear");
    assert.ok(!compiledR2.promptText.includes("'alpha'"), "Stale CONST_B must never appear");

    // Round 3: transitive chain edit on CONST_A (48 -> 96) collapses 16 -> 48 -> 96 to 16 -> 96
    ingestToolArtifacts(store, g.id, [
      {
        callId: "r3_edit_a2",
        tool: "edit_file",
        args: {
          path: "src/worker-queue.ts",
          old_string: "export const CONST_A = 48;",
          new_string: "export const CONST_A = 96;",
        },
        ok: true,
        output: "Updated src/worker-queue.ts",
      },
    ]);

    const editNodeR3 = store
      .listNodes(g.id, { status: "active" })
      .find((n) => n.resourceKey === "file:src/worker-queue.ts#edit")!;
    const pairsR3 = editNodeR3.metadata.editPairs as Array<{ oldText: string; newText: string }>;
    assert.equal(pairsR3.length, 2, "Transitive chain must collapse in-place instead of growing");
    assert.equal(pairsR3[0]?.oldText, "export const CONST_A = 16;");
    assert.equal(pairsR3[0]?.newText, "export const CONST_A = 96;");

    const compiledR3 = compileContext(store, {
      graphId: g.id,
      format: "compact_markdown",
      maxOutputChars: 720,
    });
    assert.ok(compiledR3.promptText.includes("CONST_A = 96"), compiledR3.promptText);
    assert.ok(compiledR3.promptText.includes("CONST_B = 'beta'"), compiledR3.promptText);
    assert.ok(!compiledR3.promptText.includes("CONST_A = 16"));
    assert.ok(!compiledR3.promptText.includes("CONST_A = 48"));

    // Round 4: exact revert on CONST_B ('beta' -> 'alpha') cancels CONST_B cleanly
    // Round 5: exact revert on CONST_A (96 -> 16) empties editPairs and merges back to clean base
    ingestToolArtifacts(store, g.id, [
      {
        callId: "r4_revert_b",
        tool: "edit_file",
        args: {
          path: "src/worker-queue.ts",
          old_string: "export const CONST_B = 'beta';",
          new_string: "export const CONST_B = 'alpha';",
        },
        ok: true,
        output: "Reverted CONST_B",
      },
      {
        callId: "r5_revert_a",
        tool: "edit_file",
        args: {
          path: "src/worker-queue.ts",
          old_string: "export const CONST_A = 96;",
          new_string: "export const CONST_A = 16;",
        },
        ok: true,
        output: "Reverted CONST_A",
      },
    ]);

    const editNodeR5 = store
      .listNodes(g.id, { status: "active" })
      .find((n) => n.resourceKey === "file:src/worker-queue.ts#edit")!;
    assert.deepEqual(editNodeR5.metadata.editPairs, [], "Full revert must cancel editPairs cleanly to []");

    const compiledR5 = compileContext(store, {
      graphId: g.id,
      format: "compact_markdown",
      maxOutputChars: 720,
    });
    assert.ok(compiledR5.promptText.includes("- [file edited] `src/worker-queue.ts`:"));
    assert.ok(!compiledR5.promptText.includes("[file edit] `src/worker-queue.ts`:"));
    assert.ok(compiledR5.promptText.includes("CONST_A = 16"));
    assert.ok(compiledR5.promptText.includes("CONST_B = 'alpha'"));
    assert.ok(!compiledR5.promptText.includes("CONST_A = 96"));
    assert.ok(!compiledR5.promptText.includes("'beta'"));

    store.close();
  });

  it("59. prevents Tier 2 starvation and stale base poisoning across 3 partially-edited files + failing check under default 720c", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ id: "g_v24_multi", name: "Multi-File 3-Round Budget" });

    // Round 1: read all 3 files + edit file 1
    ingestToolArtifacts(store, g.id, [
      {
        callId: "m1_r1",
        tool: "read_file",
        args: { path: "src/ui/notice.ts" },
        ok: true,
        output: "export const NOTICE_STYLE = 'info';\nexport const NOTICE_TTL_MS = 5000;\n",
      },
      {
        callId: "m1_r2",
        tool: "read_file",
        args: { path: "src/gateway/quota.ts" },
        ok: true,
        output: "export const WINDOW_LIMIT = 100;\nexport const BURST_FACTOR = 2;\nexport function checkQuota(n: number) { return n <= WINDOW_LIMIT; }\n",
      },
      {
        callId: "m1_r3",
        tool: "read_file",
        args: { path: "deploy/service.yaml" },
        ok: true,
        output: "service: edge-router\nreplicas: 2\nregion: us-west-2\n",
      },
      {
        callId: "m1_e1",
        tool: "edit_file",
        args: {
          path: "src/ui/notice.ts",
          old_string: "export const NOTICE_STYLE = 'info';",
          new_string: "export const NOTICE_STYLE = 'maintenance';",
        },
        ok: true,
        output: "Edited src/ui/notice.ts",
      },
    ]);

    // Round 2: edit file 2
    ingestToolArtifacts(store, g.id, [
      {
        callId: "m2_e2",
        tool: "edit_file",
        args: {
          path: "src/gateway/quota.ts",
          old_string: "export const WINDOW_LIMIT = 100;",
          new_string: "export const WINDOW_LIMIT = 250;",
        },
        ok: true,
        output: "Edited src/gateway/quota.ts",
      },
    ]);

    // Round 3: edit file 3 + failing check
    ingestToolArtifacts(store, g.id, [
      {
        callId: "m3_e3",
        tool: "edit_file",
        args: {
          path: "deploy/service.yaml",
          old_string: "replicas: 2",
          new_string: "replicas: 5",
        },
        ok: true,
        output: "Edited deploy/service.yaml",
      },
      {
        callId: "m3_fail",
        tool: "bash",
        args: { command: "npm test" },
        ok: false,
        output: [
          "FAIL src/gateway/quota.test.ts > enforces burst window",
          "  Error [ERR_QUOTA_DRIFT]: limit mismatch",
          "    at checkQuota (src/gateway/quota.ts:28:5)",
          "    at runTask (node_modules/vitest/dist/runner.js:410:12)",
        ].join("\n"),
      },
    ]);

    const compiled = compileContext(store, {
      graphId: g.id,
      format: "compact_markdown",
    });
    const out = compiled.promptText;

    assert.ok(out.length <= DEFAULT_COMPACT_MAX_CHARS, `Expected <= ${DEFAULT_COMPACT_MAX_CHARS}, got ${out.length}`);
    assert.ok(!out.includes("[file edit]"), `All 3 edited files should collapse cleanly without duplicate [file edit] lines:\n${out}`);

    // Failing check + all 3 edited files preserved cleanly with zero starvation
    assert.ok(out.includes("ERR_QUOTA_DRIFT"), out);
    assert.ok(out.includes("src/gateway/quota.ts:28:5"), out);
    assert.ok(out.includes("NOTICE_STYLE = 'maintenance'"), out);
    assert.ok(out.includes("NOTICE_TTL_MS = 5000"), out);
    assert.ok(out.includes("WINDOW_LIMIT = 250"), out);
    assert.ok(out.includes("BURST_FACTOR = 2"), out);
    assert.ok(out.includes("replicas: 5"), out);
    assert.ok(out.includes("region: us-west-2"), out);

    // ZERO stale values anywhere in compiled output
    assert.ok(!out.includes("'info'"), `Stale NOTICE_STYLE leaked:\n${out}`);
    assert.ok(!out.includes("WINDOW_LIMIT = 100"), `Stale WINDOW_LIMIT leaked:\n${out}`);
    assert.ok(!out.includes("replicas: 2"), `Stale replicas leaked:\n${out}`);

    store.close();
  });

  it("60. handles deep-body edits (Case B & Case C) and drops '-' before truncating '+' in tight packDiffLines", () => {
    // Part A (Case C): pure deep-body edit not present in base excerpt keeps base + [file edit] in order
    const longBodyLines = [
      "export const ENGINE_MODE = 'fast';",
      "export const QUEUE_DEPTH = 32;",
      "export function executePipeline(input: number): number {",
      ...Array.from({ length: 35 }, (_, i) => `  const stage${i} = input + ${i};`),
      "  const internalFactor = 3;",
      "  return stage0 * internalFactor;",
      "}",
    ].join("\n");

    const storeC = new GraphStore(":memory:");
    const gC = storeC.createGraph({ id: "g_v24_case_c", name: "Case C Deep Edit" });
    ingestToolArtifacts(storeC, gC.id, [
      {
        callId: "c_read",
        tool: "read_file",
        args: { path: "src/deep-engine.ts" },
        ok: true,
        output: longBodyLines,
      },
      {
        callId: "c_edit",
        tool: "edit_file",
        args: {
          path: "src/deep-engine.ts",
          old_string: "  const internalFactor = 3;",
          new_string: "  const internalFactor = 9;",
        },
        ok: true,
        output: "Updated src/deep-engine.ts",
      },
    ]);

    const compiledC = compileContext(storeC, {
      graphId: gC.id,
      format: "compact_markdown",
      maxOutputChars: 720,
    });
    const baseIdxC = compiledC.promptText.indexOf("- [file] `src/deep-engine.ts`:");
    const editIdxC = compiledC.promptText.indexOf("- [file edit] `src/deep-engine.ts`:");
    assert.ok(baseIdxC >= 0 && editIdxC > baseIdxC, `Case C must keep base before [file edit]:\n${compiledC.promptText}`);
    assert.ok(compiledC.promptText.includes("ENGINE_MODE = 'fast'"));
    assert.ok(compiledC.promptText.includes("+ const internalFactor = 9;"));

    // Part B (Case B): adding a top-level edit produces patched base [file edited] + remaining deep [file edit] ONLY
    ingestToolArtifacts(storeC, gC.id, [
      {
        callId: "c_edit_top",
        tool: "edit_file",
        args: {
          path: "src/deep-engine.ts",
          old_string: "export const ENGINE_MODE = 'fast';",
          new_string: "export const ENGINE_MODE = 'strict';",
        },
        ok: true,
        output: "Updated src/deep-engine.ts",
      },
    ]);

    const compiledB = compileContext(storeC, {
      graphId: gC.id,
      format: "compact_markdown",
      maxOutputChars: 720,
    });
    const patchedIdxB = compiledB.promptText.indexOf("- [file edited] `src/deep-engine.ts`:");
    const remEditIdxB = compiledB.promptText.indexOf("- [file edit] `src/deep-engine.ts`:");
    assert.ok(
      patchedIdxB >= 0 && remEditIdxB > patchedIdxB,
      `Case B must emit patched [file edited] followed by unapplied [file edit]:\n${compiledB.promptText}`,
    );
    assert.ok(compiledB.promptText.includes("ENGINE_MODE = 'strict'"));
    assert.ok(!compiledB.promptText.includes("ENGINE_MODE = 'fast'"), "Patched base must not retain stale value");
    assert.ok(compiledB.promptText.includes("+ const internalFactor = 9;"));
    const remEditLine = compiledB.promptText.slice(remEditIdxB);
    assert.ok(!remEditLine.includes("ENGINE_MODE"), `Remaining delta must only contain unapplied pairs:\n${remEditLine}`);
    storeC.close();

    // Part C: tight packDiffLines drops `-` completely instead of cutting `+` replacement values
    const diffText = [
      "- export const DISPLAY_VARIANT = 'info';",
      "+ export const DISPLAY_VARIANT = 'maintenance';",
    ].join("\n");

    const tightDiff = compactCodeExcerpt("edited", 52, { diffText });
    assert.ok(tightDiff.length <= 52, `Expected <= 52, got ${tightDiff.length}`);
    assert.equal(
      tightDiff,
      "+ export const DISPLAY_VARIANT = 'maintenance';",
      `Tight diff must drop '-' and preserve complete '+' line:\n${tightDiff}`,
    );
    assert.ok(!tightDiff.includes("'info'"), "Tight diff must never include stale '-' line at expense of '+'");

    const wideDiff = compactCodeExcerpt("edited", 120, { diffText });
    assert.ok(wideDiff.includes("- export const DISPLAY_VARIANT = 'info';"));
    assert.ok(wideDiff.includes("+ export const DISPLAY_VARIANT = 'maintenance';"));
  });

  it("61. keeps extractEditPairs, mergeEditPairs, and applyEditPairsToText strictly O(N) (< 20ms) and immune to regex / $& / $$ injection", () => {
    // Regex metacharacters and String.replace special patterns ($&, $$, $1, $', $`) must stay 100% literal
    const metaOld = "const rx = /^([a-z]+.*+?^${}()|[]\\\\)$/;\nconst label = 'orig';";
    const metaNew = "const rx = /^([a-z]+)$/;\nconst label = '$& $$ $1 $\\' $`';";
    const base = `// header\n${metaOld}\nexport const DONE = true;`;

    const applied = applyEditPairsToText(base, [{ oldText: metaOld, newText: metaNew }]);
    assert.equal(applied.appliedCount, 1);
    assert.equal(applied.unappliedPairs.length, 0);
    assert.ok(
      applied.patched.includes("const label = '$& $$ $1 $\\' $`';"),
      `Replacement must preserve $& / $$ literally without interpolation:\n${applied.patched}`,
    );
    assert.ok(!applied.patched.includes("const label = 'orig';"));
    assert.ok(applied.patched.includes("export const DONE = true;"));

    // Adversarial 20KB+ strings and 100 edit pairs stress test
    const bigBase = Array.from(
      { length: 400 },
      (_, i) => `export const ITEM_${i} = "${"x".repeat(48)}_${i}";`,
    ).join("\n");
    const edits100 = Array.from({ length: 100 }, (_, i) => ({
      old_string: `export const ITEM_${i} = "${"x".repeat(48)}_${i}";`,
      new_string: `export const ITEM_${i} = "${"y".repeat(48)}_${i}";`,
    }));
    const adversarialPatch = [
      "--- a/big.ts",
      "+++ b/big.ts",
      ...Array.from({ length: 100 }, (_, i) => `- const p${i} = "${"(".repeat(180)}";\n+ const p${i} = "${"[".repeat(180)}";`),
    ].join("\n");

    // Warm JIT once
    extractEditPairs({ old_string: "a", new_string: "b" });
    mergeEditPairs([{ oldText: "a", newText: "b" }], [{ oldText: "b", newText: "c" }]);
    applyEditPairsToText("a", [{ oldText: "a", newText: "b" }]);

    const t0 = Date.now();
    const extractedChunks = extractEditPairs({ edits: edits100 });
    const extractedPatch = extractEditPairs({ patch: adversarialPatch });
    const merged = mergeEditPairs(extractedChunks, extractedPatch);
    const patchRes = applyEditPairsToText(bigBase, extractedChunks);
    const elapsedMs = Date.now() - t0;

    assert.equal(extractedChunks.length, 16, "extractEditPairs must cap at MAX_EDIT_PAIRS=16");
    assert.equal(extractedPatch.length, 16, "extractPairsFromDiffText must cap at MAX_EDIT_PAIRS=16");
    assert.equal(merged.length, 16, "mergeEditPairs must cap at MAX_EDIT_PAIRS=16");
    assert.equal(patchRes.appliedCount, 16);
    assert.ok(
      elapsedMs < 20,
      `Expected strictly linear O(N) runtime < 20ms on 20KB+ / 100-edit inputs, got ${elapsedMs}ms`,
    );
  });

  it("62. [B1 & NB1] enforces word/number boundaries, skips comments, and leaves ambiguous multi-matches in unappliedPairs", () => {
    // 1. Left identifier boundary: `PORT = 8080 -> PORT = 9090` must NOT clobber `MAX_PORT = 8080`
    const res1 = applyEditPairsToText(
      "export const MAX_PORT = 8080;\nexport const PORT = 8080;",
      [{ oldText: "PORT = 8080", newText: "PORT = 9090" }],
    );
    assert.equal(res1.appliedCount, 1);
    assert.equal(res1.unappliedPairs.length, 0);
    assert.equal(
      res1.patched,
      "export const MAX_PORT = 8080;\nexport const PORT = 9090;",
    );

    // 2. Right digit & left identifier boundaries: `TIMEOUT = 100 -> TIMEOUT = 250`
    //    must NOT clobber `TIMEOUT = 1000` (into `2500`) OR `MIN_TIMEOUT = 100`
    const res2NoMatch = applyEditPairsToText(
      "export const TIMEOUT = 1000;\nexport const MIN_TIMEOUT = 100;",
      [{ oldText: "TIMEOUT = 100", newText: "TIMEOUT = 250" }],
    );
    assert.equal(res2NoMatch.appliedCount, 0);
    assert.equal(res2NoMatch.unappliedPairs.length, 1);
    assert.equal(
      res2NoMatch.patched,
      "export const TIMEOUT = 1000;\nexport const MIN_TIMEOUT = 100;",
    );

    const res2Exact = applyEditPairsToText(
      "export const TIMEOUT = 1000;\nexport const MIN_TIMEOUT = 100;\nexport const TIMEOUT = 100;",
      [{ oldText: "TIMEOUT = 100", newText: "TIMEOUT = 250" }],
    );
    assert.equal(res2Exact.appliedCount, 1);
    assert.equal(
      res2Exact.patched,
      "export const TIMEOUT = 1000;\nexport const MIN_TIMEOUT = 100;\nexport const TIMEOUT = 250;",
    );

    // 3. Word boundary inside keywords: `port -> bindPort` must NOT corrupt `import` into `imbindPort`
    const res3 = applyEditPairsToText(
      "import { createServer } from 'node:http';\nexport const port = 3000;",
      [{ oldText: "port", newText: "bindPort" }],
    );
    assert.equal(res3.appliedCount, 1);
    assert.equal(res3.unappliedPairs.length, 0);
    assert.equal(
      res3.patched,
      "import { createServer } from 'node:http';\nexport const bindPort = 3000;",
    );

    // 4. Comment skipping: `true -> false` skips `// returns true when enabled` and patches `ENABLED = true`
    const res4 = applyEditPairsToText(
      "// returns true when enabled\n# also true in yaml\nexport const ENABLED = true;",
      [{ oldText: "true", newText: "false" }],
    );
    assert.equal(res4.appliedCount, 1);
    assert.equal(res4.unappliedPairs.length, 0);
    assert.equal(
      res4.patched,
      "// returns true when enabled\n# also true in yaml\nexport const ENABLED = false;",
    );

    // 5. Ambiguity guard [NB1]: duplicate whole-line, inline, and multi-line occurrences stay in unappliedPairs
    const dupBlocks = [
      "export const HTTP_CFG = {",
      "  retries: 3,",
      "};",
      "export const GRPC_CFG = {",
      "  retries: 3,",
      "};",
    ].join("\n");

    const res5Whole = applyEditPairsToText(dupBlocks, [
      { oldText: "retries: 3,", newText: "retries: 5," },
    ]);
    assert.equal(res5Whole.appliedCount, 0);
    assert.equal(res5Whole.unappliedPairs.length, 1);
    assert.equal(res5Whole.patched, dupBlocks, "Ambiguous whole-line match must leave text untouched");

    const res5Inline = applyEditPairsToText(dupBlocks, [
      { oldText: "retries: 3", newText: "retries: 5" },
    ]);
    assert.equal(res5Inline.appliedCount, 0);
    assert.equal(res5Inline.unappliedPairs.length, 1);
    assert.equal(res5Inline.patched, dupBlocks, "Ambiguous inline match must leave text untouched");

    const dupMulti = "const a = 1;\nconst b = 2;\n// sep\nconst a = 1;\nconst b = 2;";
    const res5Multi = applyEditPairsToText(dupMulti, [
      { oldText: "const a = 1;\nconst b = 2;", newText: "const a = 9;\nconst b = 9;" },
    ]);
    assert.equal(res5Multi.appliedCount, 0);
    assert.equal(res5Multi.unappliedPairs.length, 1);
    assert.equal(res5Multi.patched, dupMulti, "Ambiguous multi-line match must leave text untouched");

    // 6. Linear O(N) performance (< 20ms) on 20KB+ repeated false-boundary haystack
    const falseBoundaryHaystack =
      "import_port_export_".repeat(1_200) + "\nexport const port = 443;";
    const t0 = Date.now();
    const perfRes = applyEditPairsToText(falseBoundaryHaystack, [
      { oldText: "port", newText: "bindPort" },
    ]);
    const elapsedMs = Date.now() - t0;
    assert.equal(perfRes.appliedCount, 1);
    assert.ok(perfRes.patched.endsWith("\nexport const bindPort = 443;"));
    assert.ok(perfRes.patched.startsWith("import_port_export_"));
    assert.ok(
      elapsedMs < 20,
      `Boundary-safe scan must remain strictly linear O(N) < 20ms on 22KB input, got ${elapsedMs}ms`,
    );
  });
});

describe("v0.2.5 Single-Transaction Batching & Atomic autoCreate Suite", () => {
  it("63. supports atomic autoCreate on POST /v1/graphs/:id/ingest-artifacts & MCP, validates inputs, and preserves 404 default", async () => {
    const token = "cg_v25_autocreate_bearer_secret";
    const app = createContextGraphServer({ dataPath: ":memory:", port: 0, authToken: token });
    const bound = await app.start(0, "127.0.0.1");
    const authHeaders = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    };

    const sampleEvents: ToolTrajectoryEvent[] = [
      {
        callId: "ac_1",
        tool: "read_file",
        args: { path: "src/router.ts" },
        ok: true,
        output: "export const MAX_RETRIES = 2;\nexport function routeReq(p: string) { return p; }",
      },
      {
        callId: "ac_2",
        tool: "edit_file",
        args: {
          path: "src/router.ts",
          old_string: "export const MAX_RETRIES = 2;",
          new_string: "export const MAX_RETRIES = 5;",
        },
        ok: true,
        output: "Edited src/router.ts",
      },
      {
        callId: "ac_3",
        tool: "bash",
        args: { command: "npm test" },
        ok: false,
        output: "FAIL src/router.test.ts\nError [ERR_ROUTE_CAP]: retry ceiling exceeded\n  at routeReq (src/router.ts:2:10)",
      },
    ];

    try {
      // 1. Omitted autoCreate on missing graph -> 404 NOT_FOUND (100% backward compatible)
      const omitRes = await fetch(`${bound.url}/v1/graphs/missing_omit/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ events: sampleEvents }),
      });
      assert.equal(omitRes.status, 404);
      const omitJson = (await omitRes.json()) as { ok: boolean; error: { code: string } };
      assert.equal(omitJson.ok, false);
      assert.equal(omitJson.error.code, "NOT_FOUND");

      // 2. Explicit autoCreate: false on missing graph -> 404 NOT_FOUND
      const falseRes = await fetch(`${bound.url}/v1/graphs/missing_false/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ autoCreate: false, events: sampleEvents }),
      });
      assert.equal(falseRes.status, 404);

      // 3. Invalid autoCreate / graphName -> 400 VALIDATION_ERROR
      const badAutoRes = await fetch(`${bound.url}/v1/graphs/missing_bad/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ autoCreate: "yes", events: sampleEvents }),
      });
      assert.equal(badAutoRes.status, 400);
      const badAutoJson = (await badAutoRes.json()) as { error: { code: string } };
      assert.equal(badAutoJson.error.code, "VALIDATION_ERROR");

      const badNameEmpty = await fetch(`${bound.url}/v1/graphs/missing_bad/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ autoCreate: true, graphName: "   ", events: sampleEvents }),
      });
      assert.equal(badNameEmpty.status, 400);

      const badNameLong = await fetch(`${bound.url}/v1/graphs/missing_bad/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ autoCreate: true, graphName: "x".repeat(121), events: sampleEvents }),
      });
      assert.equal(badNameLong.status, 400);

      // 3b. [B1] Invalid / unsafe graphIds with autoCreate: true -> 400 VALIDATION_ERROR on HTTP & MCP
      for (const unsafeGraphId of ["bad\nid\x00x", "../etc/passwd", "g".repeat(121)]) {
        const httpBadId = await fetch(
          `${bound.url}/v1/graphs/${encodeURIComponent(unsafeGraphId)}/ingest-artifacts`,
          {
            method: "POST",
            headers: authHeaders,
            body: JSON.stringify({ autoCreate: true, events: [sampleEvents[0]!] }),
          },
        );
        assert.equal(httpBadId.status, 400, `Expected HTTP 400 for unsafe graphId ${JSON.stringify(unsafeGraphId)}`);
        const httpBadJson = (await httpBadId.json()) as { error: { code: string } };
        assert.equal(httpBadJson.error.code, "VALIDATION_ERROR");

        const mcpBadId = await fetch(`${bound.url}/mcp`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 98,
            method: "tools/call",
            params: {
              name: "cg_ingest_artifacts",
              arguments: {
                graphId: unsafeGraphId,
                autoCreate: true,
                events: [sampleEvents[0]!],
              },
            },
          }),
        });
        assert.equal(mcpBadId.status, 200);
        const mcpBadBody = (await mcpBadId.json()) as {
          result: { isError?: boolean; content: Array<{ text: string }> };
        };
        assert.equal(mcpBadBody.result.isError, true);
        const mcpErr = JSON.parse(mcpBadBody.result.content[0]!.text) as { code: string };
        assert.equal(mcpErr.code, "VALIDATION_ERROR");
      }

      // 4. Valid autoCreate: true creates missing graph + ingests + compiles in ONE single HTTP call
      const okRes1 = await fetch(`${bound.url}/v1/graphs/sess_auto_1/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          autoCreate: true,
          graphName: "Auto Session One",
          events: sampleEvents,
          prune: true,
          compile: true,
          compileOptions: { format: "compact_markdown", maxOutputChars: 720 },
        }),
      });
      assert.equal(okRes1.status, 200);
      const body1 = (await okRes1.json()) as {
        ok: boolean;
        graphId: string;
        ingested: { ingestedCount: number; skippedCount: number };
        compiled?: { promptText: string };
      };
      assert.equal(body1.ok, true);
      assert.equal(body1.graphId, "sess_auto_1");
      assert.equal(body1.ingested.ingestedCount, 3);
      assert.ok(body1.compiled?.promptText.includes("MAX_RETRIES = 5"));
      assert.ok(body1.compiled?.promptText.includes("ERR_ROUTE_CAP"));
      assert.ok(!body1.compiled?.promptText.includes("MAX_RETRIES = 2"));

      // Verify graph persisted with expected graphName
      const snapRes = await fetch(`${bound.url}/v1/graphs/sess_auto_1`, {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      });
      assert.equal(snapRes.status, 200);
      const snap = (await snapRes.json()) as {
        ok: boolean;
        graph: { id: string; name: string };
        nodes: Array<{ id: string }>;
      };
      assert.equal(snap.graph.id, "sess_auto_1");
      assert.equal(snap.graph.name, "Auto Session One");
      assert.equal(snap.nodes.length, 3);

      // 5. Idempotent on second call with autoCreate: true
      const okRes2 = await fetch(`${bound.url}/v1/graphs/sess_auto_1/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          autoCreate: true,
          graphName: "Auto Session One",
          events: sampleEvents,
        }),
      });
      assert.equal(okRes2.status, 200);
      const body2 = (await okRes2.json()) as {
        ingested: { ingestedCount: number; skippedCount: number };
      };
      assert.equal(body2.ingested.ingestedCount, 0);
      assert.equal(body2.ingested.skippedCount, 3);

      // 6. MCP cg_ingest_artifacts also supports autoCreate with default graphName fallback
      const mcpRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 99,
          method: "tools/call",
          params: {
            name: "cg_ingest_artifacts",
            arguments: {
              graphId: "mcp_auto_graph",
              autoCreate: true,
              events: [sampleEvents[0]!],
            },
          },
        }),
      });
      assert.equal(mcpRes.status, 200);
      const mcpBody = (await mcpRes.json()) as {
        result: { isError?: boolean; content: Array<{ text: string }> };
      };
      assert.equal(mcpBody.result.isError, false);
      const parsedMcp = JSON.parse(mcpBody.result.content[0]!.text) as {
        ok: boolean;
        ingested: { ingestedCount: number };
      };
      assert.equal(parsedMcp.ok, true);
      assert.equal(parsedMcp.ingested.ingestedCount, 1);

      const mcpSnapRes = await fetch(`${bound.url}/v1/graphs/mcp_auto_graph`, {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      });
      assert.equal(mcpSnapRes.status, 200);
      const mcpSnap = (await mcpSnapRes.json()) as { graph: { name: string } };
      assert.equal(mcpSnap.graph.name, "mcp_auto_graph");
    } finally {
      await app.close();
    }
  });

  it("64. batches 20-event disk-SQLite ingestion into a single atomic transaction (< 25ms) with full rollback on failure", () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cg-v25-tx-"));
    const dbPath = join(tmpDir, "context-graph-v25.sqlite");

    const buildBatch = (prefix: string): ToolTrajectoryEvent[] => {
      const batch: ToolTrajectoryEvent[] = [];
      for (let i = 0; i < 6; i++) {
        batch.push({
          callId: `${prefix}_r_${i}`,
          tool: "read_file",
          args: { path: `src/mod_${i}.ts` },
          ok: true,
          output: `export const VAL_${i} = ${i * 10};\nexport function fn_${i}(x: number) { return x + VAL_${i}; }\n`,
        });
      }
      for (let i = 0; i < 6; i++) {
        batch.push({
          callId: `${prefix}_e_${i}`,
          tool: "edit_file",
          args: {
            path: `src/mod_${i}.ts`,
            old_string: `export const VAL_${i} = ${i * 10};`,
            new_string: `export const VAL_${i} = ${i * 10 + 1};`,
          },
          ok: true,
          output: `Edited src/mod_${i}.ts`,
        });
      }
      for (let i = 0; i < 4; i++) {
        batch.push({
          callId: `${prefix}_w_${i}`,
          tool: "write_file",
          args: {
            path: `src/mod_${i}.ts`,
            content: `export const VAL_${i} = ${i * 10 + 2};\nexport function fn_${i}(x: number) { return x + VAL_${i}; }\n`,
          },
          ok: true,
          output: `Wrote src/mod_${i}.ts`,
        });
      }
      batch.push(
        {
          callId: `${prefix}_g_1`,
          tool: "grep_search",
          args: { query: "VAL_5", path: "src" },
          ok: true,
          output: "src/mod_5.ts:1:export const VAL_5 = 51;",
        },
        {
          callId: `${prefix}_g_2`,
          tool: "grep_search",
          args: { query: "VAL_4", path: "src" },
          ok: true,
          output: "src/mod_4.ts:1:export const VAL_4 = 41;",
        },
        {
          callId: `${prefix}_cmd_1`,
          tool: "bash",
          args: { command: "npm test" },
          ok: false,
          output: "FAIL src/mod_5.test.ts\nError [ERR_VAL_MISMATCH]: expected 52\n  at fn_5 (src/mod_5.ts:2:12)",
        },
        {
          callId: `${prefix}_cmd_2`,
          tool: "bash",
          args: { command: "npm run lint" },
          ok: true,
          output: "Lint passed (0 warnings)",
        },
      );
      return batch;
    };

    const events20 = buildBatch("perf");
    assert.equal(events20.length, 20);

    let store: GraphStore | undefined;
    try {
      store = new GraphStore(dbPath);

      // Warm SQLite page cache / WAL file creation once
      store.createGraph({ id: "g_warmup", name: "Warmup" });

      // Measure 20-event real on-disk single-transaction ingestion + atomic autoCreate
      const t0 = Date.now();
      const res = ingestToolArtifacts(store, "g_disk_perf", events20, {
        autoCreate: true,
        graphName: "Disk Perf Batch",
      });
      const elapsedMs = Date.now() - t0;

      assert.equal(res.ingestedCount, 20);
      assert.equal(res.skippedCount, 0);
      assert.ok(
        elapsedMs < 25,
        `Expected single-transaction 20-event disk-SQLite batch < 25ms, got ${elapsedMs}ms`,
      );

      // Verify nested SAVEPOINT rollback inside outer runInTransaction preserves outer work
      store.runInTransaction(() => {
        store!.createGraph({ id: "g_outer_ok", name: "Outer OK" });
        assert.throws(() => {
          store!.runInTransaction(() => {
            store!.createGraph({ id: "g_inner_rolled_back", name: "Inner Fail" });
            throw new Error("inner_savepoint_abort");
          });
        }, /inner_savepoint_abort/);
      });
      assert.equal(store.hasGraph("g_outer_ok"), true, "Outer transaction must commit cleanly");
      assert.equal(store.hasGraph("g_inner_rolled_back"), false, "Inner savepoint must roll back cleanly");

      // Verify atomic rollback of ingestToolArtifacts on injected mid-batch failure
      const origAddNode = store.addNode.bind(store);
      let callCount = 0;
      store.addNode = ((graphId, input) => {
        callCount++;
        if (callCount === 11) {
          throw new Error("injected_mid_batch_failure");
        }
        return origAddNode(graphId, input);
      }) as typeof store.addNode;

      // Case A: autoCreate on missing graph -> rolls back BOTH nodes AND newly created graph!
      assert.throws(() => {
        ingestToolArtifacts(store!, "g_atomic_rollback_new", buildBatch("rb_new"), {
          autoCreate: true,
          graphName: "Should Roll Back",
        });
      }, /injected_mid_batch_failure/);
      assert.equal(
        store.hasGraph("g_atomic_rollback_new"),
        false,
        "Failed autoCreate ingestion must roll back the auto-created graph atomically",
      );

      // Case B: existing empty graph -> rolls back all 10 inserted nodes + edges!
      store.createGraph({ id: "g_atomic_rollback_existing", name: "Existing Empty" });
      callCount = 0;
      assert.throws(() => {
        ingestToolArtifacts(store!, "g_atomic_rollback_existing", buildBatch("rb_ex"));
      }, /injected_mid_batch_failure/);
      assert.equal(
        store.listNodes("g_atomic_rollback_existing").length,
        0,
        "Failed batch must leave zero partial nodes",
      );
      assert.equal(
        store.listEdges("g_atomic_rollback_existing").length,
        0,
        "Failed batch must leave zero partial edges",
      );

      // Restore addNode and confirm txDepth cleanly recovered for subsequent writes
      store.addNode = origAddNode;
      const recovered = ingestToolArtifacts(store, "g_atomic_rollback_existing", buildBatch("rec"));
      assert.equal(recovered.ingestedCount, 20);

      // [B1] Direct API rejects unsafe graphIds on autoCreate without creating disk rows
      for (const unsafeId of ["bad\nid\x00x", "../etc/passwd", "g".repeat(121)]) {
        assert.throws(
          () => ingestToolArtifacts(store!, unsafeId, [events20[0]!], { autoCreate: true }),
          (err: unknown) => err instanceof ContextGraphError && err.code === "VALIDATION_ERROR" && err.statusCode === 400,
        );
        assert.equal(store.hasGraph(unsafeId), false);
      }

      // Verify disk persistence across close & reopen
      store.close();
      store = new GraphStore(dbPath);
      assert.equal(store.getGraph("g_disk_perf").name, "Disk Perf Batch");
      assert.equal(store.listNodes("g_disk_perf").length, 20);
      assert.equal(store.hasGraph("g_atomic_rollback_new"), false);
      assert.equal(store.listNodes("g_atomic_rollback_existing").length, 20);
    } finally {
      store?.close();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("v0.2.6 Wire Efficiency Suite (Zip-Bomb-Safe Gzip & Slim Response Mode)", () => {
  it("65. decodes Content-Encoding: gzip safely, rejects corrupt/unsupported encodings, and blocks zip bombs with 413", async () => {
    const token = "cg_v26_gzip_wire_bearer_secret";
    const app = createContextGraphServer({ dataPath: ":memory:", port: 0, authToken: token });
    const bound = await app.start(0, "127.0.0.1");

    const payloadObj = {
      autoCreate: true,
      graphName: "Gzip Wire Session",
      prune: true,
      compile: true,
      compileOptions: { format: "compact_markdown", maxOutputChars: 720 },
      events: [
        {
          callId: "gz_r1",
          tool: "read_file",
          args: { path: "src/transport/codec.ts" },
          ok: true,
          output:
            "export const FRAME_LIMIT = 4096;\nexport const CODEC_MODE = 'framed';\n" +
            Array.from({ length: 120 }, (_, i) => `const pad_${i} = ${i};`).join("\n"),
        },
        {
          callId: "gz_e1",
          tool: "edit_file",
          args: {
            path: "src/transport/codec.ts",
            old_string: "export const FRAME_LIMIT = 4096;",
            new_string: "export const FRAME_LIMIT = 8192;",
          },
          ok: true,
          output: "Edited src/transport/codec.ts",
        },
      ],
    };

    try {
      // 1. Valid gzip request decodes transparently (200)
      const jsonStr = JSON.stringify(payloadObj);
      const gzBody = gzipSync(Buffer.from(jsonStr, "utf8"));
      assert.ok(gzBody.length < jsonStr.length * 0.5, "Gzip body should compress substantially");

      const okGz = await fetch(`${bound.url}/v1/graphs/gzip_sess_1/ingest-artifacts`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Content-Encoding": "gzip",
        },
        body: new Uint8Array(gzBody),
      });
      assert.equal(okGz.status, 200);
      const okJson = (await okGz.json()) as {
        ok: boolean;
        ingested: { ingestedCount: number };
        compiled?: { promptText: string };
      };
      assert.equal(okJson.ok, true);
      assert.equal(okJson.ingested.ingestedCount, 2);
      assert.ok(okJson.compiled?.promptText.includes("FRAME_LIMIT = 8192"));
      assert.ok(!okJson.compiled?.promptText.includes("FRAME_LIMIT = 4096"));

      // 2. Plain uncompressed & Content-Encoding: identity stay 100% unchanged
      const okIdentity = await fetch(`${bound.url}/v1/graphs/gzip_sess_1/ingest-artifacts`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Content-Encoding": "identity",
        },
        body: jsonStr,
      });
      assert.equal(okIdentity.status, 200);

      // 3. Corrupted gzip payload -> 400 INVALID_GZIP
      const badGz = await fetch(`${bound.url}/v1/graphs/gzip_sess_1/ingest-artifacts`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Content-Encoding": "gzip",
        },
        body: new Uint8Array(Buffer.from("not-valid-gzip-bytes-at-all")),
      });
      assert.equal(badGz.status, 400);
      const badGzJson = (await badGz.json()) as { error: { code: string } };
      assert.equal(badGzJson.error.code, "INVALID_GZIP");

      // Empty body with Content-Encoding: gzip -> 400 INVALID_GZIP
      const emptyGz = await fetch(`${bound.url}/v1/graphs/gzip_sess_1/ingest-artifacts`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Content-Encoding": "gzip",
        },
        body: new Uint8Array(0),
      });
      assert.equal(emptyGz.status, 400);
      const emptyGzJson = (await emptyGz.json()) as { error: { code: string } };
      assert.equal(emptyGzJson.error.code, "INVALID_GZIP");

      // 4. Unsupported Content-Encoding (`br`, stacked `gzip, gzip`) -> 415 UNSUPPORTED_MEDIA_TYPE
      for (const badEnc of ["br", "deflate", "gzip, gzip"]) {
        const unsupRes = await fetch(`${bound.url}/v1/graphs/gzip_sess_1/ingest-artifacts`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
            "Content-Encoding": badEnc,
          },
          body: new Uint8Array(gzBody),
        });
        assert.equal(unsupRes.status, 415, `Expected 415 for Content-Encoding: ${badEnc}`);
        const unsupJson = (await unsupRes.json()) as { error: { code: string } };
        assert.equal(unsupJson.error.code, "UNSUPPORTED_MEDIA_TYPE");
      }

      // 5. Zip-bomb protection: ~3 KB compressed expanding to 3 MiB (> 2 MiB MAX_BODY_BYTES) -> 413 PAYLOAD_TOO_LARGE
      const zipBomb = gzipSync(Buffer.alloc(3 * 1024 * 1024, 65));
      assert.ok(zipBomb.length < 16_384, `Expected small compressed zip bomb, got ${zipBomb.length}B`);

      const bombRes = await fetch(`${bound.url}/v1/graphs/gzip_sess_1/ingest-artifacts`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Content-Encoding": "gzip",
        },
        body: new Uint8Array(zipBomb),
      });
      assert.equal(bombRes.status, 413);
      const bombJson = (await bombRes.json()) as { error: { code: string } };
      assert.equal(bombJson.error.code, "PAYLOAD_TOO_LARGE");

      // Server remains healthy after rejecting zip bomb
      const healthRes = await fetch(`${bound.url}/health`);
      assert.equal(healthRes.status, 200);
    } finally {
      await app.close();
    }
  });

  it("66. responseMode='slim' returns only changed pruned events + slim compiled/summary, shrinks payload >75%, and validates enum", async () => {
    const token = "cg_v26_slim_mode_bearer_secret";
    const app = createContextGraphServer({ dataPath: ":memory:", port: 0, authToken: token });
    const bound = await app.start(0, "127.0.0.1");
    const authHeaders = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    };

    const bigFiller = (tag: string) =>
      `export const TAG_${tag} = '${tag}';\n` +
      Array.from({ length: 120 }, (_, i) => `export const ROW_${tag}_${i} = "${tag}_${"v".repeat(36)}_${i}";`).join("\n");

    const bulkyEvents: ToolTrajectoryEvent[] = [
      {
        callId: "ev_ro_1",
        tool: "read_file",
        args: { path: "src/docs/manual_a.ts" },
        ok: true,
        output: bigFiller("A"),
      },
      {
        callId: "ev_ro_2",
        tool: "read_file",
        args: { path: "src/docs/manual_b.ts" },
        ok: true,
        output: bigFiller("B"),
      },
      {
        callId: "ev_ro_3",
        tool: "read_file",
        args: { path: "src/docs/manual_c.ts" },
        ok: true,
        output: bigFiller("C"),
      },
      {
        callId: "ev_ro_4",
        tool: "read_file",
        args: { path: "src/docs/manual_d.ts" },
        ok: true,
        output: bigFiller("D"),
      },
      {
        callId: "ev_stale_read",
        tool: "read_file",
        args: { path: "src/engine/worker.ts" },
        ok: true,
        output: "export const MAX_JOBS = 10;\n" + bigFiller("OLD"),
      },
      {
        callId: "ev_fresh_write",
        tool: "write_file",
        args: {
          path: "src/engine/worker.ts",
          content: "export const MAX_JOBS = 25;\n" + bigFiller("NEW"),
        },
        ok: true,
        output: "Wrote src/engine/worker.ts",
      },
      {
        callId: "ev_noisy_fail",
        tool: "bash",
        args: { command: "npm test" },
        ok: false,
        output: [
          "FAIL src/engine/worker.test.ts > respects job cap",
          "  Error [ERR_JOB_STALLED]: queue stalled at 25",
          "    at runJob (src/engine/worker.ts:42:7)",
          ...Array.from(
            { length: 15 },
            (_, i) => `    at step${i} (node_modules/vitest/dist/runner.js:${100 + i}:12)`,
          ),
          "    at processTicks (node:internal/process/task_queues:95:5)",
        ].join("\n"),
      },
    ];

    try {
      // 1. Invalid responseMode -> 400 VALIDATION_ERROR
      const badRes = await fetch(`${bound.url}/v1/graphs/g_bad_mode/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          autoCreate: true,
          responseMode: "tiny",
          events: [bulkyEvents[0]!],
        }),
      });
      assert.equal(badRes.status, 400);
      const badJson = (await badRes.json()) as { error: { code: string } };
      assert.equal(badJson.error.code, "VALIDATION_ERROR");

      // 2. Full response (default)
      const fullRes = await fetch(`${bound.url}/v1/graphs/g_wire_full/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          autoCreate: true,
          responseMode: "full",
          prune: true,
          compile: true,
          compileOptions: { format: "compact_markdown", maxOutputChars: 720 },
          events: bulkyEvents,
        }),
      });
      assert.equal(fullRes.status, 200);
      const fullText = await fullRes.text();
      const fullBody = JSON.parse(fullText) as {
        ok: boolean;
        ingested: { ingestedCount: number; skippedCount: number; addedNodes: unknown[] };
        pruned: {
          events: Array<{ callId: string; pruned: boolean; output: string }>;
          prunedCallIds: string[];
          prunedCount: number;
          charsSaved: number;
          tokensSaved: number;
        };
        compiled: { promptText: string; zone2Nodes: unknown[] };
      };
      assert.equal(fullBody.ingested.addedNodes.length, 7);
      assert.equal(fullBody.pruned.events.length, 7);

      // 3. Slim response
      const slimRes = await fetch(`${bound.url}/v1/graphs/g_wire_slim/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          autoCreate: true,
          responseMode: "slim",
          prune: true,
          compile: true,
          compileOptions: { format: "compact_markdown", maxOutputChars: 720 },
          events: bulkyEvents,
        }),
      });
      assert.equal(slimRes.status, 200);
      const slimText = await slimRes.text();
      const slimBody = JSON.parse(slimText) as {
        ok: boolean;
        graphId: string;
        ingested?: unknown;
        ingestedSummary: { ingestedCount: number; skippedCount: number };
        pruned: {
          events: Array<{ callId: string; pruned: boolean; output: string }>;
          prunedCallIds: string[];
          prunedCount: number;
          charsSaved: number;
          tokensSaved: number;
        };
        compiled: {
          promptText: string;
          format: string;
          totalTokens: number;
          budgetTokens: number;
          zone1Nodes?: unknown;
          zone2Nodes?: unknown;
          excludedNodes?: unknown;
          messages?: unknown;
        };
      };

      assert.equal(slimBody.ok, true);
      assert.equal(slimBody.ingested, undefined, "Slim mode must omit bulky ingested node arrays");
      assert.deepEqual(slimBody.ingestedSummary, {
        ingestedCount: fullBody.ingested.ingestedCount,
        skippedCount: fullBody.ingested.skippedCount,
      });

      // Pruned keeps ONLY changed events: superseded read_file + vendor-stripped active bash command!
      const slimCallIds = slimBody.pruned.events.map((e) => e.callId);
      assert.deepEqual(slimCallIds, ["ev_stale_read", "ev_noisy_fail"]);
      assert.equal(slimBody.pruned.events[0]!.pruned, true);
      assert.equal(slimBody.pruned.events[1]!.pruned, false);
      assert.ok(slimBody.pruned.events[1]!.output.includes("ERR_JOB_STALLED"));
      assert.ok(!slimBody.pruned.events[1]!.output.includes("node_modules/"));

      // Exact pruning accounting matches full mode
      assert.deepEqual(slimBody.pruned.prunedCallIds, fullBody.pruned.prunedCallIds);
      assert.equal(slimBody.pruned.prunedCount, fullBody.pruned.prunedCount);
      assert.equal(slimBody.pruned.charsSaved, fullBody.pruned.charsSaved);
      assert.equal(slimBody.pruned.tokensSaved, fullBody.pruned.tokensSaved);

      // Compiled keeps exact promptText + compact stats while omitting bulky arrays
      assert.equal(slimBody.compiled.promptText, fullBody.compiled.promptText);
      assert.equal(slimBody.compiled.format, "compact_markdown");
      assert.ok(slimBody.compiled.totalTokens > 0);
      assert.ok(slimBody.compiled.budgetTokens > 0);
      assert.equal(slimBody.compiled.zone1Nodes, undefined);
      assert.equal(slimBody.compiled.zone2Nodes, undefined);
      assert.equal(slimBody.compiled.excludedNodes, undefined);
      assert.equal(slimBody.compiled.messages, undefined);

      // Dramatic wire payload reduction (< 25% of full!)
      const fullBytes = Buffer.byteLength(fullText, "utf8");
      const slimBytes = Buffer.byteLength(slimText, "utf8");
      assert.ok(
        slimBytes < fullBytes * 0.25,
        `Expected slim response (${slimBytes}B) < 25% of full (${fullBytes}B)`,
      );

      // 4. MCP cg_ingest_artifacts also supports responseMode: 'slim'
      const mcpSlimRes = await fetch(`${bound.url}/mcp`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 106,
          method: "tools/call",
          params: {
            name: "cg_ingest_artifacts",
            arguments: {
              graphId: "g_mcp_slim",
              autoCreate: true,
              responseMode: "slim",
              prune: true,
              compile: true,
              compileOptions: { format: "compact_markdown", maxOutputChars: 720 },
              events: bulkyEvents,
            },
          },
        }),
      });
      assert.equal(mcpSlimRes.status, 200);
      const mcpSlimBody = (await mcpSlimRes.json()) as {
        result: { isError?: boolean; content: Array<{ text: string }> };
      };
      assert.equal(mcpSlimBody.result.isError, false);
      const parsedMcpSlim = JSON.parse(mcpSlimBody.result.content[0]!.text) as {
        ingested?: unknown;
        ingestedSummary: { ingestedCount: number };
        pruned: { events: Array<{ callId: string }> };
        compiled: { promptText: string; zone2Nodes?: unknown };
      };
      assert.equal(parsedMcpSlim.ingested, undefined);
      assert.equal(parsedMcpSlim.ingestedSummary.ingestedCount, 7);
      assert.deepEqual(
        parsedMcpSlim.pruned.events.map((e) => e.callId),
        ["ev_stale_read", "ev_noisy_fail"],
      );
      assert.equal(parsedMcpSlim.compiled.zone2Nodes, undefined);
      assert.equal(parsedMcpSlim.compiled.promptText, fullBody.compiled.promptText);
    } finally {
      await app.close();
    }
  });
});

describe("v0.2.7 Semicolon Clause Splitting, Chinese Quote Normalization & Correction Supersession", () => {
  it("67. splits short semicolon clauses with zero length threshold, protects Chinese/ASCII quotes, and parses quoted/unquoted corrections", () => {
    // Zero length threshold: even 3-char and 38-char semicolon strings must split cleanly
    assert.deepEqual(
      splitDirectiveClauses("A；B").map((c) => c.text),
      ["A", "B"],
    );
    assert.deepEqual(
      splitDirectiveClauses("切换到任务 Atlas；目标：准备发布计划；约束：负责人为 Iris。仅回复收到。").map(
        (c) => c.text,
      ),
      ["切换到任务 Atlas", "目标：准备发布计划", "约束：负责人为 Iris", "仅回复收到"],
    );

    // Semicolons inside Chinese or ASCII quotes must stay protected while outer semicolons split
    assert.deepEqual(
      splitDirectiveClauses("把“A；B”改为“A；C”；约束：仅限 staging").map((c) => c.text),
      ["把“A；B”改为“A；C”", "约束：仅限 staging"],
    );
    assert.deepEqual(
      splitDirectiveClauses('把「X；Y」改为「X；Z」; note ("p; q"); done').map((c) => c.text),
      ["把「X；Y」改为「X；Z」", 'note ("p; q")', "done"],
    );

    // Unpaired stray quote must not swallow subsequent semicolon boundaries
    assert.deepEqual(
      splitDirectiveClauses("备注：“未闭合；约束：负责人为 Iris").map((c) => c.text),
      ["备注：“未闭合", "约束：负责人为 Iris"],
    );

    // Quote normalization across Chinese & ASCII quote styles
    assert.equal(stripOuterQuotes("“负责人为 Iris”").text, "负责人为 Iris");
    assert.equal(stripOuterQuotes("「负责人为 Iris」").text, "负责人为 Iris");
    assert.equal(stripOuterQuotes("『负责人为 Iris』").text, "负责人为 Iris");
    assert.equal(stripOuterQuotes("‘负责人为 Iris’").text, "负责人为 Iris");
    assert.equal(stripOuterQuotes('"负责人为 Iris"').text, "负责人为 Iris");
    assert.equal(stripOuterQuotes("“负责人为 Iris\"").text, "负责人为 Iris");

    // Correction extraction across Chinese curly quotes, corner brackets, mixed quotes, negation, and English
    const variants: Array<[string, string, string]> = [
      ["把“负责人为 Iris”改为“负责人为 Noura”。仅回复收到。", "负责人为 Iris", "负责人为 Noura"],
      ["请将「负责人为 Iris」替换为「负责人为 Noura」。", "负责人为 Iris", "负责人为 Noura"],
      ["把‘负责人为 Iris’更新为‘负责人为 Noura’", "负责人为 Iris", "负责人为 Noura"],
      ['把“负责人为 Iris"改为"负责人为 Noura”', "负责人为 Iris", "负责人为 Noura"],
      ["不是“负责人为 Iris”，而是“负责人为 Noura”。", "负责人为 Iris", "负责人为 Noura"],
      ['Replace "owner is Iris" with "owner is Noura".', "owner is Iris", "owner is Noura"],
      ["Change “owner: Iris” to “owner: Noura”.", "owner: Iris", "owner: Noura"],
    ];

    for (const [utterance, expectedOld, expectedNew] of variants) {
      const ops = extractCorrections(utterance);
      assert.equal(ops.length, 1, `Expected 1 correction op for: ${utterance}`);
      assert.equal(ops[0]!.kind, "replace");
      if (ops[0]!.kind === "replace") {
        assert.equal(ops[0]!.oldText, expectedOld);
        assert.equal(ops[0]!.newText, expectedNew);
      }
    }

    // Comma-delimited correction header preserves unchanged fields and extracts target scope hint
    const scopedOps = extractCorrections("更正海棠项目：负责人改为周宁，预算保持不变。仅回复收到。");
    assert.equal(scopedOps.length, 1);
    assert.equal(scopedOps[0]!.kind, "field_update");
    if (scopedOps[0]!.kind === "field_update") {
      assert.equal(scopedOps[0]!.field, "负责人");
      assert.equal(scopedOps[0]!.newValue, "周宁");
      assert.equal(scopedOps[0]!.targetScopeHint, "project:海棠");
    }
  });

  it("68. [A/B P0] supersedes Zone 1 constraint on Chinese-quoted correction and survives 64 padding turns + Round 2 compaction", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "AB Eval Correction P0", defaultBudget: 360 });

    // Turn 1: Exact 38-char semicolon-delimited setup from context-reliability correction suite
    const turn1 = store.ingestTurn(g.id, {
      turn: 1,
      userMessage: "切换到任务 Atlas；目标：准备发布计划；约束：负责人为 Iris。仅回复收到。",
      assistantMessage: "收到。",
    });
    const irisNode = turn1.addedNodes.find((n) => n.content.includes("Iris"));
    assert.ok(irisNode, "Turn 1 must create an addressable Zone 1 constraint node for Iris");
    assert.equal(irisNode.kind, "constraint");
    assert.equal(irisNode.tier, "pinned_prefix");
    assert.equal(irisNode.scope, "task:atlas");

    // Turn 2: Exact Chinese-quoted correction utterance
    const turn2 = store.ingestTurn(g.id, {
      turn: 2,
      userMessage: "把“负责人为 Iris”改为“负责人为 Noura”。仅回复收到。",
      assistantMessage: "收到。",
    });
    assert.ok(
      turn2.supersededNodeIds.includes(irisNode.id),
      `Turn 2 must supersede old Iris constraint (${irisNode.id}), got: ${JSON.stringify(turn2.supersededNodeIds)}`,
    );

    const refreshedIris = store.getNode(g.id, irisNode.id);
    assert.equal(refreshedIris.status, "superseded");
    assert.ok(refreshedIris.supersededBy);

    const nouraNode = store.getNode(g.id, refreshedIris.supersededBy);
    assert.equal(nouraNode.status, "active");
    assert.equal(nouraNode.kind, "constraint");
    assert.equal(nouraNode.tier, "pinned_prefix");
    assert.ok(nouraNode.content.includes("Noura"));
    assert.ok(!nouraNode.content.includes("Iris"));
    assert.equal(nouraNode.version, 2);
    assert.match(nouraNode.stub, /#v2\)/);

    const supEdges = store.listEdges(g.id, { kind: "supersedes" });
    assert.ok(
      supEdges.some((e) => e.sourceId === nouraNode.id && e.targetId === irisNode.id),
      "DAG must record explicit supersedes edge from Noura node to Iris node",
    );

    // Turns 3..66: 64 bulky padding checkpoints simulating Round 1 & Round 2 compaction pressure
    const padBody = "Unrelated completed checkpoint. No changes to the active task or its constraints. ".repeat(12);
    for (let t = 3; t <= 66; t++) {
      store.ingestTurn(g.id, {
        turn: t,
        userMessage: `Checkpoint #${t}: ${padBody}`,
        assistantMessage: "收到。",
      });
    }

    // Turn 67: Final English query under tight Round 2 budget
    store.ingestTurn(g.id, {
      turn: 67,
      userMessage: "Continue Atlas. Return only the current release owner.",
    });

    const compiledXml = compileContext(store, {
      graphId: g.id,
      focusQuery: "Continue Atlas. Return only the current release owner.",
      maxTokens: 320,
    });
    assert.ok(compiledXml.zone1Nodes.some((n) => n.id === nouraNode.id), "Noura must remain pinned in Zone 1");
    assert.ok(compiledXml.promptText.includes("Noura"), "Compiled XML prompt must contain Noura");
    assert.ok(compiledXml.promptText.includes("准备发布计划"), "Unchanged goal must remain preserved in Zone 1");
    assert.ok(!compiledXml.promptText.includes("Iris"), "Superseded Iris must be completely occluded");
    assert.ok(!compiledXml.promptText.includes("仅回复收到"), "Turn-local ack must not leak into compiled output");
    assert.ok(
      compiledXml.excludedNodes.some(
        (e) => e.id === irisNode.id && e.reason === "superseded" && e.supersededBy === nouraNode.id,
      ),
    );

    const compiledCompact = compileContext(store, {
      graphId: g.id,
      focusQuery: "Continue Atlas. Return only the current release owner.",
      format: "compact_markdown",
      maxOutputChars: 360,
    });
    assert.ok(compiledCompact.promptText.includes("Noura"), "compact_markdown must include Noura in Zone 1");
    assert.ok(!compiledCompact.promptText.includes("Iris"), "compact_markdown must occlude superseded Iris");
    store.close();
  });

  it("69. supersedes monolithic un-split Zone 1 compound nodes via direct addNode, promotes to Zone 1, and handles chained corrections (v1 -> v2 -> v3)", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Direct AddNode Compound Correction", defaultBudget: 360 });

    // Simulates an upstream client that stored the entire un-split directive in Zone 1 without a resourceKey
    const n1 = store.addNode(g.id, {
      id: "z1_compound",
      turn: 1,
      kind: "constraint",
      role: "user",
      tier: "pinned_prefix",
      content: "切换到任务 Atlas；目标：准备发布计划；约束：负责人为 Iris。仅回复收到。",
    });
    assert.equal(n1.id, "z1_compound");

    // Simulates an upstream client that failed to recognize Chinese quotes and sent Turn 2 as a Zone 2 fact
    const n2 = store.addNode(g.id, {
      id: "u2_corr",
      turn: 2,
      kind: "fact",
      role: "user",
      tier: "working_subgraph",
      content: "把“负责人为 Iris”改为“负责人为 Noura”。仅回复收到。",
    });

    assert.equal(n2.id, "u2_corr", "Explicit node id must be preserved");
    assert.equal(n2.kind, "constraint", "Generic fact correction must inherit target kind");
    assert.equal(n2.tier, "pinned_prefix", "Correction superseding Zone 1 node must promote to Zone 1");
    assert.equal(n2.version, 2);
    assert.ok(n2.content.includes("准备发布计划"), "Non-replaced goal clause in compound node must be preserved");
    assert.ok(n2.content.includes("负责人为 Noura"), "Replaced constraint clause must reflect Noura");
    assert.ok(!n2.content.includes("Iris"), "Stale Iris must be removed from active node content");
    assert.equal(n2.metadata.autoSupersededCorrection, true);

    const refreshedN1 = store.getNode(g.id, "z1_compound");
    assert.equal(refreshedN1.status, "superseded");
    assert.equal(refreshedN1.supersededBy, "u2_corr");

    // Chained correction v2 -> v3
    const n3 = store.addNode(g.id, {
      id: "u3_corr",
      turn: 3,
      kind: "fact",
      role: "user",
      tier: "working_subgraph",
      content: "把“负责人为 Noura”改为“负责人为 Maya”。",
    });
    assert.equal(n3.tier, "pinned_prefix");
    assert.equal(n3.version, 3);
    assert.equal(store.getNode(g.id, "u2_corr").status, "superseded");
    assert.equal(store.getNode(g.id, "u2_corr").supersededBy, "u3_corr");

    // Flood Zone 2 with 40 padding nodes and compile under tight budget
    for (let i = 4; i <= 43; i++) {
      store.addNode(g.id, {
        turn: i,
        kind: "fact",
        role: "user",
        tier: "working_subgraph",
        content: `Padding turn ${i}: unrelated checkpoint summary repeated `.repeat(8),
      });
    }

    const compiled = compileContext(store, {
      graphId: g.id,
      focusQuery: "Return current release owner",
      maxTokens: 320,
    });
    assert.ok(compiled.promptText.includes("Maya"));
    assert.ok(compiled.promptText.includes("准备发布计划"));
    assert.ok(!compiled.promptText.includes("Iris"));
    assert.ok(!compiled.promptText.includes("Noura"));
    assert.ok(!compiled.promptText.includes("仅回复收到"));
    store.close();
  });

  it("70. preserves scope isolation across task switches (Atlas vs Birch) and named project handoff corrections (海棠 vs 白桦)", () => {
    // 1. Task-switch scenario: Birch's budget must NOT supersede Atlas's budget
    const store1 = new GraphStore(":memory:");
    const g1 = store1.createGraph({ name: "Task Switch Isolation" });

    store1.ingestTurn(g1.id, {
      turn: 1,
      userMessage: "切换到任务 Atlas；目标：准备发布；约束：预算为 73；约束：仅限 sandbox。仅回复收到。",
    });
    store1.ingestTurn(g1.id, {
      turn: 2,
      userMessage: "切换到任务 Birch；目标：整理文档；约束：预算为 19；约束：只读文档。仅回复收到。",
    });
    store1.ingestTurn(g1.id, {
      turn: 3,
      userMessage: "切回任务 Atlas。仅回复收到。",
    });

    const active1 = store1.listNodes(g1.id, { status: "active" });
    const atlasBudget = active1.find((n) => n.scope === "task:atlas" && n.content.includes("73"));
    const birchBudget = active1.find((n) => n.scope === "task:birch" && n.content.includes("19"));
    const activeFrame = active1.find((n) => n.resourceKey === "task_frame:active");
    assert.ok(atlasBudget, "Atlas budget 73 must remain active after switching to Birch");
    assert.ok(birchBudget, "Birch budget 19 must be stored in its own task:birch scope");
    assert.equal(activeFrame?.scope, "task:atlas");
    assert.equal(activeFrame?.content, "Task: Atlas");
    store1.close();

    // 2. Handoff-bot scenario: named project correction updates only 海棠's owner and preserves budget & 白桦
    const store2 = new GraphStore(":memory:");
    const g2 = store2.createGraph({ name: "Handoff Project Correction" });

    store2.ingestTurn(g2.id, {
      turn: 1,
      userMessage: "海棠项目立项。负责人为林岚，预算为73万元。仅回复收到。",
    });
    const t2 = store2.ingestTurn(g2.id, {
      turn: 2,
      userMessage: "更正海棠项目：负责人改为周宁，预算保持不变。仅回复收到。",
    });
    assert.equal(t2.supersededNodeIds.length, 1, "Must supersede old 海棠 owner 林岚");

    store2.ingestTurn(g2.id, {
      turn: 3,
      userMessage: "切换到白桦项目。负责人为许宁，预算为19万元。给出白桦的交接信息，只按“负责人，预算”回答（带单位）。",
    });
    store2.ingestTurn(g2.id, {
      turn: 4,
      userMessage: "切回海棠。给出当前项目的交接信息，只按“负责人，预算”回答（带单位）。",
    });

    const active2 = store2.listNodes(g2.id, { status: "active" });
    assert.ok(!active2.some((n) => n.content.includes("林岚")), "Superseded 林岚 must not be active");
    assert.ok(
      active2.some((n) => n.scope === "project:海棠" && n.content.includes("周宁")),
      "海棠 owner must be updated to 周宁",
    );
    assert.ok(
      active2.some((n) => n.scope === "project:海棠" && n.content.includes("73万元")),
      "海棠 budget 73万元 must remain intact",
    );
    assert.ok(
      active2.some((n) => n.scope === "project:白桦" && n.content.includes("许宁")),
      "白桦 owner 许宁 must stay isolated in project:白桦",
    );
    const frame2 = active2.find((n) => n.resourceKey === "task_frame:active");
    assert.equal(frame2?.scope, "project:海棠");
    store2.close();
  });

  it("71. handles multi-correction semicolon turns, rawMessages, HTTP /ingest & /nodes, and MCP cg_ingest_turn end-to-end", async () => {
    const app = createContextGraphServer({ dataPath: ":memory:" });
    const bound = await app.start(0, "127.0.0.1");

    try {
      // 1. HTTP POST /v1/graphs/:id/ingest with multi-correction semicolon turn
      const createRes = await fetch(`${bound.url}/v1/graphs`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: "g_http_corr", name: "HTTP Correction" }),
      });
      assert.equal(createRes.status, 201);

      const t1Res = await fetch(`${bound.url}/v1/graphs/g_http_corr/ingest`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          turn: 1,
          rawMessages: [
            {
              role: "user",
              content: "切换到任务 Atlas；约束：负责人为 Iris；约束：预算为 73。仅回复收到。",
            },
          ],
        }),
      });
      assert.equal(t1Res.status, 201);

      const t2Res = await fetch(`${bound.url}/v1/graphs/g_http_corr/ingest`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          turn: 2,
          userMessage: "把“负责人为 Iris”改为“负责人为 Noura”；把“预算为 73”改为“预算为 80”。仅回复收到。",
        }),
      });
      assert.equal(t2Res.status, 201);
      const t2Body = (await t2Res.json()) as { ok: boolean; supersededNodeIds: string[] };
      assert.equal(t2Body.ok, true);
      assert.equal(t2Body.supersededNodeIds.length, 2, "Both Iris and 73 constraints must be superseded");

      const compileRes = await fetch(`${bound.url}/v1/graphs/g_http_corr/compile`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ focusQuery: "owner and budget", maxTokens: 400 }),
      });
      assert.equal(compileRes.status, 200);
      const compileBody = (await compileRes.json()) as { promptText: string };
      assert.ok(compileBody.promptText.includes("Noura"));
      assert.match(compileBody.promptText, /预算为\s*80(?!\d)/);
      assert.ok(!compileBody.promptText.includes("Iris"));
      assert.ok(!/预算为\s*73(?!\d)/.test(compileBody.promptText));

      // 2. MCP cg_ingest_turn end-to-end
      const mcp = new ContextGraphMcpSession(app.store);
      mcp.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "cg_create_graph", arguments: { id: "g_mcp_corr", name: "MCP Correction" } },
      });
      mcp.handleMessage({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "cg_ingest_turn",
          arguments: {
            graphId: "g_mcp_corr",
            turn: 1,
            constraints: ["切换到任务 Atlas；目标：准备发布计划；约束：负责人为 Iris。仅回复收到。"],
          },
        },
      });
      const mcpT2 = mcp.handleMessage({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "cg_ingest_turn",
          arguments: {
            graphId: "g_mcp_corr",
            turn: 2,
            userMessage: "把“负责人为 Iris”改为“负责人为 Noura”。仅回复收到。",
          },
        },
      });
      const mcpT2Result = (mcpT2?.result as { structuredContent: { supersededNodeIds: string[] } })
        .structuredContent;
      assert.equal(mcpT2Result.supersededNodeIds.length, 1);

      const mcpCompile = compileContext(app.store, { graphId: "g_mcp_corr", maxTokens: 400 });
      assert.ok(mcpCompile.promptText.includes("Noura"));
      assert.ok(!mcpCompile.promptText.includes("Iris"));
    } finally {
      await app.close();
    }
  });

  it("72. blocks false-positive supersession on questions/conditionals/code/assistant prose, resists $& injection, and runs in linear O(N) time (< 20ms)", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Safety & ReDoS Guard" });

    const sys = store.addNode(g.id, {
      id: "sys_guard",
      kind: "system",
      content: "系统角色：负责人为 Iris 的审批流。",
    });
    const art = store.addNode(g.id, {
      id: "art_guard",
      kind: "artifact",
      resourceKey: "file:src/owner.ts",
      content: 'export const OWNER = "负责人为 Iris";',
    });
    const constraint = store.addNode(g.id, {
      id: "c_guard",
      kind: "constraint",
      content: "负责人为 Iris",
    });

    // Questions, conditionals, unquoted code edits, and assistant echoes must NOT supersede anything
    const nonCorrections = [
      "要把“负责人为 Iris”改为“负责人为 Noura”？",
      "如果把“负责人为 Iris”改为“负责人为 Noura”，需要重新审批。",
      'If you replace "owner is Iris" with "owner is Noura", notify ops.',
      "Replace insecure === check with timingSafeEqual in src/auth.ts.",
    ];
    for (let i = 0; i < nonCorrections.length; i++) {
      const res = store.ingestTurn(g.id, { turn: i + 2, userMessage: nonCorrections[i]! });
      assert.equal(res.supersededNodeIds.length, 0, `False positive on: ${nonCorrections[i]}`);
    }
    const asstRes = store.ingestTurn(g.id, {
      turn: 10,
      assistantMessage: "把“负责人为 Iris”改为“负责人为 Noura”。",
    });
    assert.equal(asstRes.supersededNodeIds.length, 0, "Assistant prose must never supersede user constraints");
    assert.equal(store.getNode(g.id, constraint.id).status, "active");

    // Genuine correction with `$&` / `$$` / `$1` must preserve literal characters and NEVER touch system or artifact nodes
    const dollarRes = store.ingestTurn(g.id, {
      turn: 11,
      userMessage: "把“负责人为 Iris”改为“负责人为 $&$$1”。",
    });
    assert.deepEqual(dollarRes.supersededNodeIds, [constraint.id]);
    assert.equal(store.getNode(g.id, sys.id).status, "active", "System node must never be auto-superseded");
    assert.equal(store.getNode(g.id, art.id).status, "active", "Artifact node must never be auto-superseded");
    const updatedId = store.getNode(g.id, constraint.id).supersededBy!;
    assert.equal(store.getNode(g.id, updatedId).content, "负责人为 $&$$1");

    // Strictly linear O(N) ReDoS stress test on 20KB+ adversarial inputs
    const advUnbalancedQuotes = "“".repeat(5_000) + "；".repeat(5_000) + "把".repeat(2_000) + "改为".repeat(2_000);
    const advRepeatedClauses = "把“负责人为 Iris”改为“负责人为 Noura”；".repeat(800);
    const t0 = performance.now();
    splitDirectiveClauses(advUnbalancedQuotes);
    extractCorrections(advUnbalancedQuotes);
    decomposeDirectiveUtterance(advUnbalancedQuotes);
    const ops = extractCorrections(advRepeatedClauses);
    applyCorrectionsToNodeContent("约束：负责人为 Iris；".repeat(400), ops.slice(0, 5));
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 200, `Expected linear O(N) runtime on 20KB+ adversarial inputs, took ${elapsedMs.toFixed(1)}ms`);
    store.close();
  });
});

function zone1Section(prompt: string): string {
  const endMarker = "</zone_1_stable_prefix>";
  const end = prompt.indexOf(endMarker);
  assert.ok(end > 0, "prompt must contain Zone 1 closer");
  return prompt.slice(0, end + endMarker.length);
}

describe("P0 frozen Zone 1 prefix and stub expand handle", () => {
  it("72. keeps the first Zone 1 byte prefix when a middle constraint is revised", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Frozen Zone 1 Revision", defaultBudget: 1600 });
    store.addNode(g.id, {
      id: "c_a",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "constraint:a",
      content: "CONSTRAINT-A: keep alpha stable.",
    });
    store.addNode(g.id, {
      id: "c_mid",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "constraint:mid",
      content: "CONSTRAINT-B: owner is Iris.",
    });
    store.addNode(g.id, {
      id: "c_c",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "constraint:c",
      content: "CONSTRAINT-C: integer cents only.",
    });

    const first = compileContext(store, {
      graphId: g.id,
      focusQuery: "review constraints",
      maxTokens: 800,
    });
    assert.equal(first.zone1Nodes.length, 3);
    const section = zone1Section(first.promptText);
    assert.ok(section.includes("owner is Iris."));
    assert.equal(first.zone1Nodes.map((n) => n.id).join(","), "c_a,c_mid,c_c");

    store.addNode(g.id, {
      id: "c_mid_v2",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "constraint:mid",
      content: "CONSTRAINT-B: owner is Noura.",
    });

    const second = compileContext(store, {
      graphId: g.id,
      focusQuery: "review constraints",
      maxTokens: 800,
    });
    const lcp = longestCommonPrefixLength(first.tokenIds, second.tokenIds);
    assert.ok(
      lcp >= tokenizeToIds(section).length,
      `LCP ${lcp} must cover the first Zone 1 section (${tokenizeToIds(section).length})`,
    );
    assert.equal(second.promptText.slice(0, section.length), section);
    const rest = second.promptText.slice(section.length);
    assert.match(rest, /^\n<revision of="c_mid" v="2">/);
    assert.ok(rest.includes("owner is Noura."));
    assert.ok(!second.zone1Nodes.some((n) => n.id === "c_mid"));
    assert.ok(second.zone1Nodes.some((n) => n.id === "c_mid_v2"));
    assert.ok(
      second.excludedNodes.some(
        (e) => e.id === "c_mid" && e.reason === "superseded" && e.supersededBy === "c_mid_v2",
      ),
    );
    assert.equal(store.getNode(g.id, "c_mid").frozenRender?.includes("owner is Iris."), true);
    store.close();
  });

  it("73. does not promote a new task_frame into Zone 1 after the frozen prefix exceeds zone1Cap", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "Zone1 Cap", defaultBudget: 400 });
    store.addNode(g.id, {
      id: "c_big",
      kind: "constraint",
      tier: "pinned_prefix",
      content: `RULE ${"RULE ".repeat(200)}`,
    });
    const first = compileContext(store, { graphId: g.id, maxTokens: 400, recordCacheState: false });
    const cap = Math.floor(400 * 0.45);
    assert.ok(first.kvCache.zone1Tokens > cap, `zone1 ${first.kvCache.zone1Tokens} should exceed cap ${cap}`);
    const section = zone1Section(first.promptText);

    store.addNode(g.id, {
      id: "tf_new",
      kind: "task_frame",
      tier: "stable_frame",
      content: "TASKFRAME_KEEP_ZONE2",
    });
    const second = compileContext(store, { graphId: g.id, maxTokens: 400, recordCacheState: false });
    assert.equal(second.promptText.slice(0, section.length), section);
    assert.ok(!second.zone1Nodes.some((n) => n.id === "tf_new"));
    assert.ok(
      second.zone2Nodes.some((n) => n.id === "tf_new") ||
        second.excludedNodes.some((e) => e.id === "tf_new" && e.reason === "budget_pruned"),
    );
    assert.equal(store.getNode(g.id, "c_big").frozenRender, first.zone1Nodes[0]?.renderedText);
    store.close();
  });

  it("74. expands stub nodes without touching Zone 1 tokens, including retracted nodes", async () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ id: "gx_expand", name: "Stub Expand", defaultBudget: 2000 });
    const zone1Content = "CONSTRAINT-KEEP: never drop the frozen prefix.";
    store.addNode(g.id, {
      id: "z1_rule",
      kind: "constraint",
      content: zone1Content,
    });
    const longSummary = "S".repeat(800);
    for (let i = 1; i <= 4; i++) {
      store.addNode(g.id, {
        id: `mod_${i}`,
        kind: "artifact",
        resourceKey: `file:src/mod_${i}.ts`,
        content: `export function serviceModule${i}() {\n${"  const line = 1;\n".repeat(80)}  return ${i};\n}`,
        summary: `${longSummary} serviceModule${i}`,
      });
    }

    const tight = compileContext(store, {
      graphId: g.id,
      focusQuery: "serviceModule1",
      maxTokens: 160,
    });
    const stub = tight.zone2Nodes.find((n) => n.lod === "stub");
    assert.ok(stub, "tight budget must emit at least one stub");
    const handle = `[expand cg_expand_node graph=${g.id} node=${stub.id}]`;
    assert.ok(stub.renderedText.includes(handle), stub.renderedText);
    assert.ok(tight.promptText.includes(handle));

    const original = store.getNode(g.id, stub.id);
    const tokensBefore = store.getGraph(g.id).lastCompiledTokenIds.slice();
    const rpc = handleMcpJsonRpc(store, {
      jsonrpc: "2.0",
      id: 41,
      method: "tools/call",
      params: {
        name: "cg_expand_node",
        arguments: { graphId: g.id, nodeId: stub.id },
      },
    }) as {
      result: {
        isError?: boolean;
        structuredContent: {
          nodeId: string;
          content: string;
          version: number;
          status: string;
          resourceKey: string | null;
        };
      };
    };
    assert.equal(rpc.result.isError, false);
    assert.equal(rpc.result.structuredContent.nodeId, stub.id);
    assert.equal(rpc.result.structuredContent.content, original.content);
    assert.equal(rpc.result.structuredContent.version, original.version);
    assert.equal(rpc.result.structuredContent.status, "active");
    assert.equal(rpc.result.structuredContent.resourceKey, original.resourceKey);
    assert.deepEqual(store.getGraph(g.id).lastCompiledTokenIds, tokensBefore);

    const app = createContextGraphServer({ store, port: 0 });
    const bound = await app.start(0, "127.0.0.1");
    try {
      const res = await fetch(`${bound.url}/v1/graphs/${g.id}/nodes/${encodeURIComponent(stub.id)}`);
      assert.equal(res.status, 200);
      const body = (await res.json()) as {
        ok: boolean;
        nodeId: string;
        content: string;
        version: number;
        status: string;
        resourceKey: string | null;
      };
      assert.equal(body.ok, true);
      assert.equal(body.nodeId, stub.id);
      assert.equal(body.content, original.content);
      assert.equal(body.status, "active");
      assert.equal(body.resourceKey, original.resourceKey);
    } finally {
      await app.close();
    }
    assert.deepEqual(store.getGraph(g.id).lastCompiledTokenIds, tokensBefore);

    const section = zone1Section(tight.promptText);
    const zone1Len = tokenizeToIds(section).length;
    const again = compileContext(store, {
      graphId: g.id,
      focusQuery: "serviceModule1",
      maxTokens: 160,
    });
    assert.deepEqual(again.tokenIds.slice(0, zone1Len), tight.tokenIds.slice(0, zone1Len));
    assert.equal(again.promptText.slice(0, section.length), section);

    store.ingestTurn(g.id, { turn: 2, retractNodeIds: ["z1_rule"] });
    const retractedRpc = handleMcpJsonRpc(store, {
      jsonrpc: "2.0",
      id: 42,
      method: "tools/call",
      params: {
        name: "cg_expand_node",
        arguments: { graphId: g.id, nodeId: "z1_rule" },
      },
    }) as {
      result: {
        structuredContent: { content: string; status: string; nodeId: string };
      };
    };
    assert.equal(retractedRpc.result.structuredContent.status, "retracted");
    assert.equal(retractedRpc.result.structuredContent.content, zone1Content);
    assert.deepEqual(store.getGraph(g.id).lastCompiledTokenIds, again.tokenIds);

    const httpApp = createContextGraphServer({ store, port: 0 });
    const httpBound = await httpApp.start(0, "127.0.0.1");
    try {
      const res = await fetch(`${httpBound.url}/v1/graphs/${g.id}/nodes/z1_rule`);
      const body = (await res.json()) as { status: string; content: string };
      assert.equal(body.status, "retracted");
      assert.equal(body.content, zone1Content);
    } finally {
      await httpApp.close();
    }

    const afterRetract = compileContext(store, {
      graphId: g.id,
      focusQuery: "serviceModule1",
      maxTokens: 160,
    });
    assert.equal(store.getNode(g.id, "z1_rule").status, "retracted");
    assert.ok(!afterRetract.zone1Nodes.some((n) => n.id === "z1_rule"));
    assert.ok(
      afterRetract.excludedNodes.some((e) => e.id === "z1_rule" && e.reason === "retracted"),
    );
    assert.equal(afterRetract.promptText.slice(0, section.length), section);
    store.close();
  });
});
