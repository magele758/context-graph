import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  ContextGraphError,
  GraphStore,
  compileContext,
  isNodeInTemporalWindow,
  validateCompileOptions,
  type CompileResult,
} from "./index.ts";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function withMockNow<T>(
  initialMs: number,
  fn: (advanceMs: (deltaMs: number) => void) => Promise<T>,
): Promise<T> {
  const RealDate = globalThis.Date;
  let nowMs = initialMs;
  const MockDate = new Proxy(RealDate, {
    construct(target, argArray, newTarget) {
      if (argArray.length === 0) {
        return new target(nowMs);
      }
      return Reflect.construct(target, argArray, newTarget);
    },
    apply() {
      return new RealDate(nowMs).toString();
    },
    get(target, prop, receiver) {
      if (prop === "now") return () => nowMs;
      return Reflect.get(target, prop, receiver);
    },
  });
  globalThis.Date = MockDate;
  try {
    return await fn((deltaMs: number) => {
      nowMs += deltaMs;
    });
  } finally {
    globalThis.Date = RealDate;
  }
}

function zone1Section(promptText: string): string {
  const start = promptText.indexOf("<zone_1_stable_prefix>");
  const endTag = "</zone_1_stable_prefix>";
  const end = promptText.indexOf(endTag);
  assert.ok(start >= 0 && end > start, "promptText must contain zone_1_stable_prefix");
  return promptText.slice(start, end + endTag.length);
}

function compiledNodeIds(res: CompileResult): string[] {
  return [...res.zone1Nodes, ...res.zone2Nodes].map((n) => n.id).sort();
}

function assertPartitionInvariant(res: CompileResult): void {
  assert.equal(
    res.diagnostics.activeCandidates +
      (res.diagnostics.aclFilteredCount ?? 0) +
      (res.diagnostics.temporalFilteredCount ?? 0) +
      res.diagnostics.supersededOccluded +
      res.diagnostics.retractedPruned,
    res.diagnostics.totalGraphNodes,
    "diagnostics counts must form an exact partition of totalGraphNodes",
  );
}

const ACL_ENV_KEYS = [
  "CG_STRICT_CODING_AGENT_MODE",
  "CG_PRIVATE_SCOPES",
  "CG_DENY_SCOPES",
] as const;

function saveAndClearAclEnv(): () => void {
  const saved = new Map<string, string | undefined>();
  for (const key of ACL_ENV_KEYS) {
    saved.set(key, process.env[key]);
    delete process.env[key];
  }
  return () => {
    for (const key of ACL_ENV_KEYS) {
      const prev = saved.get(key);
      if (prev === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = prev;
      }
    }
  };
}

function assertNoLeakage(
  res: CompileResult,
  forbiddenSubstrings: readonly string[],
  forbiddenNodeIds: readonly string[],
  options?: { allowExcludedIds?: boolean },
): void {
  const forbiddenTexts = [...forbiddenSubstrings, ...forbiddenNodeIds];
  for (const token of forbiddenTexts) {
    assert.ok(
      !res.promptText.includes(token),
      `promptText must not leak '${token}'`,
    );
    assert.equal(
      res.messages.some((m) => m.content.includes(token)),
      false,
      `messages must not leak '${token}'`,
    );
    assert.equal(
      res.agentLoopMessages.some((m) => m.parts.some((p) => p.text.includes(token))),
      false,
      `agentLoopMessages must not leak '${token}'`,
    );
    assert.equal(
      res.conflicts.some(
        (c) =>
          c.sourceNodeId.includes(token) ||
          c.targetNodeId.includes(token) ||
          c.sourceExcerpt.includes(token) ||
          c.targetExcerpt.includes(token),
      ),
      false,
      `conflicts must not leak '${token}'`,
    );
  }
  for (const id of forbiddenNodeIds) {
    assert.equal(
      res.zone1Nodes.some((n) => n.id === id),
      false,
      `zone1Nodes must not contain '${id}'`,
    );
    assert.equal(
      res.zone2Nodes.some((n) => n.id === id),
      false,
      `zone2Nodes must not contain '${id}'`,
    );
    assert.equal(
      res.agentLoopMessages.some((m) => m.id === id),
      false,
      `agentLoopMessages must not contain id '${id}'`,
    );
    assert.equal(
      res.conflicts.some((c) => c.sourceNodeId === id || c.targetNodeId === id),
      false,
      `conflicts must not reference '${id}'`,
    );
    if (!options?.allowExcludedIds) {
      assert.equal(
        res.excludedNodes.some((e) => e.id === id || e.supersededBy === id),
        false,
        `excludedNodes must not leak hidden node id '${id}'`,
      );
    }
  }
}

describe("Context Graph v0.3 Compiler — Pre-PPR ACL & Bi-Temporal Compilation", () => {
  it("1. enforces viewerScopes ACL filtering for undefined, empty, wildcard, and intersecting scopes", () => {
    const store = new GraphStore(":memory:");
    const graph = store.createGraph({ name: "acl-visibility" });

    store.addNode(graph.id, {
      id: "pub_constraint",
      kind: "constraint",
      tier: "pinned_prefix",
      content: "PUBLIC_RULE: always log request IDs.",
      aclScopes: [],
    });
    store.addNode(graph.id, {
      id: "core_fact",
      kind: "fact",
      content: "CORE_FACT: primary DB runs Postgres 16.",
      aclScopes: ["team:core"],
    });
    store.addNode(graph.id, {
      id: "shared_fact",
      kind: "fact",
      content: "SHARED_FACT: deploy window is Tuesday UTC.",
      aclScopes: ["team:core", "team:ops"],
    });
    store.addNode(graph.id, {
      id: "secret_fact",
      kind: "fact",
      content: "SECRET_FACT: root signing key lives in HSM-9.",
      aclScopes: ["team:secret"],
    });
    store.addNode(graph.id, {
      id: "secret_constraint",
      kind: "constraint",
      tier: "pinned_prefix",
      content: "SECRET_RULE: never disclose HSM-9 serial.",
      aclScopes: ["team:secret"],
    });

    // 1a. Omitted viewerScopes => unrestricted backward-compatible compile
    const unrestricted = compileContext(store, {
      graphId: graph.id,
      recordCacheState: false,
    });
    assert.equal(unrestricted.diagnostics.aclFilteredCount, 0);
    assert.equal(unrestricted.diagnostics.temporalFilteredCount, 0);
    assert.equal(unrestricted.diagnostics.activeCandidates, 5);
    assert.ok(unrestricted.promptText.includes("SECRET_FACT"));
    assert.ok(unrestricted.promptText.includes("SECRET_RULE"));

    // 1b. Empty viewerScopes => public-only view
    const publicOnly = compileContext(store, {
      graphId: graph.id,
      viewerScopes: [],
      recordCacheState: false,
    });
    assert.equal(publicOnly.diagnostics.aclFilteredCount, 4);
    assert.equal(publicOnly.diagnostics.activeCandidates, 1);
    assert.deepEqual(
      publicOnly.zone1Nodes.map((n) => n.id),
      ["pub_constraint"],
    );
    assert.deepEqual(publicOnly.zone2Nodes, []);
    assert.ok(!publicOnly.promptText.includes("CORE_FACT"));
    assert.ok(!publicOnly.promptText.includes("SHARED_FACT"));
    assert.ok(!publicOnly.promptText.includes("SECRET_FACT"));
    assert.ok(!publicOnly.promptText.includes("SECRET_RULE"));
    // Hidden nodes must never leak IDs or resourceKeys into excludedNodes
    assert.equal(publicOnly.excludedNodes.length, 0);

    // 1c. Scoped viewer => public + intersecting scopes only
    const coreView = compileContext(store, {
      graphId: graph.id,
      viewerScopes: ["team:core"],
      recordCacheState: false,
    });
    assert.equal(coreView.diagnostics.aclFilteredCount, 2);
    assert.equal(coreView.diagnostics.activeCandidates, 3);
    assert.deepEqual(
      coreView.zone1Nodes.map((n) => n.id),
      ["pub_constraint"],
    );
    assert.deepEqual(
      coreView.zone2Nodes.map((n) => n.id).sort(),
      ["core_fact", "shared_fact"],
    );
    assert.ok(!coreView.promptText.includes("SECRET_FACT"));
    assert.ok(!coreView.promptText.includes("SECRET_RULE"));
    assert.ok(!coreView.promptText.includes("HSM-9"));
    assert.ok(
      !coreView.messages.some((m) => m.content.includes("SECRET_") || m.content.includes("HSM-9")),
    );
    assert.ok(
      !coreView.agentLoopMessages.some((m) =>
        m.parts.some((p) => p.text.includes("SECRET_") || p.text.includes("HSM-9")),
      ),
    );
    // Hidden nodes must never leak IDs or resourceKeys into excludedNodes
    assert.equal(
      coreView.excludedNodes.some((e) => e.id === "secret_constraint" || e.id === "secret_fact"),
      false,
    );

    // 1d. Wildcard viewerScopes => full access
    const wildcardView = compileContext(store, {
      graphId: graph.id,
      viewerScopes: ["*"],
      recordCacheState: false,
    });
    assert.equal(wildcardView.diagnostics.aclFilteredCount, 0);
    assert.equal(wildcardView.diagnostics.activeCandidates, 5);
    assert.ok(wildcardView.promptText.includes("SECRET_FACT"));
    assert.ok(wildcardView.promptText.includes("SECRET_RULE"));
    store.close();
  });

  it("2. strictly filters ACL-restricted nodes pre-PPR with zero score, closure, conflict, or supersession leakage", () => {
    const buildBaseGraph = (store: GraphStore) => {
      const g = store.createGraph({ id: "g_equiv", name: "pre-ppr-equivalence" });
      store.addNode(g.id, {
        id: "sys_pub",
        kind: "system",
        content: "Public system instructions.",
        aclScopes: [],
      });
      store.addNode(g.id, {
        id: "pub_a",
        kind: "fact",
        turn: 1,
        salience: 0.6,
        content: "Database migration checklist for billing tables.",
        aclScopes: [],
      });
      store.addNode(g.id, {
        id: "pub_b",
        kind: "fact",
        turn: 1,
        salience: 0.6,
        content: "Structured JSON logging format for worker services.",
        aclScopes: [],
      });
      store.addNode(g.id, {
        id: "pub_obs",
        kind: "observation",
        turn: 1,
        salience: 0.5,
        content: "Observed 12ms p95 latency on health endpoint.",
        aclScopes: [],
      });
      return g.id;
    };

    // Graph 1: includes adversarial high-salience, high-turn, edge-linked, conflict-linked,
    // summary-covering, failure-cited restricted nodes
    const storeWithSecrets = new GraphStore(":memory:");
    const g1 = buildBaseGraph(storeWithSecrets);
    storeWithSecrets.addNode(g1, {
      id: "secret_hub",
      kind: "decision",
      turn: 99,
      salience: 1.0,
      content: "Database migration secret override with billing priority boost.",
      aclScopes: ["team:secret"],
      dependsOn: ["pub_b"],
      conflictsWith: ["pub_a"],
      metadata: { unresolvedFailure: true },
    });
    storeWithSecrets.addEdge(g1, {
      sourceId: "pub_a",
      targetId: "secret_hub",
      kind: "depends_on",
    });
    storeWithSecrets.addNode(g1, {
      id: "secret_summary",
      kind: "summary",
      turn: 99,
      salience: 1.0,
      content: "Confidential rollup of observations.",
      aclScopes: ["team:secret"],
      summarizes: ["pub_obs"],
    });

    // Graph 2: clean public-only twin with ZERO restricted nodes
    const storeClean = new GraphStore(":memory:");
    const g2 = buildBaseGraph(storeClean);

    const compileArgs = {
      focusQuery: "database migration billing",
      focusNodeIds: ["secret_hub"],
      viewerScopes: ["team:public"],
      maxTokens: 2000,
      recordCacheState: false,
    };
    const rWithSecrets = compileContext(storeWithSecrets, { graphId: g1, ...compileArgs });
    const rClean = compileContext(storeClean, { graphId: g2, ...compileArgs });

    // Bit-for-bit identical PPR activation scores, promptText, messages, conflicts, and kvCache
    assert.deepEqual(rWithSecrets.zone1Nodes, rClean.zone1Nodes);
    assert.deepEqual(rWithSecrets.zone2Nodes, rClean.zone2Nodes);
    assert.equal(rWithSecrets.promptText, rClean.promptText);
    assert.deepEqual(rWithSecrets.messages, rClean.messages);
    assert.deepEqual(rWithSecrets.tokenIds, rClean.tokenIds);
    assert.deepEqual(rWithSecrets.conflicts, rClean.conflicts);
    assert.equal(rWithSecrets.conflicts.length, 0);
    assert.deepEqual(rWithSecrets.kvCache, rClean.kvCache);
    assert.equal(rWithSecrets.diagnostics.activeCandidates, rClean.diagnostics.activeCandidates);
    assert.equal(rWithSecrets.diagnostics.aclFilteredCount, 2);
    assert.equal(rClean.diagnostics.aclFilteredCount, 0);
    assert.ok(!rWithSecrets.promptText.includes("secret_hub"));
    assert.ok(!rWithSecrets.promptText.includes("CONFLICT ALERT"));
    assert.ok(rWithSecrets.zone2Nodes.some((n) => n.id === "pub_obs"));

    // Verify supersededBy on excluded public node never leaks hidden successor node id
    const storeSup = new GraphStore(":memory:");
    const gSup = storeSup.createGraph({ name: "superseded-acl-leak-check" });
    storeSup.addNode(gSup.id, {
      id: "doc_v1_pub",
      kind: "fact",
      resourceKey: "doc:spec",
      content: "Public draft v1",
      aclScopes: [],
    });
    storeSup.addNode(gSup.id, {
      id: "doc_v2_secret",
      kind: "fact",
      resourceKey: "doc:spec",
      content: "Classified spec v2",
      aclScopes: ["team:secret"],
    });
    const supView = compileContext(storeSup, {
      graphId: gSup.id,
      viewerScopes: ["team:public"],
      recordCacheState: false,
    });
    const v1Excluded = supView.excludedNodes.find((e) => e.id === "doc_v1_pub");
    assert.ok(v1Excluded);
    assert.equal(v1Excluded.reason, "superseded");
    assert.equal(v1Excluded.supersededBy, null);
    assert.equal(
      supView.excludedNodes.some((e) => e.id === "doc_v2_secret"),
      false,
      "Hidden superseding node ID must never leak into excludedNodes",
    );
    assert.equal(supView.diagnostics.aclFilteredCount, 1);

    storeWithSecrets.close();
    storeClean.close();
    storeSup.close();
  });

  it("3. isolates Zone 1 frozenRender, LOD, chained revisions, and KV-cache state from cross-viewer leakage", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "frozen-acl-isolation", defaultBudget: 1200 });

    store.addNode(g.id, {
      id: "z1_pub",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "rule:public",
      content: "PUBLIC_ZONE1: enforce strict schema validation.",
      aclScopes: [],
    });
    store.addNode(g.id, {
      id: "z1_secret",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "rule:secret",
      content: `SECRET_ZONE1: internal incident war-room token XYZ-999 ${"PAD ".repeat(140)}`,
      aclScopes: ["team:secret"],
    });
    store.addNode(g.id, {
      id: "z1_pub_frame",
      kind: "task_frame",
      tier: "stable_frame",
      content: "PUBLIC_FRAME_DETAIL: full operational checklist with step-by-step verification and rollback notes.",
      summary: "PUBLIC_FRAME_SUMMARY",
      aclScopes: [],
    });
    store.addNode(g.id, {
      id: "z1_secret_replaced",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "rule:transition",
      content: "SECRET_TRANSITION_V1: confidential pre-launch codename.",
      aclScopes: ["team:secret"],
    });

    // Admin compile freezes all Zone 1 blocks; hidden z1_secret fills zone1Cap so z1_pub_frame freezes at summary LOD
    const admin1 = compileContext(store, { graphId: g.id, maxTokens: 400 });
    assert.ok(admin1.promptText.includes("XYZ-999"));
    assert.ok(store.getNode(g.id, "z1_secret").frozenRender?.includes("XYZ-999"));
    assert.ok(store.getNode(g.id, "z1_pub_frame").frozenRender?.includes('lod="summary"'));

    // Chained revision across a hidden root: z1_secret_replaced <- z1_pub_v2 <- z1_pub_v3
    store.addNode(g.id, {
      id: "z1_pub_v2",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "rule:transition",
      content: "PUBLIC_TRANSITION_V2: intermediate launch name.",
      aclScopes: [],
    });
    const admin2 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
    assert.ok(store.getNode(g.id, "z1_pub_v2").frozenRender?.includes('of="z1_secret_replaced"'));

    store.addNode(g.id, {
      id: "z1_pub_v3",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "rule:transition",
      content: "PUBLIC_TRANSITION_V3: final launch name Orion.",
      aclScopes: [],
    });
    const admin3 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
    assert.ok(store.getNode(g.id, "z1_pub_v3").frozenRender?.includes('of="z1_pub_v2"'));
    const admin3Tokens = store.getGraph(g.id).lastCompiledTokenIds.slice();

    // Restricted viewer compiles AFTER Admin:
    // - No secret content, no dangling <revision>, no LOD covert channel, no LCP KV-cache oracle
    const restricted1 = compileContext(store, {
      graphId: g.id,
      viewerScopes: ["team:core"],
      maxTokens: 400,
    });
    assert.ok(restricted1.promptText.includes("PUBLIC_ZONE1"));
    assert.ok(restricted1.promptText.includes("PUBLIC_TRANSITION_V3"));
    assert.ok(!restricted1.promptText.includes("SECRET_ZONE1"));
    assert.ok(!restricted1.promptText.includes("XYZ-999"));
    assert.ok(!restricted1.promptText.includes("SECRET_TRANSITION_V1"));
    assert.ok(!restricted1.promptText.includes("z1_secret_replaced"));
    assert.ok(!restricted1.promptText.includes("<revision "));
    assert.equal(
      restricted1.zone1Nodes.find((n) => n.id === "z1_pub_frame")?.lod,
      "full",
      "hidden pinned_prefix must not cause a covert LOD downgrade on public stable_frame",
    );
    assert.equal(
      restricted1.kvCache.prefixCachedTokens,
      0,
      "scoped viewer must not read Admin's shared lastCompiledTokenIds",
    );
    assert.deepEqual(
      store.getGraph(g.id).lastCompiledTokenIds,
      admin3Tokens,
      "scoped viewer must not overwrite shared lastCompiledTokenIds",
    );
    assert.equal(restricted1.diagnostics.aclFilteredCount, 2);

    // Explicit previousTokenIds still gives scoped viewer full Zone 1 prefix cache hits across Zone 2 turns
    const restrictedSection = zone1Section(restricted1.promptText);
    store.addNode(g.id, {
      id: "z2_turn2",
      kind: "fact",
      content: "Turn 2 working note for team:core.",
      aclScopes: ["team:core"],
    });
    const restricted2 = compileContext(store, {
      graphId: g.id,
      viewerScopes: ["team:core"],
      maxTokens: 1200,
      previousTokenIds: restricted1.tokenIds,
    });
    assert.equal(restricted2.promptText.slice(0, restrictedSection.length), restrictedSection);
    assert.ok(restricted2.kvCache.prefixCachedTokens >= restricted1.kvCache.zone1Tokens - 2);

    // Restricted viewer compiling a newly added successor BEFORE Admin must not corrupt Admin's frozen_render or cache
    store.addNode(g.id, {
      id: "z1_pub_v4",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "rule:transition",
      content: "PUBLIC_TRANSITION_V4: expanded public release.",
      aclScopes: [],
    });
    compileContext(store, { graphId: g.id, viewerScopes: ["team:core"], maxTokens: 1200 });
    assert.equal(
      store.getNode(g.id, "z1_pub_v4").frozenRender,
      null,
      "scoped compile must not write shared frozen_render",
    );
    const admin4 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
    assert.ok(
      admin4.promptText.includes('<revision of="z1_pub_v3" v="4">') ||
        admin4.promptText.includes('<revision of="z1_secret_replaced" v="4">'),
      "Admin compile must still wrap z1_pub_v4 as a frozen revision outside Zone 1",
    );
    assert.ok(admin4.kvCache.prefixCachedTokens >= admin3.kvCache.zone1Tokens - 2);
    store.close();
  });

  it("4. supports bi-temporal valid-time compilation with half-open [validFrom, validTo) and forward-resolved dependencies", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "valid-time-travel", defaultBudget: 2000 });

    const jan = store.addNode(g.id, {
      id: "price_jan",
      turn: 1,
      kind: "fact",
      resourceKey: "pricing:plan",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "Plan costs $10/mo (January tariff).",
    });
    const feb = store.addNode(g.id, {
      id: "price_feb",
      turn: 1,
      kind: "fact",
      resourceKey: "pricing:plan",
      validFrom: "2024-02-01T00:00:00.000Z",
      content: "Plan costs $12/mo (February tariff).",
    });
    const mar = store.addNode(g.id, {
      id: "price_mar",
      turn: 1,
      kind: "fact",
      resourceKey: "pricing:plan",
      validFrom: "2024-03-01T00:00:00.000Z",
      content: "Plan costs $15/mo (March tariff).",
    });
    store.addNode(g.id, {
      id: "promo_jan",
      turn: 1,
      kind: "fact",
      validFrom: "2024-01-01T00:00:00.000Z",
      validTo: "2024-01-20T00:00:00.000Z",
      content: "New-year 20% discount code.",
    });
    store.addNode(g.id, {
      id: "invoice_decision",
      turn: 2,
      kind: "decision",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "Calculate invoices using the active pricing plan.",
      dependsOn: [jan.id],
    });
    store.addNode(g.id, {
      id: "retracted_rumor",
      turn: 1,
      kind: "fact",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "RUMOR: free tier deprecated.",
    });
    store.updateNode(g.id, "retracted_rumor", { status: "retracted" });

    // Before all validFrom timestamps => empty active set
    const dec2023 = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2023-12-15T00:00:00.000Z",
    });
    assert.equal(dec2023.diagnostics.activeCandidates, 0);
    assert.equal(dec2023.diagnostics.temporalFilteredCount, 6);
    assert.equal(
      dec2023.excludedNodes.filter((e) => e.reason === "out_of_temporal_window").length,
      6,
    );

    // Mid-January => superseded price_jan is active, promo_jan active, feb/mar out of window, retracted stays retracted
    const midJan = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-01-15T00:00:00.000Z",
      focusNodeIds: ["invoice_decision"],
    });
    const midJanIds = new Set(midJan.zone2Nodes.map((n) => n.id));
    assert.ok(midJanIds.has(jan.id), "price_jan should be active on 2024-01-15");
    assert.ok(midJanIds.has("promo_jan"), "promo_jan should be active before validTo");
    assert.ok(midJanIds.has("invoice_decision"));
    assert.ok(!midJanIds.has(feb.id));
    assert.ok(!midJanIds.has(mar.id));
    assert.ok(!midJanIds.has("retracted_rumor"));
    assert.ok(midJan.promptText.includes("January tariff"));
    assert.ok(!midJan.promptText.includes("February tariff"));
    assert.ok(!midJan.promptText.includes("RUMOR"));
    assert.equal(midJan.diagnostics.temporalFilteredCount, 2);
    assert.equal(midJan.diagnostics.retractedPruned, 1);
    assert.ok(
      midJan.excludedNodes.some((e) => e.id === feb.id && e.reason === "out_of_temporal_window"),
    );
    assert.ok(
      midJan.excludedNodes.some(
        (e) => e.id === "retracted_rumor" && e.reason === "retracted",
      ),
    );

    // Exact boundary 2024-02-01T00:00:00.000Z (and equivalent +08:00 offset) => half-open excludes jan, includes feb!
    const exactFebUtc = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-02-01T00:00:00.000Z",
      focusNodeIds: ["invoice_decision"],
    });
    const exactFebTz = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-02-01T08:00:00+08:00",
      focusNodeIds: ["invoice_decision"],
    });
    const febIds = new Set(exactFebUtc.zone2Nodes.map((n) => n.id));
    assert.ok(febIds.has(feb.id), "price_feb must be active at its exact validFrom");
    assert.ok(!febIds.has(jan.id), "price_jan must be excluded at its exact validTo");
    assert.ok(!febIds.has("promo_jan"), "expired promo_jan must be excluded");
    assert.ok(!febIds.has(mar.id));
    // Verify depends_on chain (invoice_decision -> price_jan) forward-resolved to price_feb in Feb!
    assert.ok(
      exactFebUtc.zone2Nodes.some((n) => n.id === feb.id && n.pulledByClosure),
      "invoice_decision dependency on price_jan should forward-resolve to price_feb in Feb",
    );
    assert.equal(exactFebUtc.promptText, exactFebTz.promptText);

    // Mid-March => price_mar active, jan & feb out_of_temporal_window
    const midMar = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-03-15T00:00:00.000Z",
      focusNodeIds: ["invoice_decision"],
    });
    const marIds = new Set(midMar.zone2Nodes.map((n) => n.id));
    assert.ok(marIds.has(mar.id));
    assert.ok(!marIds.has(jan.id));
    assert.ok(!marIds.has(feb.id));
    assert.ok(midMar.promptText.includes("March tariff"));

    // Direct helper check
    assert.equal(
      isNodeInTemporalWindow(store.getNode(g.id, jan.id), "2024-01-01T00:00:00.000Z"),
      true,
    );
    assert.equal(
      isNodeInTemporalWindow(store.getNode(g.id, jan.id), "2024-02-01T00:00:00.000Z"),
      false,
    );
    store.close();
  });

  it("5. supports recorded-time (asOfRecordedTime) and 2D bi-temporal queries including pre-retraction snapshots", async () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "recorded-time-travel", defaultBudget: 2000 });

    const beforeAll = new Date(Date.now() - 5_000).toISOString();

    const v1 = store.addNode(g.id, {
      id: "cfg_v1",
      kind: "fact",
      resourceKey: "cfg:timeout",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "TIMEOUT_V1: 30 seconds.",
    });
    const doomed = store.addNode(g.id, {
      id: "doomed_claim",
      kind: "fact",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "DOOMED_CLAIM: believed before retraction.",
    });

    await sleep(10);
    const afterT1 = new Date().toISOString();
    await sleep(10);

    const v2 = store.addNode(g.id, {
      id: "cfg_v2",
      kind: "fact",
      resourceKey: "cfg:timeout",
      validFrom: "2024-02-01T00:00:00.000Z",
      content: "TIMEOUT_V2: 60 seconds.",
    });
    store.updateNode(g.id, doomed.id, { status: "retracted" });

    await sleep(10);
    const afterT2 = new Date().toISOString();

    // 5a. Before anything was recorded => empty
    const atBeforeAll = compileContext(store, {
      graphId: g.id,
      asOfRecordedTime: beforeAll,
    });
    assert.equal(atBeforeAll.diagnostics.activeCandidates, 0);
    assert.equal(atBeforeAll.diagnostics.temporalFilteredCount, 3);

    // 5b. At afterT1 (before v2 & retraction) => v1 and doomed_claim were active; v2 was not recorded yet
    const atT1 = compileContext(store, {
      graphId: g.id,
      asOfRecordedTime: afterT1,
    });
    const t1Ids = new Set(atT1.zone2Nodes.map((n) => n.id));
    assert.ok(t1Ids.has(v1.id));
    assert.ok(t1Ids.has(doomed.id));
    assert.ok(!t1Ids.has(v2.id));
    assert.equal(atT1.diagnostics.temporalFilteredCount, 1);
    assert.ok(
      atT1.excludedNodes.some((e) => e.id === v2.id && e.reason === "out_of_temporal_window"),
    );

    // 5c. At afterT2 (after v2 & retraction) => only v2 is active; v1 and doomed_claim were invalidated
    const atT2 = compileContext(store, {
      graphId: g.id,
      asOfRecordedTime: afterT2,
    });
    const t2Ids = new Set(atT2.zone2Nodes.map((n) => n.id));
    assert.ok(t2Ids.has(v2.id));
    assert.ok(!t2Ids.has(v1.id));
    assert.ok(!t2Ids.has(doomed.id));
    assert.equal(atT2.diagnostics.temporalFilteredCount, 2);

    // 5d. Combined 2D bi-temporal: valid time in Jan + recorded time at afterT1 => v1 & doomed active
    const biTemporalJanT1 = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-01-15T00:00:00.000Z",
      asOfRecordedTime: afterT1,
    });
    assert.deepEqual(
      biTemporalJanT1.zone2Nodes.map((n) => n.id).sort(),
      [v1.id, doomed.id].sort(),
    );

    // 5e. Combined 2D bi-temporal: valid time in Feb + recorded time at afterT1 =>
    // v1's validTo is 2024-02-01 (excluded), v2 wasn't recorded yet (excluded), only doomed_claim passes both!
    const biTemporalFebT1 = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-02-15T00:00:00.000Z",
      asOfRecordedTime: afterT1,
    });
    assert.deepEqual(
      biTemporalFebT1.zone2Nodes.map((n) => n.id),
      [doomed.id],
    );
    assert.equal(biTemporalFebT1.diagnostics.temporalFilteredCount, 2);
    store.close();
  });

  it("6. isolates bi-temporal Zone 1 snapshots from live frozenRender and live KV-cache state", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "temporal-zone1-isolation", defaultBudget: 1200 });

    // pol_jan is superseded by pol_feb BEFORE any compile runs, so pol_jan.frozenRender starts null
    store.addNode(g.id, {
      id: "pol_jan",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "policy:sla",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "SLA_V1: 99.5% uptime target.",
    });
    store.addNode(g.id, {
      id: "pol_feb",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "policy:sla",
      validFrom: "2024-02-01T00:00:00.000Z",
      content: "SLA_V2: 99.9% uptime target.",
    });

    // Live compile #1 freezes pol_feb only; pol_jan remains unfrozen
    const live1 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
    assert.ok(live1.promptText.includes("SLA_V2"));
    assert.ok(!live1.promptText.includes("SLA_V1"));
    assert.equal(store.getNode(g.id, "pol_jan").frozenRender, null);
    const live1Tokens = store.getGraph(g.id).lastCompiledTokenIds.slice();

    // Historical Jan query renders unfrozen superseded pol_jan without writing frozenRender or cache tokens
    const histJan = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-01-15T00:00:00.000Z",
      maxTokens: 1200,
    });
    assert.deepEqual(
      histJan.zone1Nodes.map((n) => n.id),
      ["pol_jan"],
    );
    assert.ok(histJan.promptText.includes("SLA_V1"));
    assert.ok(!histJan.promptText.includes("SLA_V2"));
    assert.ok(!histJan.promptText.includes("<revision "));
    assert.equal(
      store.getNode(g.id, "pol_jan").frozenRender,
      null,
      "temporal compile must not freeze historical nodes into live SQLite state",
    );
    assert.deepEqual(
      store.getGraph(g.id).lastCompiledTokenIds,
      live1Tokens,
      "temporal compile must not overwrite live lastCompiledTokenIds by default",
    );

    // Live compile #2 immediately after histJan still hits 100% of live1's prefix cache and excludes SLA_V1
    const live2 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
    assert.equal(live2.kvCache.prefixCachedTokens, live1.kvCache.totalTokens);
    assert.ok(!live2.promptText.includes("SLA_V1"));

    // Now revise pol_feb -> pol_mar so live3 freezes `<revision of="pol_feb" v="3">`
    store.addNode(g.id, {
      id: "pol_mar",
      kind: "constraint",
      tier: "pinned_prefix",
      resourceKey: "policy:sla",
      validFrom: "2024-03-01T00:00:00.000Z",
      content: "SLA_V3: 99.99% uptime target.",
    });
    const live3 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
    assert.ok(live3.promptText.includes('<revision of="pol_feb" v="3">'));
    const live3Tokens = store.getGraph(g.id).lastCompiledTokenIds.slice();

    // Historical Feb query emits ONLY pol_feb cleanly (no pol_mar, no revision)
    const histFeb = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-02-15T00:00:00.000Z",
      maxTokens: 1200,
    });
    assert.deepEqual(
      histFeb.zone1Nodes.map((n) => n.id),
      ["pol_feb"],
    );
    assert.ok(histFeb.promptText.includes("SLA_V2"));
    assert.ok(!histFeb.promptText.includes("SLA_V3"));
    assert.ok(!histFeb.promptText.includes("<revision "));

    // Historical Mar query emits ONLY pol_mar cleanly inside Zone 1 (no stale pol_feb replay, no dangling revision)
    const histMar = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-03-15T00:00:00.000Z",
      maxTokens: 1200,
    });
    assert.deepEqual(
      histMar.zone1Nodes.map((n) => n.id),
      ["pol_mar"],
    );
    assert.ok(histMar.promptText.includes("SLA_V3"));
    assert.ok(!histMar.promptText.includes("SLA_V2"));
    assert.ok(!histMar.promptText.includes("<revision "));
    assert.deepEqual(store.getGraph(g.id).lastCompiledTokenIds, live3Tokens);

    // Live compile #4 still hits live3's full prefix cache seamlessly
    const live4 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
    assert.equal(live4.kvCache.prefixCachedTokens, live3.kvCache.totalTokens);
    store.close();
  });

  it("7. prioritizes ACL over temporal filtering and keeps compact_markdown format in full parity", () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "acl-temporal-compact" });

    store.addNode(g.id, {
      id: "pub_jan",
      kind: "constraint",
      validFrom: "2024-01-01T00:00:00.000Z",
      validTo: "2024-02-01T00:00:00.000Z",
      content: "PUBLIC_JAN_RULE: keep retries idempotent.",
      aclScopes: [],
    });
    store.addNode(g.id, {
      id: "pub_feb",
      kind: "decision",
      validFrom: "2024-02-01T00:00:00.000Z",
      content: "PUBLIC_FEB_DECISION: migrate queue to SQS.",
      aclScopes: [],
    });
    store.addNode(g.id, {
      id: "sec_jan",
      kind: "decision",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "SECRET_JAN_DECISION: classified vendor pricing.",
      aclScopes: ["team:secret"],
    });
    // Both ACL-restricted AND out-of-temporal-window => MUST be classified as acl_filtered!
    store.addNode(g.id, {
      id: "sec_feb",
      kind: "decision",
      validFrom: "2024-02-01T00:00:00.000Z",
      content: "SECRET_FEB_DECISION: future acquisition plan.",
      aclScopes: ["team:secret"],
    });

    for (const format of ["both", "compact_markdown"] as const) {
      const res = compileContext(store, {
        graphId: g.id,
        viewerScopes: ["team:core"],
        asOfValidTime: "2024-01-15T00:00:00.000Z",
        format,
        maxOutputChars: 720,
      });

      assert.equal(res.diagnostics.totalGraphNodes, 4);
      assert.equal(res.diagnostics.activeCandidates, 1);
      assert.equal(res.diagnostics.aclFilteredCount, 2);
      assert.equal(res.diagnostics.temporalFilteredCount, 1);
      assert.equal(res.diagnostics.supersededOccluded, 0);
      assert.equal(res.diagnostics.retractedPruned, 0);

      // Exact mutually exclusive partition invariant
      assert.equal(
        res.diagnostics.activeCandidates +
          (res.diagnostics.aclFilteredCount ?? 0) +
          (res.diagnostics.temporalFilteredCount ?? 0) +
          res.diagnostics.supersededOccluded +
          res.diagnostics.retractedPruned,
        res.diagnostics.totalGraphNodes,
      );

      assert.ok(res.promptText.includes("PUBLIC_JAN_RULE"));
      assert.ok(!res.promptText.includes("PUBLIC_FEB_DECISION"));
      assert.ok(!res.promptText.includes("SECRET_JAN_DECISION"));
      assert.ok(!res.promptText.includes("SECRET_FEB_DECISION"));

      assert.equal(
        res.excludedNodes.some((e) => e.id === "sec_feb" || e.id === "sec_jan"),
        false,
        "ACL-restricted nodes must never leak into excludedNodes even when out of temporal window",
      );
      const pubFebExcluded = res.excludedNodes.find((e) => e.id === "pub_feb");
      assert.ok(pubFebExcluded);
      assert.equal(pubFebExcluded.reason, "out_of_temporal_window");
    }
    store.close();
  });

  it("8. strictly validates viewerScopes, asOfValidTime, and asOfRecordedTime in validateCompileOptions", () => {
    const valid = validateCompileOptions({
      viewerScopes: [" team:core ", ""],
      asOfValidTime: " 2024-01-15T00:00:00.000Z ",
      asOfRecordedTime: "2024-02-01T08:00:00+08:00",
    });
    assert.deepEqual(valid.viewerScopes, ["team:core"]);
    assert.equal(valid.asOfValidTime, "2024-01-15T00:00:00.000Z");
    assert.equal(valid.asOfRecordedTime, "2024-02-01T08:00:00+08:00");

    const sentinelValid = validateCompileOptions({
      asOfValidTime: "0001-01-01T00:00:00Z",
      asOfRecordedTime: "2024-02-29",
    });
    assert.equal(sentinelValid.asOfValidTime, "0001-01-01T00:00:00Z");
    assert.equal(sentinelValid.asOfRecordedTime, "2024-02-29");

    const emptyScopes = validateCompileOptions({ viewerScopes: [] });
    assert.deepEqual(emptyScopes.viewerScopes, []);

    const invalidCases: unknown[] = [
      { viewerScopes: "team:core" },
      { viewerScopes: [123] },
      { viewerScopes: null },
      { asOfValidTime: "" },
      { asOfValidTime: "   " },
      { asOfValidTime: "not-a-timestamp" },
      { asOfValidTime: "1" },
      { asOfValidTime: "2024-02-01T00:00:00" }, // missing timezone offset
      { asOfValidTime: "2024-02-01 00:00:00" }, // missing timezone offset
      { asOfValidTime: "2024-02-01T24:00:00Z" }, // rolled-over hour 24
      { asOfValidTime: "2024-02-01T00:00:00+25:00" }, // invalid tz offset
      { asOfValidTime: "2024-02-31T00:00:00.000Z" },
      { asOfValidTime: "2023-02-29T00:00:00.000Z" },
      { asOfValidTime: 1704067200000 },
      { asOfRecordedTime: "" },
      { asOfRecordedTime: "yesterday" },
      { asOfRecordedTime: "2024-13-01T00:00:00Z" },
      { asOfRecordedTime: "2024-02-01T12:00:00" },
      { asOfRecordedTime: null },
    ];

    for (const bad of invalidCases) {
      assert.throws(
        () => validateCompileOptions(bad),
        (err: unknown) => {
          assert.ok(err instanceof ContextGraphError);
          assert.equal(err.code, "VALIDATION_ERROR");
          assert.equal(err.statusCode, 400);
          return true;
        },
        `Expected VALIDATION_ERROR for ${JSON.stringify(bad)}`,
      );
    }
  });

  it("9. keeps resolved-conflict losers occluded in valid-time queries and filters future edges on asOfRecordedTime", async () => {
    const store = new GraphStore(":memory:");
    const g = store.createGraph({ name: "conflict-and-edge-temporal", defaultBudget: 2000 });

    // 9a. Resolved conflict: both winner and loser started validFrom 2024-01-01; loser was superseded via resolveConflict
    const winner = store.addNode(g.id, {
      id: "dec_winner",
      kind: "decision",
      resourceKey: "deploy:mode",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "WINNER: progressive canary rollout.",
    });
    const loser = store.addNode(g.id, {
      id: "dec_loser",
      kind: "decision",
      resourceKey: "deploy:mode",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "LOSER: big-bang cutover.",
      expectedVersion: 99,
      onConflict: "fork_conflict",
    });
    store.resolveConflict(g.id, { winnerNodeId: winner.id, loserNodeId: loser.id });

    // Also test explicit overlapping validTo on superseded v1 when v2 starts Feb 1
    store.addNode(g.id, {
      id: "overlap_v1",
      kind: "fact",
      resourceKey: "cfg:overlap",
      validFrom: "2024-01-01T00:00:00.000Z",
      validTo: "2024-12-31T00:00:00.000Z",
      content: "OVERLAP_V1",
    });
    store.addNode(g.id, {
      id: "overlap_v2",
      kind: "fact",
      resourceKey: "cfg:overlap",
      validFrom: "2024-02-01T00:00:00.000Z",
      content: "OVERLAP_V2",
    });

    const atJun = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-06-01T00:00:00.000Z",
    });
    const junIds = new Set(atJun.zone2Nodes.map((n) => n.id));
    assert.ok(junIds.has("dec_winner"));
    assert.ok(!junIds.has("dec_loser"), "resolved-conflict loser must stay occluded in valid-time query");
    assert.ok(junIds.has("overlap_v2"));
    assert.ok(!junIds.has("overlap_v1"), "superseded v1 with overlapping validTo must stay occluded once v2 is active");
    assert.ok(
      atJun.excludedNodes.some(
        (e) => e.id === "dec_loser" && e.reason === "superseded" && e.supersededBy === "dec_winner",
      ),
    );
    assert.ok(
      atJun.excludedNodes.some(
        (e) => e.id === "overlap_v1" && e.reason === "superseded" && e.supersededBy === "overlap_v2",
      ),
    );
    assert.equal(atJun.diagnostics.supersededOccluded, 2);

    // Before v2 starts (Jan 15), overlap_v1 IS still active
    const atJan = compileContext(store, {
      graphId: g.id,
      asOfValidTime: "2024-01-15T00:00:00.000Z",
    });
    assert.ok(atJan.zone2Nodes.some((n) => n.id === "overlap_v1"));
    assert.ok(!atJan.zone2Nodes.some((n) => n.id === "overlap_v2"));

    // 9b. Future edges added AFTER asOfRecordedTime must not leak backward into earlier snapshots
    const gEdge = store.createGraph({ name: "future-edge-recorded", defaultBudget: 2000 });
    store.addNode(gEdge.id, {
      id: "n_a",
      kind: "decision",
      content: "Decision A: use HTTP/2.",
    });
    store.addNode(gEdge.id, {
      id: "n_b",
      kind: "decision",
      content: "Decision B: enable keep-alive.",
    });
    await sleep(10);
    const beforeConflictEdge = new Date().toISOString();
    await sleep(10);
    store.addEdge(gEdge.id, {
      sourceId: "n_a",
      targetId: "n_b",
      kind: "conflicts_with",
    });
    await sleep(10);
    const afterConflictEdge = new Date().toISOString();

    const snapBefore = compileContext(store, {
      graphId: gEdge.id,
      asOfRecordedTime: beforeConflictEdge,
    });
    assert.equal(snapBefore.conflicts.length, 0);
    assert.ok(!snapBefore.promptText.includes("CONFLICT ALERT"));

    const snapAfter = compileContext(store, {
      graphId: gEdge.id,
      asOfRecordedTime: afterConflictEdge,
    });
    assert.equal(snapAfter.conflicts.length, 1);
    assert.ok(snapAfter.promptText.includes("CONFLICT ALERT"));

    // 9c. Temporal compile never reads live lastCompiledTokenIds when previousTokenIds is omitted
    const liveEdge = compileContext(store, { graphId: gEdge.id });
    assert.ok(liveEdge.tokenIds.length > 0);
    const histAfterLive = compileContext(store, {
      graphId: gEdge.id,
      asOfRecordedTime: afterConflictEdge,
    });
    assert.equal(histAfterLive.kvCache.prefixCachedTokens, 0);
    store.close();
  });

  it("10. enforces personal:private default-deny redline, strictCodingAgentMode / CG_STRICT_CODING_AGENT_MODE=1, and denyScopes hard-blocks", () => {
    const restoreEnv = saveAndClearAclEnv();
    const stores: GraphStore[] = [];

    const populatePrivateGraph = (store: GraphStore): string => {
      const g = store.createGraph({ name: "private-redline-acl" });
      store.addNode(g.id, {
        id: "pub_z1",
        kind: "constraint",
        tier: "pinned_prefix",
        content: "PUB_Z1_RULE: preserve deterministic audit logs.",
        aclScopes: [],
      });
      store.addNode(g.id, {
        id: "coding_fact",
        kind: "fact",
        content: "CODING_REPO_FACT: compiler runs in strict TypeScript mode.",
        aclScopes: ["coding:repo"],
      });
      store.addNode(g.id, {
        id: "personal_notes",
        kind: "fact",
        content: "PERSONAL_NOTES_FACT: reading notes on distributed consensus.",
        aclScopes: ["personal:notes"],
      });
      store.addNode(g.id, {
        id: "priv_z1",
        kind: "constraint",
        tier: "pinned_prefix",
        content: "PRIV_Z1_SECRET: private medical policy identifier 88421.",
        aclScopes: ["personal:private"],
      });
      store.addNode(g.id, {
        id: "priv_fact",
        kind: "fact",
        content: "PRIV_FACT_SECRET: private bank vault reference 7731.",
        aclScopes: ["personal:private"],
      });
      store.addNode(g.id, {
        id: "mixed_priv",
        kind: "fact",
        content: "MIXED_PRIV_SECRET: personal diary tagged with coding:repo.",
        aclScopes: ["coding:repo", "personal:private"],
      });
      return g.id;
    };

    const privateTokens = ["PRIV_Z1_SECRET", "PRIV_FACT_SECRET", "MIXED_PRIV_SECRET"];
    const privateIds = ["priv_z1", "priv_fact", "mixed_priv"];

    try {
      const store = new GraphStore(":memory:");
      stores.push(store);
      const graphId = populatePrivateGraph(store);

      // 10a. Omitted viewerScopes hides all 3 personal:private nodes in both XML and compact_markdown
      for (const format of ["both", "compact_markdown"] as const) {
        const res = compileContext(store, {
          graphId,
          format,
          maxOutputChars: 1200,
          recordCacheState: false,
        });
        assert.equal(res.diagnostics.totalGraphNodes, 6);
        assert.equal(res.diagnostics.activeCandidates, 3);
        assert.equal(res.diagnostics.aclFilteredCount, 3);
        assert.equal(res.diagnostics.temporalFilteredCount, 0);
        assert.equal(res.diagnostics.supersededOccluded, 0);
        assert.equal(res.diagnostics.retractedPruned, 0);
        assertPartitionInvariant(res);
        assert.deepEqual(compiledNodeIds(res), ["coding_fact", "personal_notes", "pub_z1"]);
        assert.ok(res.promptText.includes("PUB_Z1_RULE"));
        assert.ok(res.promptText.includes("CODING_REPO_FACT"));
        assert.ok(res.promptText.includes("PERSONAL_NOTES_FACT"));
        assertNoLeakage(res, privateTokens, privateIds);
      }

      // 10b. Exact scope ["coding:repo"] sees pub_z1 + coding_fact; hides personal_notes + all 3 private nodes (including mixed_priv)
      const codingExact = compileContext(store, {
        graphId,
        viewerScopes: ["coding:repo"],
        recordCacheState: false,
      });
      assert.equal(codingExact.diagnostics.activeCandidates, 2);
      assert.equal(codingExact.diagnostics.aclFilteredCount, 4);
      assertPartitionInvariant(codingExact);
      assert.deepEqual(compiledNodeIds(codingExact), ["coding_fact", "pub_z1"]);
      assert.ok(codingExact.promptText.includes("PUB_Z1_RULE"));
      assert.ok(codingExact.promptText.includes("CODING_REPO_FACT"));
      assertNoLeakage(
        codingExact,
        ["PERSONAL_NOTES_FACT", ...privateTokens],
        ["personal_notes", ...privateIds],
      );

      // 10c. Prefix wildcard ["coding:*"] sees pub_z1 + coding_fact; hides personal_notes + all 3 private nodes
      const codingWild = compileContext(store, {
        graphId,
        viewerScopes: ["coding:*"],
        recordCacheState: false,
      });
      assert.equal(codingWild.diagnostics.activeCandidates, 2);
      assert.equal(codingWild.diagnostics.aclFilteredCount, 4);
      assertPartitionInvariant(codingWild);
      assert.deepEqual(compiledNodeIds(codingWild), ["coding_fact", "pub_z1"]);
      assertNoLeakage(
        codingWild,
        ["PERSONAL_NOTES_FACT", ...privateTokens],
        ["personal_notes", ...privateIds],
      );

      // 10d. Prefix wildcard ["personal:*"] sees pub_z1 + personal_notes; NEVER unlocks personal:private
      const personalWild = compileContext(store, {
        graphId,
        viewerScopes: ["personal:*"],
        recordCacheState: false,
      });
      assert.equal(personalWild.diagnostics.activeCandidates, 2);
      assert.equal(personalWild.diagnostics.aclFilteredCount, 4);
      assertPartitionInvariant(personalWild);
      assert.deepEqual(compiledNodeIds(personalWild), ["personal_notes", "pub_z1"]);
      assert.ok(personalWild.promptText.includes("PUB_Z1_RULE"));
      assert.ok(personalWild.promptText.includes("PERSONAL_NOTES_FACT"));
      assertNoLeakage(
        personalWild,
        ["CODING_REPO_FACT", ...privateTokens],
        ["coding_fact", ...privateIds],
      );

      // 10e. Explicit ["personal:private"] unlocks pub_z1 + all 3 personal:private nodes; hides coding_fact & personal_notes
      const privateExplicit = compileContext(store, {
        graphId,
        viewerScopes: ["personal:private"],
        recordCacheState: false,
      });
      assert.equal(privateExplicit.diagnostics.activeCandidates, 4);
      assert.equal(privateExplicit.diagnostics.aclFilteredCount, 2);
      assertPartitionInvariant(privateExplicit);
      assert.deepEqual(compiledNodeIds(privateExplicit), [
        "mixed_priv",
        "priv_fact",
        "priv_z1",
        "pub_z1",
      ]);
      assert.ok(privateExplicit.promptText.includes("PUB_Z1_RULE"));
      assert.ok(privateExplicit.promptText.includes("PRIV_Z1_SECRET"));
      assert.ok(privateExplicit.promptText.includes("PRIV_FACT_SECRET"));
      assert.ok(privateExplicit.promptText.includes("MIXED_PRIV_SECRET"));
      assertNoLeakage(
        privateExplicit,
        ["CODING_REPO_FACT", "PERSONAL_NOTES_FACT"],
        ["coding_fact", "personal_notes"],
      );

      // 10f. Global wildcard ["*"] sees all 6 nodes when strictCodingAgentMode is off
      const starView = compileContext(store, {
        graphId,
        viewerScopes: ["*"],
        recordCacheState: false,
      });
      assert.equal(starView.diagnostics.activeCandidates, 6);
      assert.equal(starView.diagnostics.aclFilteredCount, 0);
      assertPartitionInvariant(starView);
      assert.deepEqual(compiledNodeIds(starView), [
        "coding_fact",
        "mixed_priv",
        "personal_notes",
        "priv_fact",
        "priv_z1",
        "pub_z1",
      ]);

      // 10g. Constructor strictCodingAgentMode: true hard-blocks personal:private even for ["*"], ["personal:private"], and omitted viewerScopes
      const strictStore = new GraphStore(":memory:", {
        aclPolicy: { strictCodingAgentMode: true },
      });
      stores.push(strictStore);
      const strictGraphId = populatePrivateGraph(strictStore);

      for (const format of ["both", "compact_markdown"] as const) {
        for (const viewerScopes of [["*"], undefined] as const) {
          const res = compileContext(strictStore, {
            graphId: strictGraphId,
            format,
            maxOutputChars: 1200,
            viewerScopes: viewerScopes ? [...viewerScopes] : undefined,
            recordCacheState: false,
          });
          assert.equal(res.diagnostics.activeCandidates, 3);
          assert.equal(res.diagnostics.aclFilteredCount, 3);
          assertPartitionInvariant(res);
          assert.deepEqual(compiledNodeIds(res), ["coding_fact", "personal_notes", "pub_z1"]);
          assertNoLeakage(res, privateTokens, privateIds);
        }
      }

      const strictPrivateGrant = compileContext(strictStore, {
        graphId: strictGraphId,
        viewerScopes: ["personal:private"],
        recordCacheState: false,
      });
      assert.equal(strictPrivateGrant.diagnostics.activeCandidates, 1);
      assert.equal(strictPrivateGrant.diagnostics.aclFilteredCount, 5);
      assertPartitionInvariant(strictPrivateGrant);
      assert.deepEqual(compiledNodeIds(strictPrivateGrant), ["pub_z1"]);
      assertNoLeakage(
        strictPrivateGrant,
        ["CODING_REPO_FACT", "PERSONAL_NOTES_FACT", ...privateTokens],
        ["coding_fact", "personal_notes", ...privateIds],
      );

      // 10h. Dynamic process.env.CG_STRICT_CODING_AGENT_MODE="1" hard-blocks on default GraphStore; resetting restores access
      const envStore = new GraphStore(":memory:");
      stores.push(envStore);
      const envGraphId = populatePrivateGraph(envStore);

      process.env.CG_STRICT_CODING_AGENT_MODE = "1";
      for (const format of ["both", "compact_markdown"] as const) {
        for (const viewerScopes of [["*"], undefined] as const) {
          const res = compileContext(envStore, {
            graphId: envGraphId,
            format,
            maxOutputChars: 1200,
            viewerScopes: viewerScopes ? [...viewerScopes] : undefined,
            recordCacheState: false,
          });
          assert.equal(res.diagnostics.activeCandidates, 3);
          assert.equal(res.diagnostics.aclFilteredCount, 3);
          assertPartitionInvariant(res);
          assert.deepEqual(compiledNodeIds(res), ["coding_fact", "personal_notes", "pub_z1"]);
          assertNoLeakage(res, privateTokens, privateIds);
        }
      }
      const envStrictPrivate = compileContext(envStore, {
        graphId: envGraphId,
        viewerScopes: ["personal:private"],
        recordCacheState: false,
      });
      assert.equal(envStrictPrivate.diagnostics.activeCandidates, 1);
      assert.equal(envStrictPrivate.diagnostics.aclFilteredCount, 5);
      assertPartitionInvariant(envStrictPrivate);
      assert.deepEqual(compiledNodeIds(envStrictPrivate), ["pub_z1"]);
      assertNoLeakage(
        envStrictPrivate,
        ["CODING_REPO_FACT", "PERSONAL_NOTES_FACT", ...privateTokens],
        ["coding_fact", "personal_notes", ...privateIds],
      );

      delete process.env.CG_STRICT_CODING_AGENT_MODE;
      const envRestoredPrivate = compileContext(envStore, {
        graphId: envGraphId,
        viewerScopes: ["personal:private"],
        recordCacheState: false,
      });
      assert.equal(envRestoredPrivate.diagnostics.activeCandidates, 4);
      assert.equal(envRestoredPrivate.diagnostics.aclFilteredCount, 2);
      assertPartitionInvariant(envRestoredPrivate);
      assert.deepEqual(compiledNodeIds(envRestoredPrivate), [
        "mixed_priv",
        "priv_fact",
        "priv_z1",
        "pub_z1",
      ]);

      const envRestoredStar = compileContext(envStore, {
        graphId: envGraphId,
        viewerScopes: ["*"],
        recordCacheState: false,
      });
      assert.equal(envRestoredStar.diagnostics.activeCandidates, 6);
      assert.equal(envRestoredStar.diagnostics.aclFilteredCount, 0);
      assertPartitionInvariant(envRestoredStar);

      // 10i. Custom denyScopes: ["ops:*"] hard-blocks ops:fleet for ["*"], ["ops:fleet"], and omitted viewerScopes
      const denyStore = new GraphStore(":memory:", {
        aclPolicy: { denyScopes: ["ops:*"] },
      });
      stores.push(denyStore);
      const denyGraph = denyStore.createGraph({ name: "deny-ops-wildcard" });
      denyStore.addNode(denyGraph.id, {
        id: "pub_note",
        kind: "fact",
        content: "PUB_DENY_TEST: public baseline note.",
        aclScopes: [],
      });
      denyStore.addNode(denyGraph.id, {
        id: "coding_note",
        kind: "fact",
        content: "CODING_DENY_TEST: allowed repository note.",
        aclScopes: ["coding:repo"],
      });
      denyStore.addNode(denyGraph.id, {
        id: "ops_fleet_node",
        kind: "fact",
        content: "OPS_FLEET_DENIED_SECRET: fleet SSH bastion topology.",
        aclScopes: ["ops:fleet"],
      });

      for (const viewerScopes of [["*"], undefined] as const) {
        const res = compileContext(denyStore, {
          graphId: denyGraph.id,
          viewerScopes: viewerScopes ? [...viewerScopes] : undefined,
          recordCacheState: false,
        });
        assert.equal(res.diagnostics.totalGraphNodes, 3);
        assert.equal(res.diagnostics.activeCandidates, 2);
        assert.equal(res.diagnostics.aclFilteredCount, 1);
        assertPartitionInvariant(res);
        assert.deepEqual(compiledNodeIds(res), ["coding_note", "pub_note"]);
        assert.ok(res.promptText.includes("PUB_DENY_TEST"));
        assert.ok(res.promptText.includes("CODING_DENY_TEST"));
        assertNoLeakage(res, ["OPS_FLEET_DENIED_SECRET"], ["ops_fleet_node"]);
      }

      const denyExactOps = compileContext(denyStore, {
        graphId: denyGraph.id,
        viewerScopes: ["ops:fleet"],
        recordCacheState: false,
      });
      assert.equal(denyExactOps.diagnostics.totalGraphNodes, 3);
      assert.equal(denyExactOps.diagnostics.activeCandidates, 1);
      assert.equal(denyExactOps.diagnostics.aclFilteredCount, 2);
      assertPartitionInvariant(denyExactOps);
      assert.deepEqual(compiledNodeIds(denyExactOps), ["pub_note"]);
      assertNoLeakage(
        denyExactOps,
        ["CODING_DENY_TEST", "OPS_FLEET_DENIED_SECRET"],
        ["coding_note", "ops_fleet_node"],
      );
    } finally {
      for (const s of stores) s.close();
      restoreEnv();
    }
  });

  it("11. matches coding:* prefix wildcards to coding:context-graph without leaking ops:fleet or personal:private", () => {
    const restoreEnv = saveAndClearAclEnv();
    const stores: GraphStore[] = [];

    const buildVisibleGraph = (store: GraphStore): string => {
      const g = store.createGraph({
        id: "g_coding_wildcard_equiv",
        name: "coding-wildcard-equivalence",
      });
      store.addNode(g.id, {
        id: "pub_rule",
        kind: "constraint",
        tier: "pinned_prefix",
        turn: 1,
        salience: 0.95,
        content: "PUB_RULE: keep compiler output deterministic across turns.",
        aclScopes: [],
      });
      store.addNode(g.id, {
        id: "cg_fact",
        kind: "fact",
        turn: 1,
        salience: 0.8,
        content: "CG_FACT: context-graph enforces pre-PPR scope filtering.",
        aclScopes: ["coding:context-graph"],
      });
      store.addNode(g.id, {
        id: "app_fact",
        kind: "fact",
        turn: 1,
        salience: 0.75,
        content: "APP_FACT: app client renders compiled Zone 1 and Zone 2 blocks.",
        aclScopes: ["coding:app"],
      });
      return g.id;
    };

    try {
      const storeWithHidden = new GraphStore(":memory:");
      const storeClean = new GraphStore(":memory:");
      stores.push(storeWithHidden, storeClean);
      const gHidden = buildVisibleGraph(storeWithHidden);
      const gClean = buildVisibleGraph(storeClean);

      storeWithHidden.addNode(gHidden, {
        id: "coding_bare",
        kind: "fact",
        turn: 2,
        salience: 0.9,
        content: "CODING_BARE_HIDDEN: bare coding tag must not match coding:*.",
        aclScopes: ["coding"],
      });
      storeWithHidden.addNode(gHidden, {
        id: "ops_fact",
        kind: "fact",
        turn: 2,
        salience: 0.95,
        content: "OPS_FLEET_HIDDEN: production fleet failover procedure.",
        aclScopes: ["ops:fleet"],
        conflictsWith: ["cg_fact"],
        dependsOn: ["app_fact"],
      });
      storeWithHidden.addNode(gHidden, {
        id: "priv_fact",
        kind: "fact",
        turn: 99,
        salience: 1.0,
        content: "PRIV_FAILURE_HIDDEN: private crash dump with personal context.",
        aclScopes: ["personal:private"],
        metadata: { unresolvedFailure: true },
      });
      storeWithHidden.addNode(gHidden, {
        id: "mixed_priv",
        kind: "fact",
        turn: 2,
        salience: 0.9,
        content: "MIXED_PRIV_HIDDEN: context-graph note marked personal:private.",
        aclScopes: ["coding:context-graph", "personal:private"],
      });

      const forbiddenTokens = [
        "CODING_BARE_HIDDEN",
        "OPS_FLEET_HIDDEN",
        "PRIV_FAILURE_HIDDEN",
        "MIXED_PRIV_HIDDEN",
        "CONFLICT ALERT",
      ];
      const forbiddenIds = ["coding_bare", "ops_fact", "priv_fact", "mixed_priv"];

      for (const format of ["both", "compact_markdown"] as const) {
        const res = compileContext(storeWithHidden, {
          graphId: gHidden,
          format,
          focusQuery: "context-graph pre-PPR rules",
          focusNodeIds: ["ops_fact", "priv_fact"],
          viewerScopes: ["coding:*"],
          maxTokens: 2000,
          maxOutputChars: 1200,
          recordCacheState: false,
        });

        assert.equal(res.diagnostics.totalGraphNodes, 7);
        assert.equal(res.diagnostics.activeCandidates, 3);
        assert.equal(res.diagnostics.aclFilteredCount, 4);
        assert.equal(res.diagnostics.temporalFilteredCount, 0);
        assert.equal(res.diagnostics.supersededOccluded, 0);
        assert.equal(res.diagnostics.retractedPruned, 0);
        assertPartitionInvariant(res);
        assert.equal(res.conflicts.length, 0);
        assert.deepEqual(
          res.zone1Nodes.map((n) => n.id),
          ["pub_rule"],
        );
        assert.deepEqual(
          res.zone2Nodes.map((n) => n.id).sort(),
          ["app_fact", "cg_fact"],
        );
        assert.ok(res.promptText.includes("PUB_RULE"));
        assert.ok(res.promptText.includes("CG_FACT"));
        assert.ok(res.promptText.includes("APP_FACT"));
        assertNoLeakage(res, forbiddenTokens, forbiddenIds);
      }

      // Bit-for-bit pre-PPR equivalence against a clean twin graph containing only visible nodes
      const equivOpts = {
        focusQuery: "context-graph pre-PPR rules",
        focusNodeIds: ["ops_fact", "priv_fact"],
        viewerScopes: ["coding:*"],
        maxTokens: 2000,
        recordCacheState: false,
      };
      const rHidden = compileContext(storeWithHidden, { graphId: gHidden, ...equivOpts });
      const rClean = compileContext(storeClean, { graphId: gClean, ...equivOpts });

      assert.deepEqual(rHidden.zone1Nodes, rClean.zone1Nodes);
      assert.deepEqual(rHidden.zone2Nodes, rClean.zone2Nodes);
      assert.equal(rHidden.promptText, rClean.promptText);
      assert.deepEqual(rHidden.messages, rClean.messages);
      assert.deepEqual(rHidden.agentLoopMessages, rClean.agentLoopMessages);
      assert.deepEqual(rHidden.excludedNodes, rClean.excludedNodes);
      assert.deepEqual(rHidden.tokenIds, rClean.tokenIds);
      assert.deepEqual(rHidden.conflicts, rClean.conflicts);
      assert.deepEqual(rHidden.kvCache, rClean.kvCache);
      assert.equal(rHidden.diagnostics.activeCandidates, rClean.diagnostics.activeCandidates);
      assert.equal(rHidden.diagnostics.aclFilteredCount, 4);
      assert.equal(rClean.diagnostics.aclFilteredCount, 0);
    } finally {
      for (const s of stores) s.close();
      restoreEnv();
    }
  });

  it("12. prevents Zone 1 frozenRender and KV-cache LCP cross-viewer leakage when personal:private exists while keeping clean-graph caching", () => {
    const restoreEnv = saveAndClearAclEnv();
    const stores: GraphStore[] = [];

    try {
      const store = new GraphStore(":memory:");
      const cleanStore = new GraphStore(":memory:");
      stores.push(store, cleanStore);
      const g = store.createGraph({ name: "private-zone1-kv-isolation", defaultBudget: 1200 });
      store.addNode(g.id, {
        id: "z1_pub",
        kind: "constraint",
        tier: "pinned_prefix",
        content: "Z1_PUB_RULE: enforce strict request validation.",
        aclScopes: [],
      });
      store.addNode(g.id, {
        id: "z1_priv",
        kind: "constraint",
        tier: "pinned_prefix",
        content: `Z1_PRIV_SECRET: confidential personal directive ${"PAD ".repeat(140)}`,
        aclScopes: ["personal:private"],
      });
      store.addNode(g.id, {
        id: "z1_pub_frame",
        kind: "task_frame",
        tier: "stable_frame",
        content:
          "Z1_PUB_FRAME_FULL: complete operational checklist with preflight verification, canary checks, and rollback criteria.",
        summary: "Z1_PUB_FRAME_SUMMARY",
        aclScopes: [],
      });
      store.addNode(g.id, {
        id: "z1_priv_v1",
        kind: "constraint",
        tier: "pinned_prefix",
        resourceKey: "rule:shared",
        content: "Z1_PRIV_V1_SECRET: confidential pre-launch internal codename.",
        aclScopes: ["personal:private"],
      });
      store.addNode(g.id, {
        id: "z1_pub_v2",
        kind: "constraint",
        tier: "pinned_prefix",
        resourceKey: "rule:shared",
        content: "Z1_PUB_V2_RULE: public general-availability policy.",
        aclScopes: [],
      });
      store.addEdge(
        g.id,
        {
          sourceId: "z1_pub_v2",
          targetId: "z1_priv_v1",
          kind: "supersedes",
        },
        { viewerScopes: ["*"] },
      );
      assert.equal(store.getNodeRaw(g.id, "z1_priv_v1").status, "superseded");
      assert.equal(store.getNodeRaw(g.id, "z1_priv_v1").supersededBy, "z1_pub_v2");

      const allIds = ["z1_pub", "z1_priv", "z1_pub_frame", "z1_priv_v1", "z1_pub_v2"] as const;
      const assertAllUnfrozen = () => {
        for (const id of allIds) {
          assert.equal(
            store.getNodeRaw(g.id, id).frozenRender,
            null,
            `node '${id}' must remain unfrozen when graph contains personal:private nodes`,
          );
        }
      };

      // Compile #1 as viewerScopes: ["*"] (maxTokens: 400)
      const cStar = compileContext(store, {
        graphId: g.id,
        viewerScopes: ["*"],
        maxTokens: 400,
      });
      assert.deepEqual(
        cStar.zone1Nodes.map((n) => n.id).sort(),
        ["z1_priv", "z1_pub", "z1_pub_frame", "z1_pub_v2"],
      );
      assert.equal(cStar.diagnostics.aclFilteredCount, 0);
      assert.equal(cStar.diagnostics.supersededOccluded, 1);
      assertPartitionInvariant(cStar);
      assert.ok(cStar.promptText.includes("Z1_PRIV_SECRET"));
      assert.ok(cStar.promptText.includes("Z1_PUB_RULE"));
      assert.ok(cStar.promptText.includes("Z1_PUB_V2_RULE"));
      assert.notEqual(
        cStar.zone1Nodes.find((n) => n.id === "z1_pub_frame")?.lod,
        "full",
        "z1_priv padding must pressure Zone 1 cap when visible to ['*']",
      );
      assertAllUnfrozen();
      assert.deepEqual(store.getGraph(g.id).lastCompiledTokenIds, []);

      // Compile #2 as viewerScopes: ["personal:private"] (maxTokens: 400)
      const cPriv = compileContext(store, {
        graphId: g.id,
        viewerScopes: ["personal:private"],
        maxTokens: 400,
      });
      assert.equal(cPriv.diagnostics.aclFilteredCount, 0);
      assert.equal(cPriv.diagnostics.supersededOccluded, 1);
      assertPartitionInvariant(cPriv);
      assert.deepEqual(compiledNodeIds(cPriv), ["z1_priv", "z1_pub", "z1_pub_frame", "z1_pub_v2"]);
      assert.ok(cPriv.promptText.includes("Z1_PRIV_SECRET"));
      assert.equal(cPriv.kvCache.prefixCachedTokens, 0);
      assert.deepEqual(store.getGraph(g.id).lastCompiledTokenIds, []);
      assertAllUnfrozen();

      // Compile #3 (omitted viewerScopes) & Compile #4 (viewerScopes: ["coding:context-graph"])
      const cOmitted = compileContext(store, {
        graphId: g.id,
        maxTokens: 400,
      });
      const cCoding = compileContext(store, {
        graphId: g.id,
        viewerScopes: ["coding:context-graph"],
        maxTokens: 400,
      });

      for (const res of [cOmitted, cCoding]) {
        assert.equal(res.diagnostics.totalGraphNodes, 5);
        assert.equal(res.diagnostics.activeCandidates, 3);
        assert.equal(res.diagnostics.aclFilteredCount, 2);
        assert.equal(res.diagnostics.supersededOccluded, 0);
        assertPartitionInvariant(res);
        assert.ok(res.promptText.includes("Z1_PUB_RULE"));
        assert.ok(res.promptText.includes("Z1_PUB_FRAME_FULL"));
        assert.ok(res.promptText.includes("Z1_PUB_V2_RULE"));
        assertNoLeakage(
          res,
          ["Z1_PRIV_SECRET", "Z1_PRIV_V1_SECRET", "PAD ", "<revision "],
          ["z1_priv", "z1_priv_v1"],
        );
        assert.equal(
          res.zone1Nodes.find((n) => n.id === "z1_pub_frame")?.lod,
          "full",
          "hidden z1_priv must never cause a covert LOD downgrade on public z1_pub_frame",
        );
        assert.equal(
          res.kvCache.prefixCachedTokens,
          0,
          "non-private viewer must never get a cross-viewer LCP cache oracle",
        );
      }
      assert.deepEqual(store.getGraph(g.id).lastCompiledTokenIds, []);
      assertAllUnfrozen();

      // compact_markdown with ["*"] and omitted viewerScopes also keeps shared cache empty
      const cmStar = compileContext(store, {
        graphId: g.id,
        viewerScopes: ["*"],
        format: "compact_markdown",
        maxOutputChars: 1200,
      });
      assert.equal(cmStar.kvCache.prefixCachedTokens, 0);
      assert.deepEqual(store.getGraph(g.id).lastCompiledTokenIds, []);
      assertAllUnfrozen();

      const cmOmitted = compileContext(store, {
        graphId: g.id,
        format: "compact_markdown",
        maxOutputChars: 1200,
      });
      assert.equal(cmOmitted.diagnostics.aclFilteredCount, 2);
      assertPartitionInvariant(cmOmitted);
      assertNoLeakage(
        cmOmitted,
        ["Z1_PRIV_SECRET", "Z1_PRIV_V1_SECRET"],
        ["z1_priv", "z1_priv_v1"],
      );
      assert.equal(cmOmitted.kvCache.prefixCachedTokens, 0);
      assert.deepEqual(store.getGraph(g.id).lastCompiledTokenIds, []);

      // Explicit previousTokenIds still enables single-viewer prefix caching without mutating shared lastCompiledTokenIds
      store.addNode(g.id, {
        id: "z2_turn2_pub",
        kind: "fact",
        content: "Z2_TURN2_PUB: follow-up turn note.",
        aclScopes: [],
      });
      const cOmittedWarm = compileContext(store, {
        graphId: g.id,
        maxTokens: 400,
        previousTokenIds: cOmitted.tokenIds,
      });
      assert.ok(
        cOmittedWarm.kvCache.prefixCachedTokens >= cOmitted.kvCache.zone1Tokens - 2 &&
          cOmittedWarm.kvCache.prefixCachedTokens > 0,
        "explicit previousTokenIds must still yield warm Zone 1 prefix cache hits",
      );
      assert.deepEqual(store.getGraph(g.id).lastCompiledTokenIds, []);
      assertAllUnfrozen();

      // Contrast check: a graph with NO personal:private nodes keeps full Zone 1 freeze & warm KV-cache behavior
      const gClean = cleanStore.createGraph({ name: "clean-no-private-kv", defaultBudget: 1200 });
      cleanStore.addNode(gClean.id, {
        id: "z1_pub",
        kind: "constraint",
        tier: "pinned_prefix",
        content: "CLEAN_Z1_RULE: preserve stable KV-cache prefix.",
        aclScopes: [],
      });
      cleanStore.addNode(gClean.id, {
        id: "ordinary_fact",
        kind: "fact",
        content: "CLEAN_ORDINARY_FACT: regular coding context node.",
        aclScopes: ["coding:repo"],
      });

      const clean1 = compileContext(cleanStore, { graphId: gClean.id, maxTokens: 1200 });
      assert.ok(cleanStore.getNodeRaw(gClean.id, "z1_pub").frozenRender?.includes("CLEAN_Z1_RULE"));
      assert.ok(cleanStore.getGraph(gClean.id).lastCompiledTokenIds.length > 0);

      const clean2 = compileContext(cleanStore, { graphId: gClean.id, maxTokens: 1200 });
      assert.equal(clean2.kvCache.prefixCachedTokens, clean1.kvCache.totalTokens);
      assert.equal(clean2.kvCache.prefixHitRate, 1);
    } finally {
      for (const s of stores) s.close();
      restoreEnv();
    }
  });

  it("13. filters live TTL-expired nodes in both formats, excludes expired TTL Zone 1 nodes without freezing them while preserving superseded spine, and validates asOfValidTime TTL boundaries", async () => {
    const restoreEnv = saveAndClearAclEnv();
    const stores: GraphStore[] = [];

    try {
      const store = new GraphStore(":memory:");
      stores.push(store);
      // 13a. Live TTL expiration across "both" and "compact_markdown" formats + exact partition invariant
      const gLive = store.createGraph({ name: "live-ttl-filtering", defaultBudget: 2000 });
      store.addNode(gLive.id, {
        id: "active_perm",
        kind: "fact",
        content: "ACTIVE_PERM_FACT: permanent architecture baseline.",
      });
      store.addNode(gLive.id, {
        id: "active_future_ttl",
        kind: "fact",
        ttlDays: 1,
        content: "ACTIVE_FUTURE_TTL_FACT: valid for one full day.",
      });
      store.addNode(gLive.id, {
        id: "expired_past_ttl",
        kind: "fact",
        validFrom: "2024-01-01T00:00:00.000Z",
        ttlSeconds: 60,
        conflictsWith: ["active_perm"],
        content: "EXPIRED_PAST_TTL_FACT: stale historical announcement.",
      });
      store.addEdge(gLive.id, {
        sourceId: "active_perm",
        targetId: "expired_past_ttl",
        kind: "depends_on",
      });
      const realtimeTtlNode = store.addNode(gLive.id, {
        id: "expired_realtime_ttl",
        kind: "fact",
        ttlSeconds: 0.05,
        conflictsWith: ["active_future_ttl"],
        content: "EXPIRED_REALTIME_TTL_FACT: short-lived lease token.",
      });
      store.addNode(gLive.id, {
        id: "expired_private_ttl",
        kind: "fact",
        aclScopes: ["personal:private"],
        validFrom: "2024-01-01T00:00:00.000Z",
        ttlSeconds: 60,
        content: "EXPIRED_PRIVATE_TTL_SECRET: expired private note.",
      });
      store.addNode(gLive.id, {
        id: "sup_v1",
        kind: "fact",
        resourceKey: "cfg:ttl-sup",
        content: "SUP_V1_FACT: previous config revision.",
      });
      store.addNode(gLive.id, {
        id: "sup_v2",
        kind: "fact",
        resourceKey: "cfg:ttl-sup",
        content: "SUP_V2_FACT: current config revision.",
      });
      store.addNode(gLive.id, {
        id: "retracted_node",
        kind: "fact",
        content: "RETRACTED_FACT: withdrawn claim.",
      });
      store.updateNode(gLive.id, "retracted_node", { status: "retracted" });
      assert.ok(store.getNodeRaw(gLive.id, "sup_v1").validTo !== null);
      assert.ok(store.getNodeRaw(gLive.id, "retracted_node").validTo !== null);

      await sleep(Math.max(40, Date.parse(realtimeTtlNode.validTo!) - Date.now() + 25));

      for (const format of ["both", "compact_markdown"] as const) {
        const res = compileContext(store, {
          graphId: gLive.id,
          format,
          focusNodeIds: ["expired_past_ttl", "expired_realtime_ttl"],
          maxOutputChars: 1200,
        });
        assert.equal(res.diagnostics.totalGraphNodes, 8);
        assert.equal(res.diagnostics.activeCandidates, 3);
        assert.equal(res.diagnostics.aclFilteredCount, 1);
        assert.equal(res.diagnostics.temporalFilteredCount, 2);
        assert.equal(res.diagnostics.supersededOccluded, 1);
        assert.equal(res.diagnostics.retractedPruned, 1);
        assert.equal(res.conflicts.length, 0);
        assertPartitionInvariant(res);

        assert.deepEqual(compiledNodeIds(res), [
          "active_future_ttl",
          "active_perm",
          "sup_v2",
        ]);
        assert.ok(res.promptText.includes("ACTIVE_PERM_FACT"));
        assert.ok(res.promptText.includes("ACTIVE_FUTURE_TTL_FACT"));
        assert.ok(res.promptText.includes("SUP_V2_FACT"));

        assertNoLeakage(
          res,
          ["EXPIRED_PAST_TTL_FACT", "EXPIRED_REALTIME_TTL_FACT", "CONFLICT ALERT"],
          ["expired_past_ttl", "expired_realtime_ttl"],
          { allowExcludedIds: true },
        );
        assert.ok(
          res.excludedNodes.some(
            (e) => e.id === "expired_past_ttl" && e.reason === "out_of_temporal_window",
          ),
        );
        assert.ok(
          res.excludedNodes.some(
            (e) => e.id === "expired_realtime_ttl" && e.reason === "out_of_temporal_window",
          ),
        );

        // expired_private_ttl is filtered by ACL only and never leaks into excludedNodes
        assertNoLeakage(res, ["EXPIRED_PRIVATE_TTL_SECRET"], ["expired_private_ttl"]);

        assert.ok(
          res.excludedNodes.some(
            (e) => e.id === "sup_v1" && e.reason === "superseded" && e.supersededBy === "sup_v2",
          ),
        );
        assert.ok(
          res.excludedNodes.some((e) => e.id === "retracted_node" && e.reason === "retracted"),
        );
      }

      // With viewerScopes: ["*"], expired_private_ttl becomes ACL-visible and shifts to temporalFilteredCount
      const liveStar = compileContext(store, {
        graphId: gLive.id,
        viewerScopes: ["*"],
      });
      assert.equal(liveStar.diagnostics.aclFilteredCount, 0);
      assert.equal(liveStar.diagnostics.temporalFilteredCount, 3);
      assert.equal(liveStar.diagnostics.activeCandidates, 3);
      assertPartitionInvariant(liveStar);
      assert.ok(
        liveStar.excludedNodes.some(
          (e) => e.id === "expired_private_ttl" && e.reason === "out_of_temporal_window",
        ),
      );
      assertNoLeakage(liveStar, ["EXPIRED_PRIVATE_TTL_SECRET"], ["expired_private_ttl"], {
        allowExcludedIds: true,
      });

      // 13b. Live TTL expiration excludes expired TTL Zone 1 node without freezing it while preserving superseded frozen Zone 1 spine
      const gZ1 = store.createGraph({ name: "zone1-ttl-vs-superseded", defaultBudget: 1200 });
      store.addNode(gZ1.id, {
        id: "z1_keep",
        kind: "constraint",
        tier: "pinned_prefix",
        content: "Z1_KEEP_RULE: enforce schema checks on all writes.",
      });
      store.addNode(gZ1.id, {
        id: "z1_rev_v1",
        kind: "constraint",
        tier: "pinned_prefix",
        resourceKey: "policy:z1rev",
        content: "Z1_REV_V1_RULE: initial rate limit 100 rps.",
      });
      const z1Ttl = store.addNode(gZ1.id, {
        id: "z1_ttl",
        kind: "constraint",
        tier: "pinned_prefix",
        ttlSeconds: 0.25,
        content: "Z1_TTL_RULE: temporary maintenance banner.",
      });

      const live1 = compileContext(store, { graphId: gZ1.id, maxTokens: 1200 });
      assert.ok(live1.zone1Nodes.some((n) => n.id === "z1_ttl"));
      assert.ok(live1.promptText.includes("Z1_TTL_RULE"));
      assert.equal(store.getNode(gZ1.id, "z1_ttl").frozenRender, null);
      assert.ok(store.getNode(gZ1.id, "z1_rev_v1").frozenRender !== null);

      store.addNode(gZ1.id, {
        id: "z1_rev_v2",
        kind: "constraint",
        tier: "pinned_prefix",
        resourceKey: "policy:z1rev",
        content: "Z1_REV_V2_RULE: updated rate limit 250 rps.",
      });

      await sleep(Math.max(40, Date.parse(z1Ttl.validTo!) - Date.now() + 25));

      const live2 = compileContext(store, { graphId: gZ1.id, maxTokens: 1200 });
      assertNoLeakage(live2, ["Z1_TTL_RULE"], ["z1_ttl"], { allowExcludedIds: true });
      assert.ok(
        live2.excludedNodes.some(
          (e) => e.id === "z1_ttl" && e.reason === "out_of_temporal_window",
        ),
      );
      assert.equal(live2.diagnostics.temporalFilteredCount, 1);

      const z1Prefix = zone1Section(live2.promptText);
      assert.ok(z1Prefix.includes("Z1_KEEP_RULE"));
      assert.ok(
        z1Prefix.includes("Z1_REV_V1_RULE"),
        "superseded frozen Zone 1 spine must remain intact for KV-cache stability",
      );
      assert.ok(!z1Prefix.includes("Z1_TTL_RULE"));
      assert.ok(live2.promptText.includes('<revision of="z1_rev_v1" v="2">'));
      assert.ok(live2.promptText.includes("Z1_REV_V2_RULE"));
      assert.deepEqual(
        live2.zone1Nodes.map((n) => n.id),
        ["z1_keep", "z1_rev_v2"],
      );
      assert.ok(
        live2.excludedNodes.some(
          (e) => e.id === "z1_rev_v1" && e.reason === "superseded" && e.supersededBy === "z1_rev_v2",
        ),
      );
      assert.equal(live2.diagnostics.totalGraphNodes, 4);
      assert.equal(live2.diagnostics.activeCandidates, 2);
      assert.equal(live2.diagnostics.aclFilteredCount, 0);
      assert.equal(live2.diagnostics.supersededOccluded, 1);
      assert.equal(live2.diagnostics.retractedPruned, 0);
      assertPartitionInvariant(live2);

      // 13c. asOfValidTime boundary checks before, at, and after computed validTo (ttlSeconds & ttlDays)
      const gBoundary = store.createGraph({ name: "ttl-valid-time-boundaries", defaultBudget: 1200 });
      const ttlSecNode = store.addNode(gBoundary.id, {
        id: "ttl_sec_node",
        kind: "fact",
        validFrom: "2024-05-01T00:00:00.000Z",
        ttlSeconds: 90,
        content: "TTL_SEC_FACT: valid for 90 seconds.",
      });
      const ttlDayNode = store.addNode(gBoundary.id, {
        id: "ttl_day_node",
        kind: "fact",
        validFrom: "2024-05-01T00:00:00.000Z",
        ttlDays: 2,
        content: "TTL_DAY_FACT: valid for 2 days.",
      });

      assert.equal(ttlSecNode.validTo, "2024-05-01T00:01:30.000Z");
      assert.equal(ttlDayNode.validTo, "2024-05-03T00:00:00.000Z");

      for (const format of ["both", "compact_markdown"] as const) {
        const beforeSecEnd = compileContext(store, {
          graphId: gBoundary.id,
          format,
          maxOutputChars: 1200,
          asOfValidTime: "2024-05-01T00:01:29.999Z",
        });
        assert.equal(beforeSecEnd.diagnostics.activeCandidates, 2);
        assert.equal(beforeSecEnd.diagnostics.temporalFilteredCount, 0);
        assertPartitionInvariant(beforeSecEnd);
        assert.deepEqual(compiledNodeIds(beforeSecEnd), ["ttl_day_node", "ttl_sec_node"]);
        assert.ok(beforeSecEnd.promptText.includes("TTL_SEC_FACT"));
        assert.ok(beforeSecEnd.promptText.includes("TTL_DAY_FACT"));

        for (const ts of [
          "2024-05-01T00:01:30.000Z",
          "2024-05-01T00:01:30.001Z",
          "2024-05-02T23:59:59.999Z",
        ]) {
          const res = compileContext(store, {
            graphId: gBoundary.id,
            format,
            maxOutputChars: 1200,
            asOfValidTime: ts,
          });
          assert.equal(res.diagnostics.activeCandidates, 1);
          assert.equal(res.diagnostics.temporalFilteredCount, 1);
          assertPartitionInvariant(res);
          assert.deepEqual(compiledNodeIds(res), ["ttl_day_node"]);
          assert.ok(res.promptText.includes("TTL_DAY_FACT"));
          assertNoLeakage(res, ["TTL_SEC_FACT"], ["ttl_sec_node"], { allowExcludedIds: true });
          assert.ok(
            res.excludedNodes.some(
              (e) => e.id === "ttl_sec_node" && e.reason === "out_of_temporal_window",
            ),
          );
        }

        const atDayEndUtc = compileContext(store, {
          graphId: gBoundary.id,
          format,
          maxOutputChars: 1200,
          asOfValidTime: "2024-05-03T00:00:00.000Z",
        });
        const atDayEndTz = compileContext(store, {
          graphId: gBoundary.id,
          format,
          maxOutputChars: 1200,
          asOfValidTime: "2024-05-03T08:00:00+08:00",
        });
        for (const res of [atDayEndUtc, atDayEndTz]) {
          assert.equal(res.diagnostics.activeCandidates, 0);
          assert.equal(res.diagnostics.temporalFilteredCount, 2);
          assertPartitionInvariant(res);
          assertNoLeakage(
            res,
            ["TTL_SEC_FACT", "TTL_DAY_FACT"],
            ["ttl_sec_node", "ttl_day_node"],
            { allowExcludedIds: true },
          );
          assert.ok(
            res.excludedNodes.some(
              (e) => e.id === "ttl_sec_node" && e.reason === "out_of_temporal_window",
            ),
          );
          assert.ok(
            res.excludedNodes.some(
              (e) => e.id === "ttl_day_node" && e.reason === "out_of_temporal_window",
            ),
          );
        }
        assert.equal(atDayEndUtc.promptText, atDayEndTz.promptText);
      }
    } finally {
      for (const s of stores) s.close();
      restoreEnv();
    }
  });

  it("14. never freezes TTL or explicit-validTo Zone 1 nodes so superseded expired nodes never remain in live promptText", async () => {
    const restoreEnv = saveAndClearAclEnv();
    const stores: GraphStore[] = [];

    try {
      await withMockNow(Date.parse("2026-01-01T00:00:00.000Z"), async (advanceMs) => {
        const store = new GraphStore(":memory:");
        stores.push(store);

        // Scenario A: TTL pinned Zone 1 node superseded BEFORE expiry
        const g = store.createGraph({ name: "ttl-z1-superseded-before-expiry", defaultBudget: 1200 });
        store.addNode(g.id, {
          id: "z1_perm",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:perm",
          content: "Z1_PERM_V1: permanent baseline directive.",
        });
        const z1TempV1 = store.addNode(g.id, {
          id: "z1_temp_v1",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:temp",
          ttlSeconds: 30,
          content: "Z1_TEMP_V1_EPHEMERAL: temporary directive.",
        });
        assert.ok(z1TempV1.validTo !== null);

        const live1 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
        assert.ok(live1.zone1Nodes.some((n) => n.id === "z1_temp_v1"));
        assert.ok(live1.promptText.includes("Z1_TEMP_V1_EPHEMERAL"));
        assert.equal(store.getNodeRaw(g.id, "z1_temp_v1").frozenRender, null);
        assert.ok(store.getNodeRaw(g.id, "z1_perm").frozenRender !== null);
        assertPartitionInvariant(live1);

        // Advance 5s (still before 30s expiry) and supersede z1_temp_v1 with a permanent node
        advanceMs(5_000);
        store.addNode(g.id, {
          id: "z1_temp_v2",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:temp",
          content: "Z1_TEMP_V2_PERMANENT: replacement directive.",
        });
        const tempV1Superseded = store.getNodeRaw(g.id, "z1_temp_v1");
        assert.equal(tempV1Superseded.status, "superseded");
        assert.equal(tempV1Superseded.supersededBy, "z1_temp_v2");

        const live2 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
        assert.ok(live2.promptText.includes("Z1_TEMP_V2_PERMANENT"));
        assert.ok(!live2.promptText.includes('<revision of="z1_temp_v1"'));
        assertNoLeakage(live2, ["Z1_TEMP_V1_EPHEMERAL"], ["z1_temp_v1"], { allowExcludedIds: true });
        assert.equal(store.getNodeRaw(g.id, "z1_temp_v1").frozenRender, null);
        assert.ok(store.getNodeRaw(g.id, "z1_temp_v2").frozenRender !== null);
        assert.deepEqual(
          live2.zone1Nodes.map((n) => n.id),
          ["z1_perm", "z1_temp_v2"],
        );
        assertPartitionInvariant(live2);

        // Advance past z1_temp_v1.validTo (+60s total)
        advanceMs(55_000);
        assert.ok(Date.now() > Date.parse(z1TempV1.validTo!));

        const live3 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
        assert.ok(!live3.promptText.includes("Z1_TEMP_V1_EPHEMERAL"));
        assert.ok(!zone1Section(live3.promptText).includes("z1_temp_v1"));
        assertNoLeakage(live3, ["Z1_TEMP_V1_EPHEMERAL"], ["z1_temp_v1"], { allowExcludedIds: true });
        assert.ok(live3.promptText.includes("Z1_PERM_V1"));
        assert.ok(live3.promptText.includes("Z1_TEMP_V2_PERMANENT"));
        assert.ok(store.getNodeRaw(g.id, "z1_perm").frozenRender !== null);
        assert.ok(store.getNodeRaw(g.id, "z1_temp_v2").frozenRender !== null);
        assert.deepEqual(
          live3.zone1Nodes.map((n) => n.id),
          ["z1_perm", "z1_temp_v2"],
        );
        assertPartitionInvariant(live3);
        assert.equal(live3.kvCache.prefixCachedTokens, live2.kvCache.totalTokens);

        // Scenario C: Permanent Zone 1 node z1_perm superseded after freeze by z1_perm_v2
        store.addNode(g.id, {
          id: "z1_perm_v2",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:perm",
          content: "Z1_PERM_V2: updated permanent baseline directive.",
        });
        const permSuperseded = store.getNodeRaw(g.id, "z1_perm");
        assert.equal(permSuperseded.status, "superseded");
        assert.equal(permSuperseded.supersededBy, "z1_perm_v2");
        assert.ok(permSuperseded.frozenRender !== null);

        const live4 = compileContext(store, { graphId: g.id, maxTokens: 1200 });
        const z1Prefix4 = zone1Section(live4.promptText);
        assert.equal(
          z1Prefix4,
          zone1Section(live3.promptText),
          "frozen permanent Zone 1 spine must stay byte-identical across supersession",
        );
        assert.ok(z1Prefix4.includes("Z1_PERM_V1"));
        assert.ok(live4.promptText.includes('<revision of="z1_perm" v="2">'));
        assert.ok(live4.promptText.includes("Z1_PERM_V2"));
        assert.ok(
          store.getNodeRaw(g.id, "z1_perm_v2").frozenRender?.startsWith('<revision of="z1_perm" v="2">'),
        );
        assert.deepEqual(
          live4.zone1Nodes.map((n) => n.id),
          ["z1_temp_v2", "z1_perm_v2"],
        );
        assert.ok(
          live4.excludedNodes.some(
            (e) => e.id === "z1_perm" && e.reason === "superseded" && e.supersededBy === "z1_perm_v2",
          ),
        );
        assert.ok(live4.kvCache.prefixCachedTokens >= live3.kvCache.zone1Tokens);
        assertPartitionInvariant(live4);

        // Scenario B: Explicit validTo without ttlSeconds on a pinned Zone 1 node
        const gExp = store.createGraph({ name: "explicit-valid-to-z1-superseded", defaultBudget: 1200 });
        const explicitValidTo = new Date(Date.now() + 60_000).toISOString();
        const expV1 = store.addNode(gExp.id, {
          id: "z1_exp_v1",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:explicit-ttl",
          validTo: explicitValidTo,
          content: "Z1_EXP_V1_BOUNDED: explicit validTo directive.",
        });
        assert.equal(expV1.validTo, explicitValidTo);

        const expLive1 = compileContext(store, { graphId: gExp.id, maxTokens: 1200 });
        assert.ok(expLive1.zone1Nodes.some((n) => n.id === "z1_exp_v1"));
        assert.ok(expLive1.promptText.includes("Z1_EXP_V1_BOUNDED"));
        assert.equal(store.getNodeRaw(gExp.id, "z1_exp_v1").frozenRender, null);
        assertPartitionInvariant(expLive1);

        advanceMs(10_000);
        store.addNode(gExp.id, {
          id: "z1_exp_v2",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:explicit-ttl",
          content: "Z1_EXP_V2_PERMANENT: replacement permanent directive.",
        });
        const expV1Superseded = store.getNodeRaw(gExp.id, "z1_exp_v1");
        assert.equal(expV1Superseded.status, "superseded");
        assert.equal(expV1Superseded.supersededBy, "z1_exp_v2");
        assert.equal(expV1Superseded.frozenRender, null);

        const expLive2 = compileContext(store, { graphId: gExp.id, maxTokens: 1200 });
        assert.ok(expLive2.promptText.includes("Z1_EXP_V2_PERMANENT"));
        assert.ok(!expLive2.promptText.includes('<revision of="z1_exp_v1"'));
        assertNoLeakage(expLive2, ["Z1_EXP_V1_BOUNDED"], ["z1_exp_v1"], { allowExcludedIds: true });
        assert.equal(store.getNodeRaw(gExp.id, "z1_exp_v1").frozenRender, null);
        assert.ok(store.getNodeRaw(gExp.id, "z1_exp_v2").frozenRender !== null);
        assertPartitionInvariant(expLive2);

        advanceMs(60_000);
        assert.ok(Date.now() > Date.parse(explicitValidTo));

        const expLive3 = compileContext(store, { graphId: gExp.id, maxTokens: 1200 });
        assert.ok(!expLive3.promptText.includes("Z1_EXP_V1_BOUNDED"));
        assert.ok(!zone1Section(expLive3.promptText).includes("z1_exp_v1"));
        assertNoLeakage(expLive3, ["Z1_EXP_V1_BOUNDED"], ["z1_exp_v1"], { allowExcludedIds: true });
        assert.ok(expLive3.promptText.includes("Z1_EXP_V2_PERMANENT"));
        assert.equal(store.getNodeRaw(gExp.id, "z1_exp_v1").frozenRender, null);
        assert.ok(store.getNodeRaw(gExp.id, "z1_exp_v2").frozenRender !== null);
        assertPartitionInvariant(expLive3);
        assert.equal(expLive3.kvCache.prefixCachedTokens, expLive2.kvCache.totalTokens);
      });
    } finally {
      for (const s of stores) s.close();
      restoreEnv();
    }
  });

  it("15. scrubs pre-existing expired frozen explicit-validTo Zone 1 rows while preserving permanent frozen superseded and retracted nodes", async () => {
    const restoreEnv = saveAndClearAclEnv();
    const stores: GraphStore[] = [];

    try {
      await withMockNow(Date.parse("2026-01-01T00:00:00.000Z"), async (advanceMs) => {
        const store = new GraphStore(":memory:");
        stores.push(store);

        const g = store.createGraph({ name: "legacy-frozen-expired-z1", defaultBudget: 1600 });
        const explicitValidTo = "2026-01-01T00:00:30.000Z";

        const z1Perm = store.addNode(g.id, {
          id: "z1_perm",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:perm",
          content: "Z1_PERM_KEEP: permanent baseline directive.",
        });
        assert.equal(z1Perm.validTo, null);

        const z1LegacySup = store.addNode(g.id, {
          id: "z1_legacy_sup",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:legacy",
          validTo: explicitValidTo,
          content: "LEGACY_SUP_SECRET_EXPIRED: old temporary rule.",
        });
        assert.equal(z1LegacySup.validTo, explicitValidTo);

        const z1LegacyRet = store.addNode(g.id, {
          id: "z1_legacy_ret",
          kind: "constraint",
          tier: "pinned_prefix",
          validTo: explicitValidTo,
          content: "LEGACY_RET_EXPIRED: old retracted temp rule.",
        });
        assert.equal(z1LegacyRet.validTo, explicitValidTo);

        const z1PermRet = store.addNode(g.id, {
          id: "z1_perm_ret",
          kind: "constraint",
          tier: "pinned_prefix",
          content: "PERM_RET_KEEP: permanent retracted directive.",
        });
        assert.equal(z1PermRet.validTo, null);

        // Initial compile freezes permanent nodes normally while leaving bounded nodes unfrozen
        const liveInit = compileContext(store, { graphId: g.id, maxTokens: 1600 });
        assert.ok(store.getNodeRaw(g.id, "z1_perm").frozenRender !== null);
        assert.ok(store.getNodeRaw(g.id, "z1_perm_ret").frozenRender !== null);
        assert.equal(store.getNodeRaw(g.id, "z1_legacy_sup").frozenRender, null);
        assert.equal(store.getNodeRaw(g.id, "z1_legacy_ret").frozenRender, null);
        assertPartitionInvariant(liveInit);

        // Simulate pre-upgrade SQLite rows where explicit-validTo Zone 1 nodes were already frozen
        store.freezeNodeRender(
          g.id,
          "z1_legacy_sup",
          '<node id="z1_legacy_sup" kind="constraint" scope="global" lod="full" resource="policy:legacy" v="1">\nLEGACY_SUP_SECRET_EXPIRED: old temporary rule.\n</node>',
        );
        store.freezeNodeRender(
          g.id,
          "z1_legacy_ret",
          '<node id="z1_legacy_ret" kind="constraint" scope="global" lod="full">\nLEGACY_RET_EXPIRED: old retracted temp rule.\n</node>',
        );
        assert.ok(store.getNodeRaw(g.id, "z1_legacy_sup").frozenRender !== null);
        assert.ok(store.getNodeRaw(g.id, "z1_legacy_ret").frozenRender !== null);

        // Advance to t = +5s (still before validTo = +30s): supersede z1_legacy_sup and retract z1_legacy_ret & z1_perm_ret
        advanceMs(5_000);
        const z1LegacyV2 = store.addNode(g.id, {
          id: "z1_legacy_v2",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:legacy",
          content: "LEGACY_V2_ACTIVE: replacement rule.",
        });
        store.updateNode(g.id, "z1_legacy_ret", { status: "retracted" });
        store.updateNode(g.id, "z1_perm_ret", { status: "retracted" });

        // Confirm explicit validTo is distinct from invalidatedAt and successor validFrom
        const legacySupRow = store.getNodeRaw(g.id, "z1_legacy_sup");
        const legacyRetRow = store.getNodeRaw(g.id, "z1_legacy_ret");
        const permRetRow = store.getNodeRaw(g.id, "z1_perm_ret");
        assert.equal(legacySupRow.status, "superseded");
        assert.equal(legacySupRow.supersededBy, "z1_legacy_v2");
        assert.equal(legacySupRow.validTo, explicitValidTo);
        assert.equal(legacySupRow.invalidatedAt, "2026-01-01T00:00:05.000Z");
        assert.equal(z1LegacyV2.validFrom, "2026-01-01T00:00:05.000Z");
        assert.notEqual(legacySupRow.validTo, legacySupRow.invalidatedAt);
        assert.notEqual(legacySupRow.validTo, z1LegacyV2.validFrom);

        assert.equal(legacyRetRow.status, "retracted");
        assert.equal(legacyRetRow.validTo, explicitValidTo);
        assert.equal(legacyRetRow.invalidatedAt, "2026-01-01T00:00:05.000Z");
        assert.notEqual(legacyRetRow.validTo, legacyRetRow.invalidatedAt);

        assert.equal(permRetRow.status, "retracted");
        assert.equal(permRetRow.validTo, "2026-01-01T00:00:05.000Z");
        assert.equal(permRetRow.invalidatedAt, permRetRow.validTo);

        assert.equal(legacySupRow.frozenRender, null);
        assert.equal(legacyRetRow.frozenRender, null);

        // Compile live before expiry (t = +5s): the replacement renders without a legacy frozen prefix.
        const liveBeforeExpiry = compileContext(store, { graphId: g.id, maxTokens: 1600 });
        assert.ok(liveBeforeExpiry.promptText.includes("LEGACY_V2_ACTIVE"));
        assert.ok(liveBeforeExpiry.zone1Nodes.some((n) => n.id === "z1_legacy_v2"));
        assert.ok(store.getNodeRaw(g.id, "z1_legacy_v2").frozenRender !== null);
        assert.ok(store.getNodeRaw(g.id, "z1_perm_ret").frozenRender !== null);
        assertPartitionInvariant(liveBeforeExpiry);

        // Advance past explicit validTo (t = +60s total)
        advanceMs(55_000);
        assert.ok(Date.now() > Date.parse(explicitValidTo));

        const liveAfter = compileContext(store, { graphId: g.id, maxTokens: 1600 });
        const z1After = zone1Section(liveAfter.promptText);
        assert.ok(!z1After.includes("LEGACY_SUP_SECRET_EXPIRED"));
        assert.ok(!z1After.includes("LEGACY_RET_EXPIRED"));
        assert.ok(!liveAfter.promptText.includes('<revision of="z1_legacy_sup"'));
        assertNoLeakage(
          liveAfter,
          ["LEGACY_SUP_SECRET_EXPIRED", "LEGACY_RET_EXPIRED"],
          ["z1_legacy_sup", "z1_legacy_ret"],
          { allowExcludedIds: true },
        );
        assert.ok(z1After.includes("LEGACY_V2_ACTIVE"));
        assert.ok(liveAfter.zone1Nodes.some((n) => n.id === "z1_legacy_v2"));
        assert.ok(z1After.includes("Z1_PERM_KEEP"));
        assert.ok(liveAfter.zone1Nodes.some((n) => n.id === "z1_perm"));
        assert.ok(z1After.includes("PERM_RET_KEEP"));
        assert.ok(!liveAfter.zone1Nodes.some((n) => n.id === "z1_perm_ret"));
        assert.ok(
          liveAfter.excludedNodes.some(
            (e) => e.id === "z1_perm_ret" && e.reason === "retracted",
          ),
        );
        assertPartitionInvariant(liveAfter);

        // Historical query at t = +2s still resolves z1_legacy_sup accurately
        const hist = compileContext(store, {
          graphId: g.id,
          maxTokens: 1600,
          asOfValidTime: "2026-01-01T00:00:02.000Z",
        });
        assert.ok(hist.zone1Nodes.some((n) => n.id === "z1_legacy_sup"));
        assert.ok(hist.promptText.includes("LEGACY_SUP_SECRET_EXPIRED"));
        assert.ok(!hist.zone1Nodes.some((n) => n.id === "z1_legacy_v2"));
        assertPartitionInvariant(hist);

        // Permanent Zone 1 node superseded by z1_perm_v2 (validTo === z1_perm_v2.validFrom) stays in Zone 1 spine with <revision>
        const z1PermV2 = store.addNode(g.id, {
          id: "z1_perm_v2",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:perm",
          content: "Z1_PERM_V2: updated permanent baseline directive.",
        });
        const permSupRow = store.getNodeRaw(g.id, "z1_perm");
        assert.equal(permSupRow.status, "superseded");
        assert.equal(permSupRow.supersededBy, "z1_perm_v2");
        assert.equal(permSupRow.validTo, z1PermV2.validFrom);

        const liveAfterPermSup = compileContext(store, { graphId: g.id, maxTokens: 1600 });
        const z1AfterPermSup = zone1Section(liveAfterPermSup.promptText);
        assert.equal(
          z1AfterPermSup,
          z1After,
          "frozen permanent Zone 1 spine must stay byte-identical across permanent supersession",
        );
        assert.ok(z1AfterPermSup.includes("Z1_PERM_KEEP"));
        assert.ok(z1AfterPermSup.includes("PERM_RET_KEEP"));
        assert.ok(z1AfterPermSup.includes("LEGACY_V2_ACTIVE"));
        assert.ok(!liveAfterPermSup.promptText.includes('<revision of="z1_legacy_sup"'));
        assert.ok(liveAfterPermSup.promptText.includes('<revision of="z1_perm" v="2">'));
        assert.ok(liveAfterPermSup.promptText.includes("Z1_PERM_V2"));
        assert.ok(
          store.getNodeRaw(g.id, "z1_perm_v2").frozenRender?.startsWith('<revision of="z1_perm" v="2">'),
        );
        assert.ok(
          liveAfterPermSup.excludedNodes.some(
            (e) => e.id === "z1_perm" && e.reason === "superseded" && e.supersededBy === "z1_perm_v2",
          ),
        );
        assertNoLeakage(
          liveAfterPermSup,
          ["LEGACY_SUP_SECRET_EXPIRED", "LEGACY_RET_EXPIRED"],
          ["z1_legacy_sup", "z1_legacy_ret"],
          { allowExcludedIds: true },
        );
        assertPartitionInvariant(liveAfterPermSup);
      });
    } finally {
      for (const s of stores) s.close();
      restoreEnv();
    }
  });

  it("16. keeps an expired legacy frozen Zone 1 loser out of live prompts after resolveConflict", async () => {
    const store = new GraphStore(":memory:");
    try {
      await withMockNow(Date.parse("2026-01-01T00:00:00.000Z"), async (advanceMs) => {
        const graph = store.createGraph({ name: "Expired frozen conflict", defaultBudget: 1200 });
        const loser = store.addNode(graph.id, {
          id: "bounded_loser",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:conflict",
          ttlSeconds: 30,
          content: "BOUNDED_LOSER: temporary policy.",
        });
        const winner = store.addNode(graph.id, {
          id: "permanent_winner",
          kind: "constraint",
          tier: "pinned_prefix",
          resourceKey: "policy:conflict",
          expectedVersion: 99,
          onConflict: "fork_conflict",
          content: "PERMANENT_WINNER: approved policy.",
        });
        const legacyRender = '<node id="bounded_loser" kind="constraint" lod="full">BOUNDED_LOSER</node>';
        store.freezeNodeRender(graph.id, loser.id, legacyRender);
        assert.equal(store.getNodeRaw(graph.id, loser.id).frozenRender, legacyRender);
        assert.ok(compileContext(store, { graphId: graph.id }).promptText.includes("BOUNDED_LOSER"));

        advanceMs(60_000);
        assert.ok(!compileContext(store, { graphId: graph.id }).promptText.includes("BOUNDED_LOSER"));
        store.resolveConflict(graph.id, { winnerNodeId: winner.id, loserNodeId: loser.id });

        const result = compileContext(store, { graphId: graph.id });
        assert.ok(result.promptText.includes("PERMANENT_WINNER"));
        assert.ok(!result.promptText.includes("BOUNDED_LOSER"));
        const resolved = store.getNodeRaw(graph.id, loser.id);
        assert.equal(resolved.status, "superseded");
        assert.equal(resolved.validTo, "2026-01-01T00:00:30.000Z");
        assert.equal(resolved.invalidatedAt, "2026-01-01T00:01:00.000Z");
        assert.equal(resolved.frozenRender, null);
      });
    } finally {
      store.close();
    }
  });
});
