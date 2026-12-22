import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  ContextGraphError,
  GraphStore,
  compileContext,
  isNodeInTemporalWindow,
  validateCompileOptions,
} from "./index.ts";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function zone1Section(promptText: string): string {
  const start = promptText.indexOf("<zone_1_stable_prefix>");
  const endTag = "</zone_1_stable_prefix>";
  const end = promptText.indexOf(endTag);
  assert.ok(start >= 0 && end > start, "promptText must contain zone_1_stable_prefix");
  return promptText.slice(start, end + endTag.length);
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
});
