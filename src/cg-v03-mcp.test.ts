import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { GraphStore } from "./graph-store.ts";
import { ContextGraphMcpSession } from "./mcp.ts";

let store: GraphStore;
let session: ContextGraphMcpSession;

function itWithGraph(name: string, fn: () => void): void {
  it(name, () => {
    store = new GraphStore(":memory:");
    session = new ContextGraphMcpSession(store);
    call("cg_create_graph", { id: "g", name: "v0.3" });
    try {
      fn();
    } finally {
      store.close();
    }
  });
}

function rpc(method: string, params?: Record<string, unknown>): any {
  return session.handleMessage({ jsonrpc: "2.0", id: 1, method, params });
}

function call(name: string, args: Record<string, unknown>): any {
  const { result } = rpc("tools/call", { name, arguments: args });
  const out = JSON.parse(result.content[0].text);
  assert.equal(result.isError, out.ok === false, result.content[0].text);
  return out;
}

function add(args: Record<string, unknown>): any {
  const out = call("cg_add_node", { graphId: "g", kind: "fact", ...args });
  assert.equal(out.ok, true, out.message);
  return out.node;
}

function assertInvalid(name: string, args: Record<string, unknown>): void {
  const out = call(name, { graphId: "g", ...args });
  assert.equal(out.code, "VALIDATION_ERROR", `${name} ${JSON.stringify(args)}`);
}

const ids = (items: Array<{ id?: string }>) => items.map((item) => item.id);

describe("v0.3 MCP tool surface", () => {
  itWithGraph("serves v0.3 tools on the second tools/list page", () => {
    const first = rpc("tools/list").result;
    assert.equal(first.tools.length, 8);
    const second = rpc("tools/list", { cursor: first.nextCursor }).result;
    assert.equal(second.nextCursor, undefined);
    assert.deepEqual(
      second.tools.map((t: any) => [t.name, t.annotations.readOnlyHint]),
      [
        ["cg_resolve_conflict", false],
        ["cg_fork_graph", false],
        ["cg_merge_graph", false],
        ["cg_query_timeline", true],
        ["cg_export_knowledge_bundle", true],
      ],
    );
    assert.equal(rpc("tools/list", { cursor: "bogus" }).error.code, -32602);
  });

  itWithGraph("declares v0.3 arguments on cg_add_node and cg_compile_context", () => {
    const tools: any[] = rpc("tools/list").result.tools;
    const props = (name: string) =>
      Object.keys(tools.find((t) => t.name === name).inputSchema.properties);
    for (const key of [
      "authorId", "authority", "aclScopes", "expectedParentNodeId", "expectedVersion",
      "onConflict", "validFrom", "validTo", "evidenceRefs",
    ]) {
      assert.ok(props("cg_add_node").includes(key), key);
    }
    for (const key of ["viewerScopes", "asOfValidTime", "asOfRecordedTime"]) {
      assert.ok(props("cg_compile_context").includes(key), key);
    }
  });
});

describe("v0.3 cg_add_node", () => {
  itWithGraph("rejects a stale CAS write with retry details", () => {
    add({ id: "v1", resourceKey: "k", content: "one" });
    add({ id: "v2", resourceKey: "k", content: "two", expectedParentNodeId: "v1" });
    const out = call("cg_add_node", {
      graphId: "g", kind: "fact", resourceKey: "k", content: "stale",
      expectedParentNodeId: "v1", onConflict: "reject",
    });
    assert.equal(out.code, "CAS_CONFLICT");
    assert.equal(out.resourceKey, "k");
    assert.equal(out.actualHeadNodeId, "v2");
    assert.equal(out.expectedParentNodeId, "v1");
  });

  itWithGraph("forks a conflict by default and resolves it", () => {
    add({ id: "v1", resourceKey: "k", content: "one" });
    add({ id: "v2", resourceKey: "k", content: "two", expectedVersion: 99 });
    assert.equal(store.getNode("g", "v1").status, "active");
    assert.equal(store.listEdges("g", { kind: "conflicts_with" }).length, 1);

    const out = call("cg_resolve_conflict", { graphId: "g", winnerNodeId: "v2", loserNodeId: "v1" });
    assert.equal(out.loser.status, "superseded");
    assert.equal(out.supersedesEdge.sourceId, "v2");
    assert.equal(out.winner.embedding, undefined);
    assert.equal(store.listEdges("g", { kind: "conflicts_with" }).length, 0);
  });

  itWithGraph("guards higher authority and stores provenance", () => {
    add({ id: "pin", resourceKey: "k", content: "human", authority: "human_pinned" });
    const node = add({
      id: "agent", resourceKey: "k", content: "agent", authorId: "bot",
      evidenceRefs: [{ kind: "file", ref: "src/a.ts" }],
    });
    assert.equal(node.authority, "agent_proposal");
    assert.equal(node.authorId, "bot");
    assert.deepEqual(node.evidenceRefs, [{ kind: "file", ref: "src/a.ts" }]);
    assert.equal(store.getNode("g", "pin").status, "active");
    assert.equal(store.listEdges("g", { kind: "conflicts_with" }).length, 1);
  });

  itWithGraph("fails closed on malformed v0.3 fields instead of publishing the node", () => {
    for (const bad of [
      { aclScopes: "team-a" },
      { aclScopes: ["  "] },
      { authorId: 7 },
      { expectedVersion: "1" },
      { expectedParentNodeId: 1 },
      { validFrom: "yesterday" },
      { validTo: "2026-01-01T00:00:00" },
      { evidenceRefs: [null] },
      { evidenceRefs: [{ kind: "nope", ref: "x" }] },
    ]) {
      assertInvalid("cg_add_node", { kind: "fact", content: "x", ...bad });
    }
    assert.equal(store.getStats("g").totalNodes, 0);
  });

  itWithGraph("rejects malformed evidenceRefs instead of coercing them", () => {
    for (const evidenceRefs of [
      [{ kind: "file", ref: "" }],
      [{ kind: "file", ref: "   " }],
      [null],
      ["src/a.ts"],
      [1],
      [[{ kind: "file", ref: "src/a.ts" }]],
      [{ kind: "file", ref: 1 }],
      [{ kind: "file", ref: "src/a.ts", digest: 1 }],
      [{ kind: "file", ref: "src/a.ts", label: true }],
      "src/a.ts",
    ]) {
      assertInvalid("cg_add_node", { kind: "fact", content: "x", evidenceRefs });
    }
    const node = add({
      id: "trimmed",
      content: "ok",
      evidenceRefs: [{ kind: "file", ref: "  src/a.ts  ", digest: "abc", label: "auth" }],
    });
    assert.deepEqual(node.evidenceRefs, [{ kind: "file", ref: "src/a.ts", digest: "abc", label: "auth" }]);
    assert.equal(store.getStats("g").totalNodes, 1);
  });

  itWithGraph("rejects expectedVersion below 1 or non-integers", () => {
    add({ id: "v1", resourceKey: "k", content: "one" });
    for (const expectedVersion of [0, -1, 1.5, "1"]) {
      assertInvalid("cg_add_node", {
        kind: "fact", resourceKey: "k", content: "two", expectedVersion,
      });
    }
    add({ id: "v2", resourceKey: "k", content: "two", expectedVersion: 99 });
    assert.equal(store.getNode("g", "v1").status, "active");
    assert.equal(store.listEdges("g", { kind: "conflicts_with" }).length, 1);
  });

  itWithGraph("rejects blank or numeric expectedParentNodeId", () => {
    add({ id: "v1", resourceKey: "k", content: "one" });
    for (const expectedParentNodeId of ["", "   ", 1]) {
      assertInvalid("cg_add_node", {
        kind: "fact", resourceKey: "k", content: "two", expectedParentNodeId,
      });
    }
    assert.equal(store.getStats("g").totalNodes, 1);
  });
});

describe("v0.3 MCP identifier validation", () => {
  itWithGraph("rejects numeric or blank identifiers without coercing them", () => {
    add({ id: "v1", content: "one" });
    for (const graphId of [123, "", "   "]) {
      const out = call("cg_add_node", { graphId, kind: "fact", content: "x" });
      assert.equal(out.code, "VALIDATION_ERROR", JSON.stringify({ graphId }));
    }
    assertInvalid("cg_expand_node", { nodeId: 123 });
    assertInvalid("cg_expand_node", { nodeId: "" });
    assertInvalid("cg_expand_node", { nodeId: "  " });
    assertInvalid("cg_link_nodes", { sourceId: 123, targetId: "v1", kind: "depends_on" });
    assertInvalid("cg_link_nodes", { sourceId: "v1", targetId: "  ", kind: "depends_on" });
    assertInvalid("cg_resolve_conflict", { winnerNodeId: 123, loserNodeId: "v1" });
    assertInvalid("cg_resolve_conflict", { winnerNodeId: "v1", loserNodeId: "" });
    assertInvalid("cg_merge_graph", { sourceGraphId: 123 });
    assertInvalid("cg_merge_graph", { sourceGraphId: "  " });
    assertInvalid("cg_add_node", { id: 123, kind: "fact", content: "x" });
    assertInvalid("cg_add_node", { id: "  ", kind: "fact", content: "x" });
    assertInvalid("cg_fork_graph", { childGraphId: 123 });
    assertInvalid("cg_fork_graph", { childGraphId: "" });
    assertInvalid("cg_query_timeline", { resourceKey: "  " });
    const created = call("cg_create_graph", { id: 123, name: "n" });
    assert.equal(created.code, "VALIDATION_ERROR");
    const numericName = rpc("tools/call", { name: 123, arguments: { graphId: "g" } });
    const numericOut = JSON.parse(numericName.result.content[0].text);
    assert.equal(numericName.result.isError, true);
    assert.equal(numericOut.code, "VALIDATION_ERROR");
    assert.equal(store.getStats("g").totalNodes, 1);
  });
});

describe("v0.3 reads", () => {
  itWithGraph("applies viewerScopes and asOfValidTime to cg_compile_context", () => {
    add({ content: "PUBLIC-MARK" });
    add({ content: "SECRET-MARK", aclScopes: ["team-a"] });
    add({ content: "OLD-MARK", validFrom: "2020-01-01T00:00:00Z", validTo: "2021-01-01T00:00:00Z" });

    const hidden = call("cg_compile_context", { graphId: "g", viewerScopes: [] });
    assert.match(hidden.promptText, /PUBLIC-MARK/);
    assert.ok(!JSON.stringify(hidden).includes("SECRET-MARK"));
    const allowed = call("cg_compile_context", { graphId: "g", viewerScopes: ["team-a"] });
    assert.match(allowed.promptText, /SECRET-MARK/);
    const past = call("cg_compile_context", { graphId: "g", asOfValidTime: "2020-06-01T00:00:00Z" });
    assert.match(past.promptText, /OLD-MARK/);
    assert.ok(!past.promptText.includes("PUBLIC-MARK"));
  });

  itWithGraph("returns the complete CompileResult from cg_compile_context", () => {
    add({ content: "hello" });
    const out = call("cg_compile_context", { graphId: "g", focusQuery: "hello", maxTokens: 512 });
    assert.equal(out.ok, true);
    for (const key of [
      "focusQuery", "activeScope", "maxTokens", "messages", "promptText",
      "agentLoopMessages", "tokenIds", "zone1Nodes", "zone2Nodes", "excludedNodes",
      "conflicts", "kvCache", "diagnostics", "graphId",
    ]) {
      assert.ok(key in out, key);
    }
    assert.equal(out.graphId, "g");
    assert.equal(out.focusQuery, "hello");
    assert.equal(typeof out.activeScope, "string");
    assert.equal(typeof out.maxTokens, "number");
    assert.ok(Array.isArray(out.messages));
    assert.ok(Array.isArray(out.agentLoopMessages));
    assert.ok(Array.isArray(out.tokenIds));
    assert.ok(Array.isArray(out.zone1Nodes));
    assert.ok(Array.isArray(out.zone2Nodes));
    assert.ok(Array.isArray(out.excludedNodes));
    assert.ok(Array.isArray(out.conflicts));
    assert.equal(typeof out.promptText, "string");
    assert.equal(typeof out.kvCache, "object");
    assert.equal(typeof out.diagnostics, "object");
  });

  itWithGraph("hides ACL nodes from cg_expand_node like missing ones", () => {
    add({ id: "secret", content: "SECRET-MARK", aclScopes: ["team-a"] });
    const expand = (extra: Record<string, unknown>) =>
      call("cg_expand_node", { graphId: "g", nodeId: "secret", ...extra });
    assert.equal(expand({ viewerScopes: [] }).code, "NOT_FOUND");
    assert.equal(expand({ viewerScopes: ["team-a"] }).content, "SECRET-MARK");
    assert.equal(expand({}).content, "SECRET-MARK");
    assertInvalid("cg_expand_node", { nodeId: "secret", viewerScopes: "team-a" });
  });

  itWithGraph("queries the timeline across timezones with ACL filtering", () => {
    add({
      id: "old", resourceKey: "k", content: "old",
      validFrom: "2020-01-01T08:00:00+08:00", validTo: "2021-01-01",
    });
    add({ id: "secret", content: "secret", aclScopes: ["team-a"] });
    assert.equal(store.getNode("g", "old").validFrom, "2020-01-01T00:00:00.000Z");

    const at = call("cg_query_timeline", {
      graphId: "g", resourceKey: "k", asOfValidTime: "2020-01-01T09:00:00+08:00",
    });
    assert.deepEqual(ids(at.entries), ["old"]);
    assert.equal(at.entries[0].embedding, undefined);
    assert.deepEqual(ids(call("cg_query_timeline", { graphId: "g", viewerScopes: [] }).entries), ["old"]);
    assertInvalid("cg_query_timeline", { viewerScopes: "team-a" });
    assertInvalid("cg_query_timeline", { asOfRecordedTime: "soon" });
    assertInvalid("cg_query_timeline", { resourceKey: 1 });
  });

  itWithGraph("exports a filtered knowledge bundle", () => {
    add({ id: "kb", content: "verified", authority: "kb_verified" });
    add({ id: "draft", content: "draft" });
    add({ id: "secret", content: "secret", authority: "kb_verified", aclScopes: ["team-a"] });

    const out = call("cg_export_knowledge_bundle", {
      graphId: "g", viewerScopes: [], kinds: ["fact"], minAuthority: "kb_verified",
    });
    assert.deepEqual(ids(out.items), ["kb"]);
    assert.match(out.markdown, /verified/);
    assert.equal(out.summary, undefined);
    assertInvalid("cg_export_knowledge_bundle", { minAuthority: "nope" });
    assertInvalid("cg_export_knowledge_bundle", { kinds: "fact" });
    assertInvalid("cg_export_knowledge_bundle", { viewerScopes: "team-a" });
  });
});

describe("v0.3 fork and merge", () => {
  itWithGraph("forks the visible frame and merges child work back", () => {
    add({ id: "rule", kind: "constraint", content: "rule" });
    add({ id: "secret", kind: "constraint", content: "secret", aclScopes: ["team-a"] });

    const fork = call("cg_fork_graph", { graphId: "g", childGraphId: "child", viewerScopes: [] });
    assert.equal(fork.graph.id, "child");
    assert.deepEqual(fork.copiedNodeIds, ["rule"]);

    add({ graphId: "child", id: "found", content: "finding" });
    const merged = call("cg_merge_graph", { graphId: "g", sourceGraphId: "child" });
    assert.deepEqual(ids(merged.addedNodes), ["found"]);
    assert.equal(merged.addedNodes[0].embedding, undefined);
    assert.deepEqual(merged.skippedNodeIds, ["rule"]);
    assertInvalid("cg_fork_graph", { viewerScopes: "team-a" });
    assertInvalid("cg_merge_graph", { sourceGraphId: "child", viewerScopes: "team-a" });
  });
});
