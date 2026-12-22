import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  ConflictError,
  GraphStore,
  isNodeVisibleToScopes,
} from "./index.ts";

function activeNodes(store: GraphStore, graphId: string) {
  return store.listNodes(graphId, { status: "active" });
}

function graphIdFromFork(result: unknown): string {
  const value = result as {
    graph?: { id?: string };
    childGraph?: { id?: string };
    childGraphId?: string;
    graphId?: string;
  };
  const id = value.graph?.id ?? value.childGraph?.id ?? value.childGraphId ?? value.graphId;
  assert.ok(id, "forkGraph should return the child graph id");
  return id;
}

describe("Context Graph v0.3 GraphStore", () => {
  it("guards higher-authority resources and records a conflict edge", () => {
    const store = new GraphStore(":memory:");
    const graph = store.createGraph({ name: "authority" });
    const pinned = store.addNode(graph.id, {
      id: "policy-human",
      kind: "constraint",
      resourceKey: "policy:retention",
      authority: "human_pinned",
      content: "Retain audit events for seven years.",
    });
    const proposal = store.addNode(graph.id, {
      id: "policy-agent",
      kind: "constraint",
      resourceKey: "policy:retention",
      authority: "agent_proposal",
      content: "Retain audit events for thirty days.",
    });

    assert.equal(store.getNode(graph.id, pinned.id).status, "active");
    assert.equal(store.getNode(graph.id, proposal.id).status, "active");
    assert.equal(proposal.version, 2);
    const edge = store
      .listEdges(graph.id, { kind: "conflicts_with" })
      .find((candidate) => candidate.sourceId === proposal.id && candidate.targetId === pinned.id);
    assert.ok(edge);
    assert.equal(edge.metadata.reason, "authority_guard");
    store.close();
  });

  it("supports reject and fork_conflict CAS policies", () => {
    const store = new GraphStore(":memory:");
    const graph = store.createGraph({ name: "cas" });
    const head = store.addNode(graph.id, {
      id: "head",
      kind: "artifact",
      resourceKey: "file:settings.json",
      content: '{"version":1}',
      authority: "agent_proposal",
    });

    assert.throws(
      () =>
        store.addNode(graph.id, {
          id: "reject",
          kind: "artifact",
          resourceKey: "file:settings.json",
          content: '{"version":2}',
          expectedParentNodeId: "stale-parent",
          expectedVersion: 1,
          onConflict: "reject",
          authority: "agent_proposal",
        }),
      (error: unknown) => {
        assert.ok(error instanceof ConflictError);
        assert.equal(error.code, "CAS_CONFLICT");
        assert.equal(error.statusCode, 409);
        assert.equal(error.resourceKey, "file:settings.json");
        assert.equal(error.actualHeadNodeId, head.id);
        return true;
      },
    );

    const fork = store.addNode(graph.id, {
      id: "fork",
      kind: "artifact",
      resourceKey: "file:settings.json",
      content: '{"version":3}',
      expectedParentNodeId: "stale-parent",
      expectedVersion: 1,
      onConflict: "fork_conflict",
      authority: "agent_proposal",
    });
    assert.equal(store.getNode(graph.id, head.id).status, "active");
    assert.equal(store.getNode(graph.id, fork.id).status, "active");
    const edge = store
      .listEdges(graph.id, { kind: "conflicts_with" })
      .find((candidate) => candidate.sourceId === fork.id && candidate.targetId === head.id);
    assert.ok(edge);
    assert.equal(edge.metadata.reason, "cas_conflict");
    store.close();
  });

  it("resolves a conflict by superseding the loser and removing conflict edges", () => {
    const store = new GraphStore(":memory:");
    const graph = store.createGraph({ name: "resolve" });
    const winner = store.addNode(graph.id, {
      id: "winner",
      kind: "decision",
      resourceKey: "decision:deploy",
      content: "Deploy with canary rollout.",
    });
    const loser = store.addNode(graph.id, {
      id: "loser",
      kind: "decision",
      resourceKey: "decision:deploy",
      content: "Deploy all instances at once.",
      expectedVersion: 99,
      onConflict: "fork_conflict",
    });
    assert.ok(store.listEdges(graph.id, { kind: "conflicts_with" }).length > 0);

    store.resolveConflict(graph.id, { winnerNodeId: winner.id, loserNodeId: loser.id });
    const refreshed = store.getNode(graph.id, loser.id);
    assert.equal(refreshed.status, "superseded");
    assert.equal(refreshed.supersededBy, winner.id);
    assert.equal(store.listEdges(graph.id, { kind: "conflicts_with" }).length, 0);
    assert.ok(
      store
        .listEdges(graph.id, { kind: "supersedes" })
        .some((edge) => edge.sourceId === winner.id && edge.targetId === loser.id),
    );
    store.close();
  });

  it("answers bi-temporal point-in-time queries", () => {
    const store = new GraphStore(":memory:");
    const graph = store.createGraph({ name: "timeline" });
    const january = store.addNode(graph.id, {
      id: "january",
      kind: "fact",
      resourceKey: "pricing:plan",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "Plan costs ten dollars.",
    });
    const february = store.addNode(graph.id, {
      id: "february",
      kind: "fact",
      resourceKey: "pricing:plan",
      validFrom: "2024-02-01T00:00:00.000Z",
      content: "Plan costs twelve dollars.",
    });
    const januaryAtMidMonth = store.queryTimeline(graph.id, {
      resourceKey: "pricing:plan",
      asOfValidTime: "2024-01-15T00:00:00.000Z",
    });
    assert.ok(januaryAtMidMonth.some((entry) => entry.id === january.id));
    assert.ok(!januaryAtMidMonth.some((entry) => entry.id === february.id));

    const februaryAtMidMonth = store.queryTimeline(graph.id, {
      resourceKey: "pricing:plan",
      asOfValidTime: "2024-02-15T00:00:00.000Z",
    });
    assert.ok(februaryAtMidMonth.some((entry) => entry.id === february.id));
    assert.ok(!februaryAtMidMonth.some((entry) => entry.id === january.id));

    const beforeRecorded = store.queryTimeline(graph.id, {
      resourceKey: "pricing:plan",
      asOfRecordedTime: "2000-01-01T00:00:00.000Z",
    });
    assert.equal(beforeRecorded.length, 0);
    const afterRecorded = store.queryTimeline(graph.id, {
      resourceKey: "pricing:plan",
      asOfRecordedTime: new Date(Date.now() + 60_000).toISOString(),
    });
    assert.ok(afterRecorded.length >= 1);
    store.close();
  });

  it("compares timeline asOf timestamps as parsed instants across offsets and naive forms", () => {
    const store = new GraphStore(":memory:");
    const graph = store.createGraph({ name: "timeline-instant-compare" });
    const node = store.addNode(graph.id, {
      id: "utc-midnight",
      kind: "fact",
      resourceKey: "pricing:offset",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "Canonical Z validFrom.",
    });
    assert.equal(store.getNode(graph.id, node.id).validFrom, "2024-01-01T00:00:00.000Z");

    const idsFor = (asOfValidTime: string) =>
      store
        .queryTimeline(graph.id, { resourceKey: "pricing:offset", asOfValidTime })
        .map((entry) => entry.id);

    const canonical = idsFor("2024-01-01T00:00:00.000Z");
    assert.deepEqual(canonical, [node.id]);
    assert.deepEqual(idsFor("2024-01-01T08:00:00+08:00"), canonical);
    assert.deepEqual(idsFor("2024-01-01"), canonical);
    assert.deepEqual(idsFor("2024-01-01T00:00:00"), canonical);

    assert.deepEqual(idsFor("2023-12-31T23:59:59.999Z"), []);
    assert.deepEqual(idsFor("2024-01-01T07:59:59.999+08:00"), []);
    assert.deepEqual(idsFor("2024-01-01T00:00:00.001Z"), [node.id]);
    store.close();
  });

  it("enforces ACL visibility with public, wildcard, and intersecting scopes", () => {
    assert.equal(isNodeVisibleToScopes({ aclScopes: [] }, []), true);
    assert.equal(isNodeVisibleToScopes({ aclScopes: ["team:core"] }, undefined), true);
    assert.equal(isNodeVisibleToScopes({ aclScopes: ["team:core"] }, []), false);
    assert.equal(isNodeVisibleToScopes({ aclScopes: ["team:core"] }, ["team:other"]), false);
    assert.equal(isNodeVisibleToScopes({ aclScopes: ["team:core"] }, ["team:core", "team:other"]), true);
    assert.equal(isNodeVisibleToScopes({ aclScopes: ["team:core"] }, ["*"]), true);
  });

  it("forks a graph with visible stable nodes and merges concurrent edits as conflicts", () => {
    const store = new GraphStore(":memory:");
    const parent = store.createGraph({ name: "parent" });
    const stable = store.addNode(parent.id, {
      id: "stable",
      kind: "constraint",
      tier: "pinned_prefix",
      content: "Use UTC timestamps.",
      aclScopes: ["team:core"],
    });
    const scoped = store.addNode(parent.id, {
      id: "scoped",
      kind: "artifact",
      scope: "feature-a",
      resourceKey: "file:feature-a.ts",
      content: "export const version = 1;",
      aclScopes: ["team:core"],
    });
    const hidden = store.addNode(parent.id, {
      id: "hidden",
      kind: "fact",
      tier: "working_subgraph",
      content: "Private note.",
      aclScopes: ["team:secret"],
    });

    const fork = store.forkGraph(parent.id, {
      name: "feature-a-fork",
      scope: "feature-a",
      viewerScopes: ["team:core"],
    });
    const childId = graphIdFromFork(fork);
    assert.ok(store.getNode(childId, stable.id));
    assert.ok(store.getNode(childId, scoped.id));
    assert.throws(() => store.getNode(childId, hidden.id));

    store.updateNode(childId, scoped.id, { content: "export const version = 2;" });
    const merge = store.mergeGraph(parent.id, { sourceGraphId: childId });
    const mergeValue = merge as { conflicts?: unknown[]; addedNodeIds?: string[]; mergedNodeIds?: string[] };
    assert.ok(Array.isArray(mergeValue.conflicts) || store.listEdges(parent.id, { kind: "conflicts_with" }).length > 0);
    store.close();
  });

  it("exports an ACL-filtered knowledge bundle with lineage and markdown", () => {
    const store = new GraphStore(":memory:");
    const graph = store.createGraph({ name: "bundle" });
    const root = store.addNode(graph.id, {
      id: "root",
      kind: "constraint",
      authority: "human_pinned",
      content: "Every request must carry tenant_id.",
      evidenceRefs: [{ kind: "file", ref: "src/auth.ts", label: "auth guard" }],
    });
    store.addNode(graph.id, {
      id: "decision",
      kind: "decision",
      content: "Use prepared statements.",
      dependsOn: [root.id],
      aclScopes: ["team:core"],
      evidenceRefs: [{ kind: "url", ref: "https://example.test/sql" }],
    });
    const hidden = store.addNode(graph.id, {
      id: "hidden-bundle",
      kind: "fact",
      content: "Secret implementation detail.",
      aclScopes: ["team:secret"],
    });
    store.updateNode(graph.id, hidden.id, { status: "retracted" });
    const stale = store.addNode(graph.id, {
      id: "stale",
      kind: "fact",
      resourceKey: "fact:stale",
      content: "Old value",
    });
    store.addNode(graph.id, {
      id: "fresh",
      kind: "fact",
      resourceKey: "fact:stale",
      content: "Fresh value",
    });

    const bundle = store.exportKnowledgeBundle(graph.id, { viewerScopes: ["team:core"] });
    assert.ok(Array.isArray(bundle.items));
    assert.ok(bundle.items.some((item) => item.nodeId === root.id));
    assert.ok(bundle.items.some((item) => item.nodeId === "decision"));
    assert.ok(!bundle.items.some((item) => item.nodeId === hidden.id));
    assert.ok(!bundle.items.some((item) => item.nodeId === stale.id));
    assert.match(bundle.markdown, /tenant_id|prepared statements/i);
    store.close();
  });
});
