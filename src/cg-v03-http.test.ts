import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { createContextGraphServer, type ContextGraphServerInstance } from "./server.ts";

type Json = Record<string, unknown>;

async function readJson(res: Response): Promise<Json> {
  return (await res.json()) as Json;
}

describe("Context Graph v0.3 HTTP REST surface", () => {
  let app: ContextGraphServerInstance;
  let baseUrl: string;
  const jsonHeaders = { "Content-Type": "application/json" };

  before(async () => {
    app = createContextGraphServer({ dataPath: ":memory:", port: 0 });
    const bound = await app.start(0, "127.0.0.1");
    baseUrl = bound.url;
  });

  after(async () => {
    await app.close();
  });

  async function createGraph(id: string, name = id): Promise<void> {
    const res = await fetch(`${baseUrl}/v1/graphs`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({ id, name }),
    });
    assert.equal(res.status, 201);
  }

  async function addNode(graphId: string, body: Json): Promise<Json> {
    const res = await fetch(`${baseUrl}/v1/graphs/${graphId}/nodes`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify(body),
    });
    assert.equal(res.status, 201, `addNode failed: ${res.status} ${await res.clone().text()}`);
    return readJson(res);
  }

  it("persists v0.3 node payload fields on POST /nodes and GET snapshot/list", async () => {
    await createGraph("http_v03_nodes");
    const created = await addNode("http_v03_nodes", {
      id: "policy",
      kind: "constraint",
      content: "Retain audit events for seven years.",
      authorId: "alice",
      authority: "human_pinned",
      aclScopes: ["team:core"],
      validFrom: "2024-01-01T00:00:00.000Z",
      validTo: "2025-01-01T00:00:00.000Z",
      evidenceRefs: [{ kind: "file", ref: "src/auth.ts", label: "auth guard" }],
    });
    const node = created.node as Json;
    assert.equal(node.authorId, "alice");
    assert.equal(node.authority, "human_pinned");
    assert.deepEqual(node.aclScopes, ["team:core"]);
    assert.equal(node.validFrom, "2024-01-01T00:00:00.000Z");
    assert.equal(node.validTo, "2025-01-01T00:00:00.000Z");
    assert.deepEqual(node.evidenceRefs, [{ kind: "file", ref: "src/auth.ts", label: "auth guard" }]);
    assert.equal(typeof node.recordedAt, "string");

    const listRes = await fetch(`${baseUrl}/v1/graphs/http_v03_nodes/nodes`);
    const listBody = await readJson(listRes);
    const listed = (listBody.nodes as Json[])[0]!;
    assert.equal(listed.authority, "human_pinned");
    assert.deepEqual(listed.aclScopes, ["team:core"]);

    const snapRes = await fetch(`${baseUrl}/v1/graphs/http_v03_nodes`);
    const snap = await readJson(snapRes);
    assert.equal((snap.nodes as Json[])[0]?.authority, "human_pinned");
  });

  it("filters GET nodes/snapshot/expand by viewerScopes and hides ACL-restricted ids", async () => {
    await createGraph("http_v03_acl_read");
    await addNode("http_v03_acl_read", {
      id: "pub",
      kind: "fact",
      content: "PUBLIC_FACT",
      aclScopes: [],
    });
    await addNode("http_v03_acl_read", {
      id: "secret",
      kind: "fact",
      content: "SECRET_FACT",
      aclScopes: ["team:secret"],
    });

    const publicList = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_acl_read/nodes?viewerScopes=`),
    );
    assert.deepEqual(
      (publicList.nodes as Json[]).map((node) => node.id),
      ["pub"],
    );

    const coreList = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_acl_read/nodes?viewerScopes=team:core`),
    );
    assert.deepEqual(
      (coreList.nodes as Json[]).map((node) => node.id),
      ["pub"],
    );

    const secretList = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_acl_read/nodes?viewerScopes=team:secret`),
    );
    assert.equal((secretList.nodes as Json[]).length, 2);

    const hidden = await fetch(
      `${baseUrl}/v1/graphs/http_v03_acl_read/nodes/secret?viewerScopes=team:core`,
    );
    assert.equal(hidden.status, 404);
    const hiddenBody = await readJson(hidden);
    assert.equal((hiddenBody.error as Json).code, "NOT_FOUND");

    const visible = await fetch(
      `${baseUrl}/v1/graphs/http_v03_acl_read/nodes/secret?viewerScopes=team:secret`,
    );
    assert.equal(visible.status, 200);

    const snap = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_acl_read?viewerScopes=`),
    );
    assert.deepEqual(
      (snap.nodes as Json[]).map((node) => node.id),
      ["pub"],
    );
  });

  it("recomputes snapshot stats from ACL-visible nodes and edges", async () => {
    await createGraph("http_v03_acl_stats");
    const pubA = await addNode("http_v03_acl_stats", {
      id: "pub_a",
      kind: "fact",
      content: "PUBLIC_A",
      aclScopes: [],
    });
    const pubB = await addNode("http_v03_acl_stats", {
      id: "pub_b",
      kind: "fact",
      content: "PUBLIC_B",
      aclScopes: [],
    });
    await addNode("http_v03_acl_stats", {
      id: "secret",
      kind: "fact",
      content: "SECRET_FACT_WITH_MORE_TOKENS",
      aclScopes: ["team:secret"],
    });

    const publicEdge = await fetch(`${baseUrl}/v1/graphs/http_v03_acl_stats/edges`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({ sourceId: "pub_a", targetId: "pub_b", kind: "depends_on" }),
    });
    assert.equal(publicEdge.status, 201);
    const secretEdge = await fetch(`${baseUrl}/v1/graphs/http_v03_acl_stats/edges`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({ sourceId: "pub_a", targetId: "secret", kind: "depends_on" }),
    });
    assert.equal(secretEdge.status, 201);

    const unrestricted = await readJson(await fetch(`${baseUrl}/v1/graphs/http_v03_acl_stats`));
    const unrestrictedStats = unrestricted.stats as Json;
    const scoped = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_acl_stats?viewerScopes=`),
    );
    const scopedStats = scoped.stats as Json;
    const visibleNodes = scoped.nodes as Json[];
    const visibleEdges = scoped.edges as Json[];
    const visibleTokens = visibleNodes.reduce((sum, node) => sum + Number(node.tokens), 0);

    assert.deepEqual(
      visibleNodes.map((node) => node.id).sort(),
      ["pub_a", "pub_b"],
    );
    assert.equal(visibleEdges.length, 1);
    assert.equal(scopedStats.totalNodes, visibleNodes.length);
    assert.equal(scopedStats.totalEdges, visibleEdges.length);
    assert.equal(scopedStats.totalRawTokens, visibleTokens);
    assert.equal(scopedStats.activeFullTokens, visibleTokens);
    assert.ok(Number(scopedStats.totalNodes) < Number(unrestrictedStats.totalNodes));
    assert.ok(Number(scopedStats.totalEdges) < Number(unrestrictedStats.totalEdges));
    assert.ok(Number(scopedStats.totalRawTokens) < Number(unrestrictedStats.totalRawTokens));
    assert.equal(Number((pubA.node as Json).tokens) + Number((pubB.node as Json).tokens), visibleTokens);
  });

  it("canonicalizes HTTP timeline timestamps with timezone offsets", async () => {
    await createGraph("http_v03_timeline_offset");
    const created = await addNode("http_v03_timeline_offset", {
      id: "january",
      kind: "fact",
      resourceKey: "pricing:plan",
      validFrom: "2024-01-01T00:00:00.000Z",
      validTo: "2024-02-01T00:00:00.000Z",
      content: "Plan costs ten dollars.",
    });
    assert.equal((created.node as Json).validFrom, "2024-01-01T00:00:00.000Z");

    const canonicalGet = await readJson(
      await fetch(
        `${baseUrl}/v1/graphs/http_v03_timeline_offset/timeline?resourceKey=pricing:plan&asOfValidTime=2024-01-15T00:00:00.000Z`,
      ),
    );
    const offsetGet = await readJson(
      await fetch(
        `${baseUrl}/v1/graphs/http_v03_timeline_offset/timeline?resourceKey=pricing:plan&asOfValidTime=${encodeURIComponent("2024-01-15T08:00:00+08:00")}`,
      ),
    );
    const canonicalIds = (canonicalGet.entries as Json[]).map((entry) => entry.id);
    const offsetGetIds = (offsetGet.entries as Json[]).map((entry) => entry.id);
    assert.deepEqual(offsetGetIds, canonicalIds);
    assert.ok(canonicalIds.includes("january"));

    const offsetPost = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_timeline_offset/timeline`, {
        method: "POST",
        headers: jsonHeaders,
        body: JSON.stringify({
          resourceKey: "pricing:plan",
          asOfValidTime: "2024-01-15T08:00:00+08:00",
        }),
      }),
    );
    assert.deepEqual(
      (offsetPost.entries as Json[]).map((entry) => entry.id),
      canonicalIds,
    );

    const badOffset = await fetch(
      `${baseUrl}/v1/graphs/http_v03_timeline_offset/timeline?asOfValidTime=not-a-timestamp`,
    );
    assert.equal(badOffset.status, 400);
  });

  it("returns 409 CAS_CONFLICT details and supports fork_conflict plus authority guard", async () => {
    await createGraph("http_v03_cas");
    await addNode("http_v03_cas", {
      id: "head",
      kind: "artifact",
      resourceKey: "file:settings.json",
      content: '{"version":1}',
      authority: "agent_proposal",
    });

    const rejectRes = await fetch(`${baseUrl}/v1/graphs/http_v03_cas/nodes`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({
        id: "reject",
        kind: "artifact",
        resourceKey: "file:settings.json",
        content: '{"version":2}',
        expectedParentNodeId: "stale-parent",
        expectedVersion: 1,
        onConflict: "reject",
        authority: "agent_proposal",
      }),
    });
    assert.equal(rejectRes.status, 409);
    const rejectBody = await readJson(rejectRes);
    const rejectError = rejectBody.error as Json;
    assert.equal(rejectError.code, "CAS_CONFLICT");
    assert.equal(rejectError.resourceKey, "file:settings.json");
    assert.equal(rejectError.actualHeadNodeId, "head");
    assert.equal(rejectError.expectedParentNodeId, "stale-parent");

    const forkRes = await fetch(`${baseUrl}/v1/graphs/http_v03_cas/nodes`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({
        id: "forked",
        kind: "artifact",
        resourceKey: "file:settings.json",
        content: '{"version":3}',
        expectedParentNodeId: "stale-parent",
        expectedVersion: 1,
        onConflict: "fork_conflict",
        authority: "agent_proposal",
      }),
    });
    assert.equal(forkRes.status, 201);

    await createGraph("http_v03_authority");
    await addNode("http_v03_authority", {
      id: "policy-human",
      kind: "constraint",
      resourceKey: "policy:retention",
      authority: "human_pinned",
      content: "Retain audit events for seven years.",
    });
    await addNode("http_v03_authority", {
      id: "policy-agent",
      kind: "constraint",
      resourceKey: "policy:retention",
      authority: "agent_proposal",
      content: "Retain audit events for thirty days.",
    });
    const edges = await readJson(await fetch(`${baseUrl}/v1/graphs/http_v03_authority/edges`));
    const conflict = (edges.edges as Json[]).find(
      (edge) => edge.kind === "conflicts_with" && edge.sourceId === "policy-agent",
    );
    assert.ok(conflict);
    assert.equal((conflict.metadata as Json).reason, "authority_guard");
  });

  it("compiles with viewerScopes and bi-temporal options over POST /compile", async () => {
    await createGraph("http_v03_compile");
    await addNode("http_v03_compile", {
      id: "pub_constraint",
      kind: "constraint",
      tier: "pinned_prefix",
      content: "PUBLIC_RULE: always log request IDs.",
      aclScopes: [],
    });
    await addNode("http_v03_compile", {
      id: "secret_fact",
      kind: "fact",
      content: "SECRET_FACT: root signing key lives in HSM-9.",
      aclScopes: ["team:secret"],
    });
    await addNode("http_v03_compile", {
      id: "price_jan",
      kind: "fact",
      resourceKey: "pricing:plan",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "Plan costs ten dollars.",
    });
    await addNode("http_v03_compile", {
      id: "price_feb",
      kind: "fact",
      resourceKey: "pricing:plan",
      validFrom: "2024-02-01T00:00:00.000Z",
      content: "Plan costs twelve dollars.",
    });

    const unrestricted = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_compile/compile`, {
        method: "POST",
        headers: jsonHeaders,
        body: JSON.stringify({ recordCacheState: false }),
      }),
    );
    assert.equal((unrestricted.diagnostics as Json).aclFilteredCount, 0);
    assert.ok(String(unrestricted.promptText).includes("SECRET_FACT"));

    const scoped = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_compile/compile`, {
        method: "POST",
        headers: jsonHeaders,
        body: JSON.stringify({ viewerScopes: ["team:core"], recordCacheState: false }),
      }),
    );
    assert.ok(Number((scoped.diagnostics as Json).aclFilteredCount) >= 1);
    assert.ok(!String(scoped.promptText).includes("SECRET_FACT"));
    assert.ok(String(scoped.promptText).includes("PUBLIC_RULE"));
    assert.ok(!JSON.stringify(scoped.excludedNodes).includes("secret_fact"));

    const january = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_compile/compile`, {
        method: "POST",
        headers: jsonHeaders,
        body: JSON.stringify({
          asOfValidTime: "2024-01-15T00:00:00.000Z",
          recordCacheState: false,
        }),
      }),
    );
    assert.ok(String(january.promptText).includes("ten dollars"));
    assert.ok(!String(january.promptText).includes("twelve dollars"));
    assert.ok(
      (january.excludedNodes as Json[]).some((entry) => entry.reason === "out_of_temporal_window"),
    );
    assert.ok(Number((january.diagnostics as Json).temporalFilteredCount) >= 1);

    const badScopes = await fetch(`${baseUrl}/v1/graphs/http_v03_compile/compile`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({ viewerScopes: "team:core" }),
    });
    assert.equal(badScopes.status, 400);
    assert.equal(((await readJson(badScopes)).error as Json).code, "VALIDATION_ERROR");

    const badTime = await fetch(`${baseUrl}/v1/graphs/http_v03_compile/compile`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({ asOfValidTime: "not-a-timestamp" }),
    });
    assert.equal(badTime.status, 400);
    assert.equal(((await readJson(badTime)).error as Json).code, "VALIDATION_ERROR");
  });

  it("resolves conflicts, queries timeline, forks, merges, and exports knowledge bundles", async () => {
    await createGraph("http_v03_ops");
    await addNode("http_v03_ops", {
      id: "winner",
      kind: "decision",
      resourceKey: "decision:deploy",
      content: "Deploy with canary rollout.",
    });
    await addNode("http_v03_ops", {
      id: "loser",
      kind: "decision",
      resourceKey: "decision:deploy",
      content: "Deploy all instances at once.",
      expectedVersion: 99,
      onConflict: "fork_conflict",
    });

    const resolveRes = await fetch(`${baseUrl}/v1/graphs/http_v03_ops/conflicts/resolve`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({ winnerNodeId: "winner", loserNodeId: "loser" }),
    });
    assert.equal(resolveRes.status, 200);
    const resolved = await readJson(resolveRes);
    assert.equal((resolved.loser as Json).status, "superseded");
    assert.equal((resolved.loser as Json).supersededBy, "winner");
    assert.equal((resolved.supersedesEdge as Json).kind, "supersedes");

    await addNode("http_v03_ops", {
      id: "january",
      kind: "fact",
      resourceKey: "pricing:plan",
      validFrom: "2024-01-01T00:00:00.000Z",
      content: "Plan costs ten dollars.",
    });
    await addNode("http_v03_ops", {
      id: "february",
      kind: "fact",
      resourceKey: "pricing:plan",
      validFrom: "2024-02-01T00:00:00.000Z",
      content: "Plan costs twelve dollars.",
    });

    const januaryTimeline = await readJson(
      await fetch(
        `${baseUrl}/v1/graphs/http_v03_ops/timeline?resourceKey=pricing:plan&asOfValidTime=2024-01-15T00:00:00.000Z`,
      ),
    );
    const januaryIds = (januaryTimeline.entries as Json[]).map((entry) => entry.id);
    assert.ok(januaryIds.includes("january"));
    assert.ok(!januaryIds.includes("february"));

    const postedTimeline = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_ops/timeline`, {
        method: "POST",
        headers: jsonHeaders,
        body: JSON.stringify({
          resourceKey: "pricing:plan",
          asOfValidTime: "2024-02-15T00:00:00.000Z",
        }),
      }),
    );
    const februaryIds = (postedTimeline.entries as Json[]).map((entry) => entry.id);
    assert.ok(februaryIds.includes("february"));

    await createGraph("http_v03_parent");
    await addNode("http_v03_parent", {
      id: "stable",
      kind: "constraint",
      tier: "pinned_prefix",
      content: "Use UTC timestamps.",
      aclScopes: ["team:core"],
    });
    await addNode("http_v03_parent", {
      id: "scoped",
      kind: "artifact",
      scope: "feature-a",
      resourceKey: "file:feature-a.ts",
      content: "export const version = 1;",
      aclScopes: ["team:core"],
    });
    await addNode("http_v03_parent", {
      id: "hidden",
      kind: "fact",
      content: "Private note.",
      aclScopes: ["team:secret"],
    });

    const forkRes = await fetch(`${baseUrl}/v1/graphs/http_v03_parent/fork`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({
        name: "feature-a-fork",
        scope: "feature-a",
        viewerScopes: ["team:core"],
      }),
    });
    assert.equal(forkRes.status, 201);
    const forkBody = await readJson(forkRes);
    const childId = String(forkBody.childGraphId ?? forkBody.graphId ?? (forkBody.graph as Json).id);
    assert.ok(childId);

    const childNodes = await readJson(await fetch(`${baseUrl}/v1/graphs/${childId}/nodes`));
    const childIds = (childNodes.nodes as Json[]).map((node) => node.id);
    assert.ok(childIds.includes("stable"));
    assert.ok(childIds.includes("scoped"));
    assert.ok(!childIds.includes("hidden"));

    const patchRes = await fetch(`${baseUrl}/v1/graphs/${childId}/nodes/scoped`, {
      method: "PATCH",
      headers: jsonHeaders,
      body: JSON.stringify({ content: "export const version = 2;" }),
    });
    assert.equal(patchRes.status, 200);

    const mergeRes = await fetch(`${baseUrl}/v1/graphs/http_v03_parent/merge`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({ sourceGraphId: childId }),
    });
    assert.equal(mergeRes.status, 200);
    const mergeBody = await readJson(mergeRes);
    assert.ok(Array.isArray(mergeBody.conflicts) || Array.isArray(mergeBody.addedNodes));

    await addNode("http_v03_parent", {
      id: "decision",
      kind: "decision",
      content: "Use prepared statements.",
      aclScopes: ["team:core"],
      evidenceRefs: [{ kind: "url", ref: "https://example.test/sql" }],
    });
    const bundleRes = await fetch(
      `${baseUrl}/v1/graphs/http_v03_parent/knowledge-bundle?viewerScopes=team:core`,
    );
    assert.equal(bundleRes.status, 200);
    const bundle = await readJson(bundleRes);
    const itemIds = (bundle.items as Json[]).map((item) => item.nodeId);
    assert.ok(itemIds.includes("stable"));
    assert.ok(itemIds.includes("decision"));
    assert.ok(!itemIds.includes("hidden"));
    assert.match(String(bundle.markdown), /prepared statements/i);

    const postedBundle = await readJson(
      await fetch(`${baseUrl}/v1/graphs/http_v03_parent/knowledge-bundle`, {
        method: "POST",
        headers: jsonHeaders,
        body: JSON.stringify({ viewerScopes: ["team:core"], kinds: ["decision"], minAuthority: "agent_proposal" }),
      }),
    );
    assert.ok((postedBundle.items as Json[]).every((item) => item.kind === "decision"));
  });

  it("rejects malformed v0.3 payloads with 400 VALIDATION_ERROR and missing graphs with 404", async () => {
    await createGraph("http_v03_validate");

    const badAuthority = await fetch(`${baseUrl}/v1/graphs/http_v03_validate/nodes`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({ kind: "fact", content: "x", authority: "root" }),
    });
    assert.equal(badAuthority.status, 400);
    assert.equal(((await readJson(badAuthority)).error as Json).code, "VALIDATION_ERROR");

    const badAcl = await fetch(`${baseUrl}/v1/graphs/http_v03_validate/nodes`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({ kind: "fact", content: "x", aclScopes: "team:core" }),
    });
    assert.equal(badAcl.status, 400);

    const badEvidence = await fetch(`${baseUrl}/v1/graphs/http_v03_validate/nodes`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({
        kind: "fact",
        content: "x",
        evidenceRefs: [{ kind: "ftp", ref: "x" }],
      }),
    });
    assert.equal(badEvidence.status, 400);

    const badResolve = await fetch(`${baseUrl}/v1/graphs/http_v03_validate/conflicts/resolve`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({ winnerNodeId: "a" }),
    });
    assert.equal(badResolve.status, 400);

    const badMerge = await fetch(`${baseUrl}/v1/graphs/http_v03_validate/merge`, {
      method: "POST",
      headers: jsonHeaders,
      body: JSON.stringify({}),
    });
    assert.equal(badMerge.status, 400);

    const badTimeline = await fetch(
      `${baseUrl}/v1/graphs/http_v03_validate/timeline?asOfValidTime=yesterday`,
    );
    assert.equal(badTimeline.status, 400);

    const missing = await fetch(`${baseUrl}/v1/graphs/no_such_graph/timeline`);
    assert.equal(missing.status, 404);
    assert.equal(((await readJson(missing)).error as Json).code, "NOT_FOUND");
  });

  it("guards v0.3 routes with Bearer auth and forwards compile ACL options via ingest-artifacts", async () => {
    const token = "cg_v03_http_bearer_secret";
    const authed = createContextGraphServer({ dataPath: ":memory:", port: 0, authToken: token });
    const bound = await authed.start(0, "127.0.0.1");
    const authHeaders = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    };
    try {
      const unauth = await fetch(`${bound.url}/v1/graphs/g/timeline`);
      assert.equal(unauth.status, 401);

      const createRes = await fetch(`${bound.url}/v1/graphs`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ id: "http_v03_auth", name: "auth" }),
      });
      assert.equal(createRes.status, 201);

      await fetch(`${bound.url}/v1/graphs/http_v03_auth/nodes`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          id: "secret_fact",
          kind: "fact",
          content: "SECRET_FACT: vault pin is 42.",
          aclScopes: ["team:secret"],
        }),
      });

      const ingestRes = await fetch(`${bound.url}/v1/graphs/http_v03_auth/ingest-artifacts`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          events: [
            {
              callId: "ev1",
              tool: "read_file",
              args: { path: "src/queue.ts" },
              ok: true,
              output: "export const QUEUE_CAP = 50;",
            },
          ],
          compile: true,
          compileOptions: { viewerScopes: [], recordCacheState: false },
        }),
      });
      assert.equal(ingestRes.status, 200);
      const ingestBody = await readJson(ingestRes);
      const compiled = ingestBody.compiled as Json;
      assert.ok(!String(compiled.promptText).includes("SECRET_FACT"));
      assert.ok(Number((compiled.diagnostics as Json).aclFilteredCount) >= 1);

      const timeline = await fetch(`${bound.url}/v1/graphs/http_v03_auth/timeline`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      assert.equal(timeline.status, 200);
    } finally {
      await authed.close();
    }
  });
});
