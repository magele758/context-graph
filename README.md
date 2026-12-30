# context-graph — 长对话改代码时，旧快照不再把账单撑高

60 秒内看清长对话改代码时账单为什么上涨：同一文件已经作废的旧快照会自动藏起来，开头那段不变的任务说明尽量保持原位，重复前缀在基准里按 0.1 倍缓存价计费。

## 90 秒快速体验

需要 Node.js 23.6 或更高。仓库没有第三方依赖，克隆后直接跑基准，不必安装额外包。

```bash
git clone https://github.com/magele758/context-graph.git
cd context-graph
npm run benchmark
```

可选：`npm test` 跑单元测试，`npm run demo` 看一次现场编译。下文表格是仓库记录的 Node v26.7.0 结果，换机器请重跑上面的 benchmark。

## 诚实对比（/vs）

| 维度 | 本项目 | 常见替代方案 / 旧工作流 |
| --- | --- | --- |
| 同一文件改过很多版，还要守住开头的约束 | 旧快照自动藏起。40% 预算下约束召回 100%，最新状态准确率 100%，过期词占比 0%，前缀命中 65.5%，费用指数 50.2 | 砍掉最早几条消息会把开头约束一起丢掉（约束召回 0%）。向量检索会把同一文件的多个版本一起召回（过期词 70%，前缀命中 1.9%） |
| 对话很短，全文放得进窗口 | 多一次编译，前缀命中停在 65.5% | 直接保留全文更合适：前缀命中 94.1%，费用指数 36.4。代价是超预算，最新状态准确率 0%，过期词 46.9% |
| 已经在用外部记忆服务，且不在乎前缀对齐 | 本地数据库，不为托管记忆而设计 | 继续用那家服务更省事 |

## 不适用边界（When Not to Use）

- 不适合从来不会反复改同一份文件的短聊天：保留全文或滑动窗口更简单。
- 不适合必须把每一版旧代码同时摆在上下文里对照的人：被新版取代的快照会主动藏起来。
- 不适合 Node.js 低于 23.6 的环境：运行时只用内置模块，没有可降级的安装包。
- 已知限制：仓库记录的前缀命中是 65.5%（40% 预算），不是更高的宣传数字。相对「不走缓存的线性全文」，文档里的累计费用约为那份账单的 21.1%。已经吃满缓存的全文策略费用指数更低（36.4），但会超预算并带着过期快照。缓存按 0.1 倍计价是这套基准的计价模型，不是厂商承诺。

## 实机演示与验证

仓库没有截图。60 秒体验就是上面的 `npm run benchmark`（真实脚本：`node src/cli.ts benchmark`）。也可以 `npm run demo`。

对照下文基准表（历史基线与敏感性分析见 [`docs/EVALUATION.md`](docs/EVALUATION.md)）：40% 预算（3235 / 全文 8088 token）时，双区编译 3223 token、约束召回 100%、最新状态 100%、过期词 0%、前缀命中 65.5%、费用指数 50.2。请在本机重跑 benchmark 核对。

桥接尖刀：`context-graph`

---

## Why Context Graph?

Mainstream agent loops represent working memory as an append-only 1D `messages[]` array, creating a severe trilemma on multi-turn tasks:

1. **Context Rot (`linear_full`)**: Editing `src/auth.ts` across `v1 -> v2 -> v3 -> v4` and hitting debugging dead ends leaves obsolete code snapshots and stack traces in context, causing contradictory state interference and $O(T^2)$ token bloat.
2. **Constraint Amnesia & Cache Shift (`linear_sliding_window`)**: Truncating oldest messages evicts Turn 1–3 architectural/security invariants and shifts token index `0` on every turn—destroying the Transformer Prefix KV-Cache.
3. **Version Collision & Cache Destruction (`naive_vector_rag`)**: Re-ranking chunks by cosine similarity retrieves conflicting versions (`v1..v4`) of the same file simultaneously while dropping Prefix KV-Cache hit rates to `< 2%` (5x–10x prefill cost spike).

### The Solution: Two-Zone KV-Cache-Aware Property DAG

```mermaid
flowchart LR
  subgraph Z1["Zone 1: Append-Mostly Stable Prefix Spine"]
    P1["system / goal / constraint (pinned_prefix)"]
    P2["task_frame / core contracts (stable_frame)"]
    P1 --> P2
  end

  subgraph Z2["Zone 2: Dynamic PPR Working Subgraph"]
    W1["Personalized PageRank + Scope Boost"]
    W2["supersedes Version Occlusion (v4 hides v1..v3)"]
    W3["depends_on Causal Ancestor Closure"]
    W4["Multi-LOD Knapsack (full / summary / stub)"]
    W1 --> W2 --> W3 --> W4
  end

  Z1 ==>|"100% Stable Token Prefix"| OUT["Compiled Messages / XML Prompt + Exact LCP KV-Cache Metrics"]
  Z2 ==>|"Volatility-Stratified seq ASC"| OUT
```

---

## 32-Turn Multi-File Engineering Benchmark

Reproduce locally in `< 0.2s` via `npm run benchmark` (`40%` token budget = `3,235` tokens vs. `8,088` full linear tokens; `0.1x` cached token pricing):

| Strategy | Budget Compliant | Final Tokens (Budget) | Critical Constraint Recall | Latest State Accuracy (No Conflict) | Stale Token Ratio | Prefix KV-Cache Hit Rate | Effective Cost Index (Sliding=100) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `linear_full` | NO (Over) | 8088 / 3235 | 100.0% | 0.0% | 46.9% | 94.1% | **36.4** (20957 tok) |
| `linear_sliding_window` | YES | 2970 / 3235 | 0.0% | 66.7% | 19.0% | 31.6% | **100.0** (57532 tok) |
| `naive_vector_rag` | YES | 3225 / 3235 | 0.0% | 0.0% | 70.0% | 1.9% | **142.4** (81919 tok) |
| **`context_graph_two_zone`** | **YES** | **3223 / 3235** | **100.0%** | **100.0%** | **0.0%** | **65.5%** | **50.2** (28866 tok) |

See [`docs/RESEARCH.md`](./docs/RESEARCH.md) for theoretical proofs and [`docs/EVALUATION.md`](./docs/EVALUATION.md) for sensitivity sweeps and `@ppeng/agent-loop` integration patterns.

---

## Quickstart

Requires **Node.js >= 23.6** (tested on Node `v26.7.0`). No `npm install` required!

```bash
# Run full test suite (SQLite DAG, Compiler, HTTP E2E, MCP stdio, Benchmark)
npm test

# Run strict TypeScript check
npm run typecheck

# Run the 32-turn comparative benchmark
npm run benchmark

# Run live multi-turn compilation + Mermaid topology demo
npm run demo

# Start HTTP REST microservice on http://127.0.0.1:52341
npm start
```

---

## v0.3: Multi-Agent Shared Hot Graph

Several agents (or people) can read and write one graph. ACL, CAS, authority, bi-temporal, TTL and `allowUntrustedContent` fields are accepted by `GraphStore.addNode`, `POST /v1/graphs/:id/nodes` and `cg_add_node`. Turn and artifact ingestion accept `allowUntrustedContent`. New ingestion nodes are public by default. Turn corrections inherit the ACL scopes of the nodes they replace.

| Feature | Behaviour |
| :--- | :--- |
| **Node ACL** (`aclScopes`) | Compile drops hidden nodes *before* PPR, so they do not influence ranking, closure or output. Empty `aclScopes` is public. Standard domain scopes are `coding:<repo>`, `ops:fleet` and `personal:private`; prefix wildcards such as `coding:*` match a whole domain. `"*"` sees every non-denied node. |
| **`personal:private` redline** | Nodes matching the configured private scopes (default: `personal:private`) stay hidden whenever `viewerScopes` is omitted or lacks the exact private scope / `"*"`. Prefix wildcards such as `personal:*` do not unlock them. Setting a nonempty `CG_PRIVATE_SCOPES` **replaces** the default list rather than extending it—include `personal:private` explicitly alongside custom private scopes (for example `personal:private,hr:payroll`) so existing `personal:private` nodes stay protected, including under strict mode. `CG_STRICT_CODING_AGENT_MODE=1` (also `true` / `yes` / `on`) and `CG_DENY_SCOPES` hide those configured private / denied scopes even from `"*"` and exact viewer scopes. |
| **Optimistic CAS** (`expectedParentNodeId` / `expectedVersion`) | Checked against the active head of `resourceKey`. On mismatch, `onConflict: "fork_conflict"` (default) keeps both heads and links `conflicts_with`; `"reject"` fails with `CAS_CONFLICT` (HTTP `409`). Resolve with `resolveConflict`. |
| **Authority guard** (`authority`) | `human_pinned` > `kb_verified` > `agent_proposal`. A lower-authority write never supersedes a higher one; it is linked with `conflicts_with`. |
| **Bi-temporal** (`validFrom` / `validTo`) | Compile and timeline accept `asOfValidTime` (when it was true) and `asOfRecordedTime` (when the graph knew it). Windows are half-open. Accepted timestamps are canonicalised to UTC ISO. |
| **TTL** (`ttlSeconds` / `ttlDays`) | On `addNode` / `POST /v1/graphs/:id/nodes` / `cg_add_node`, omitting `validTo` stores canonical UTC `validTo = validFrom + ttl`. The two TTL fields are mutually exclusive. Non-positive or invalid TTL, including a TTL that produces a timestamp past year `9999`, fails with `VALIDATION_ERROR` (HTTP `400`). An explicit `validTo` wins over TTL. Zone 1 nodes with a non-null `validTo` set directly or by TTL never freeze into `frozenRender`. Live `compileContext` (no `asOf*` query) skips active nodes whose `validTo <= now` and skips replay of pre-existing frozen Zone 1 rows whose explicit validity or TTL has expired. |
| **Write guard** | The guard covers `addNode`, `updateNode`, `addEdge`, `ingestTurn` and `ingestToolArtifacts` and their REST and MCP entry points. It scans supplied node identity and text fields, resource keys, `aclScopes`, metadata, evidence refs, inline link targets, explicit edge IDs and endpoints, and tool output and args. Tool events are checked before trajectory pruning, including `read`, `search` and `other` events. Secrets and prompt injections return `SECRET_DETECTED` and `INJECTION_DETECTED` (HTTP `400`) without echoing the matched text. On node and ingestion writes, `allowUntrustedContent: true` permits injection-shaped content and adds `metadata.securityGuard` to affected nodes. That approval also covers derived edges created from the guarded node write. Secrets stay blocked. |
| **Fork / merge** | A fork copies active `pinned_prefix` / `stable_frame` nodes, plus `scope` if given, after ACL filtering. Merge skips unchanged copies and adds the rest of the visible source nodes. |
| **Knowledge bundle** | Exports active `decision` / `fact` / `artifact` / `constraint` nodes with author, authority, evidence and dependencies as JSON items and Markdown. Filter by `kinds`, `minAuthority`, `viewerScopes`. |

`addNode`, `updateNode` and `addEdge` snapshot metadata as JSON before inspection. `addNode` also snapshots `aclScopes`, evidence refs and inline link targets, and `ingestToolArtifacts` snapshots event args. The guard scans the resulting keys and values, including values returned by `toJSON()`. SQLite writes and artifact processing use the normalized values. The Store attaches its guard metadata after normalization. Serialization failures and payloads exceeding guard inspection limits return `VALIDATION_ERROR` (HTTP `400`) without echoing input.

REST node and edge creation check identifier and inline link content before checking endpoint visibility inside the write transaction. A rejected secret returns a redacted `400 SECRET_DETECTED`. A missing or hidden endpoint with a clean ID returns `404`.

Supersession through an edge, `resolveConflict` and node or turn retraction preserve an existing `validTo` and clear legacy `frozenRender` for nodes bounded by explicit validity or TTL. An expired legacy Zone 1 loser stays out of live prompts after conflict resolution.

ACL coverage includes `compileContext`, `listNodes`, `expandNode`, `getGraphSnapshot`, `queryTimeline`, `exportKnowledgeBundle`, `GET /v1/graphs/:id/edges`, `GET /v1/graphs/:id/mermaid` (`cg_export_mermaid`), `forkGraph` and `mergeGraph`, as well as direct `GraphStore` reads and mutations (`getNode`, `addNode`, `updateNode`, `deleteNode`, `addEdge`, `ingestTurn`, `resolveConflict`, `deleteGraph`). Hidden nodes are omitted from lists and exports. Reading or expanding a hidden node returns `404`, and edges appear only when both endpoints are visible. Direct `GraphStore` reads and mutations fail closed by default. Omitting `viewerScopes` still enforces the private-scope redline and `denyScopes` / `strictCodingAgentMode` (`getNodeRaw` is reserved for trusted internal callers). `GraphStore.addNode` requires explicit `viewerScopes` that grant visibility to link to or supersede a protected row. `GraphStore.deleteNode` returns `false` for both hidden and missing nodes, so retries are idempotent and the result cannot reveal whether a hidden node exists. Other non-private, non-denied ACL scopes remain visible until the caller passes `viewerScopes`. `DELETE /v1/graphs/:id` / `GraphStore.deleteGraph` returns `403 ACL_FORBIDDEN` if the graph contains any nodes hidden from the caller's visible ACL scopes (without leaking node IDs or counts). REST graph, node, edge and turn operations accept query `viewerScopes`. MCP (both stdio and Streamable HTTP) applies the same write visibility using the tools’ `viewerScopes` argument. Artifact ingestion accepts `viewerScopes` in the request body or nested `options`, with the REST query as a fallback.

Limits to know before relying on it:

- `viewerScopes` is declared by the caller. It is a view filter, not authentication.
- Merge detects conflicts only for forked nodes edited in place. A new child node with the same `resourceKey` supersedes the parent head, even if the parent changed after the fork (authority guard still applies).
- Timeline queries compare timestamps as parsed instants, so equivalent offsets match. HTTP and MCP still canonicalise accepted timestamps to UTC.
- `(graph_id, id)` primary keys and `(graph_id, resource_key)` version numbers are graph-wide monotonic identifiers (not secret). Duplicate explicit IDs or version increments therefore reflect graph-wide allocation; node content, edges, summaries, and references remain strictly hidden by ACLs.
- Any row in a configured private scope (by default `personal:private`) or a denied scope disables Zone 1 frozen-prefix replay for the entire graph. This prevents the prefix layout and KV cache from leaking information across viewers. A public prompt from such a graph may have different formatting and cache reuse than one compiled from a graph with no protected rows.
- `compileContext` diagnostics (`aclFilteredCount`), authenticated `/health` aggregate counts, and global DAG cycle checks operate over the underlying graph rather than a caller-filtered view.

---

## Programmatic SDK Usage

```ts
import { GraphStore, compileContext } from "@opc/context-graph";

const store = new GraphStore(":memory:"); // or "data/context-graph.db"
const graph = store.createGraph({ name: "Auth Refactor Session", defaultBudget: 3200 });

// Turn 1: Pin global security constraints + initial file snapshot
store.ingestTurn(graph.id, {
  turn: 1,
  scope: "auth",
  system: "You are a security-focused TypeScript coding agent.",
  constraints: [{ id: "c_hmac", content: "MUST use crypto.timingSafeEqual for MAC checks." }],
  artifacts: [{ path: "src/auth.ts", content: "export const verify = (a: string, b: string) => a === b;" }],
});

// Turn 2: New snapshot with matching resourceKey ("file:src/auth.ts") automatically supersedes v1
store.ingestTurn(graph.id, {
  turn: 2,
  scope: "auth",
  userMessage: "Harden src/auth.ts to enforce constant-time comparison.",
  artifacts: [
    {
      path: "src/auth.ts",
      content: "import { timingSafeEqual } from 'node:crypto';\nexport const verifyV2 = timingSafeEqual;",
      dependsOn: ["c_hmac"],
    },
  ],
});

const compiled = compileContext(store, {
  graphId: graph.id,
  focusQuery: "Verify hardened src/auth.ts implementation",
  activeScope: "auth",
  maxTokens: 2000,
});

console.log(compiled.kvCache);      // { totalTokens, prefixCachedTokens, prefixHitRate, ... }
console.log(compiled.messages);     // OpenAI-compatible ChatMessage[]
console.log(store.toMermaid(graph.id));
```

---

## HTTP REST Microservice API

Default address: `http://127.0.0.1:52341` (override via `PORT`, `HOST`, `DATA_PATH`). Graph-scoped routes accept `?viewerScopes=a,b` (comma-separated or repeated). Omitting it still hides the configured private scopes (default: `personal:private`).

| Variable | Meaning |
| :--- | :--- |
| `HOST` / `PORT` / `DATA_PATH` | Listen host, port and SQLite path |
| `CG_AUTH_TOKEN` | Bearer token for `/v1/*`, `/mcp`, and full `/health` stats (required, ≥16 chars, when `HOST` is not loopback) |
| `CG_STRICT_CODING_AGENT_MODE` | `1` / `true` / `yes` / `on`: deny the configured private scopes even with explicit private scopes or `"*"` |
| `CG_PRIVATE_SCOPES` | Comma-separated private scope patterns (default: `personal:private`). A nonempty value **replaces** the default list; include `personal:private` explicitly when adding custom private scopes so existing `personal:private` nodes remain protected (including under strict mode) |
| `CG_DENY_SCOPES` | Comma-separated scope patterns denied regardless of viewer access |

| Method & Path | Description |
| :--- | :--- |
| `GET /health` | Health check (`{ ok: true, service: "context-graph", version: "0.1.0", graphsCount, ... }`) |
| `POST /v1/graphs` | Create a new Context Graph (`{ id?, name, description?, defaultBudget? }`) |
| `GET /v1/graphs` | List all persisted Context Graphs |
| `GET /v1/graphs/:id` | Retrieve full graph metadata, stats, nodes, and edges (`?viewerScopes=a,b` hides restricted nodes and their edges, and recomputes stats from the visible subgraph) |
| `DELETE /v1/graphs/:id` | Delete a graph (`?viewerScopes=a,b`; returns `403 ACL_FORBIDDEN` if the graph contains nodes outside the caller's visible ACL scopes) |
| `POST /v1/graphs/:id/nodes` | Add a node (auto-versions & links `supersedes` on matching `resourceKey`). Accepts `aclScopes`, `ttlSeconds` / `ttlDays`, `allowUntrustedContent`. Invalid TTL or a security-guard rejection returns `400`. |
| `PATCH /v1/graphs/:id/nodes/:nodeId` | Update node status (`active` / `superseded` / `retracted`), tier, salience or content. Write guard applies; `allowUntrustedContent` is optional. |
| `POST /v1/graphs/:id/edges` | Link nodes (`depends_on`, `supersedes`, `summarizes`, `elaborates`, `scoped_to`, `conflicts_with`); rejects cycles (`400`) |
| `GET /v1/graphs/:id/edges` | List edges (`?viewerScopes=a,b` keeps only edges whose two endpoints are visible) |
| `POST /v1/graphs/:id/ingest` | Atomic turn ingestion (`system`, `goal`, `constraints`, `decisions`, `artifacts`, `toolCalls`, `retractScopes`, `allowUntrustedContent`) |
| `POST /v1/graphs/:id/ingest-artifacts` | Ingest structured tool-trajectory events. Write guard applies; `allowUntrustedContent` may be set on the body or in `options`. |
| `POST /v1/graphs/:id/compile` | Run Two-Zone Graph Splicer & return `messages`, `promptText`, `kvCache`, `diagnostics` (`viewerScopes` in query or JSON body) |
| `GET /v1/graphs/:id/mermaid` | Export Mermaid DAG (`?viewerScopes=a,b`; `?format=text` for `text/plain` or JSON) |
| `GET /v1/graphs/:id/nodes` | List nodes (`?viewerScopes=a,b` hides restricted nodes; private scopes stay hidden when omitted) |
| `GET /v1/graphs/:id/nodes/:nodeId` | Read original node content (`?viewerScopes=a,b` returns `404` for hidden nodes) |
| `POST /v1/graphs/:id/conflicts/resolve` | `{ winnerNodeId, loserNodeId }` |
| `POST /v1/graphs/:id/fork` | Fork a child graph (`{ id?, name?, description?, scope?, viewerScopes? }`) |
| `POST /v1/graphs/:id/merge` | Merge another graph into this one (`{ sourceGraphId, viewerScopes? }`) |
| `GET` / `POST /v1/graphs/:id/timeline` | `resourceKey`, `asOfValidTime`, `asOfRecordedTime`, `viewerScopes` (query or JSON body) |
| `GET` / `POST /v1/graphs/:id/knowledge-bundle` | `viewerScopes`, `kinds`, `minAuthority` (query or JSON body) |
| `POST /v1/benchmark` | Execute the 32-turn comparative benchmark online and return full JSON metrics |

---

## MCP Server (`stdio` JSON-RPC 2.0)

Add to your MCP client configuration (`claude_desktop_config.json`, Cursor, Antigravity, Codex):

```json
{
  "mcpServers": {
    "context-graph": {
      "command": "node",
      "args": ["/Users/penglei/developer/ai-github/context-graph/src/cli.ts", "mcp"],
      "env": {
        "DATA_PATH": "/Users/penglei/developer/ai-github/context-graph/data/context-graph.db"
      }
    }
  }
}
```

Exposed MCP Tools:
- `cg_create_graph`
- `cg_add_node` (`viewerScopes`, `aclScopes`, `ttlSeconds` / `ttlDays`, `allowUntrustedContent`; omitted `validTo` becomes UTC `validFrom + ttl`)
- `cg_link_nodes` (`viewerScopes`)
- `cg_ingest_turn` (`viewerScopes`, `allowUntrustedContent`; write guard rejects secrets and prompt injections)
- `cg_ingest_artifacts` (`viewerScopes`, `allowUntrustedContent`; write guard rejects secrets and prompt injections)
- `cg_compile_context` (v0.3: `viewerScopes`, `asOfValidTime`, `asOfRecordedTime`)
- `cg_export_mermaid` (`viewerScopes`; hidden nodes and their edges are omitted)
- `cg_expand_node` (v0.3: `viewerScopes`)
- `cg_resolve_conflict` (`viewerScopes`)
- `cg_fork_graph` (`viewerScopes`)
- `cg_merge_graph` (`viewerScopes`)
- `cg_query_timeline` (`viewerScopes`)
- `cg_export_knowledge_bundle` (`viewerScopes`)

`tools/list` returns all 13 tools on a single page and does not emit `nextCursor`. Any `cursor` parameter returns JSON-RPC `-32602` (`Invalid cursor`), so clients that ignore pagination still discover every v0.3 tool.

---

## Repository Structure

```text
context-graph/
├── docs/
│   ├── RESEARCH.md            # Formal DAG model, Two-Zone compiler & 0.1x Cache Tax theory
│   └── EVALUATION.md          # 32-turn benchmark analysis, sensitivity sweep & integration guide
├── src/
│   ├── types.ts               # NodeKind, EdgeKind, ContextTier, CompileResult & Benchmark types
│   ├── vector.ts              # Deterministic token IDs, LCP analyzer, 128-d semantic vectors & LOD summarizer
│   ├── acl.ts                 # Domain ACL, personal:private redline, deny/strict policy & TTL helpers
│   ├── security-guard.ts      # Write-side secret and prompt-injection guard
│   ├── graph-store.ts         # node:sqlite Property DAG store, auto-supersedes, cycle detection & Mermaid
│   ├── compiler.ts            # Two-Zone KV-Cache-Aware Graph Splicer (PPR + Closure + Multi-LOD)
│   ├── server.ts              # HTTP REST microservice (127.0.0.1:52341)
│   ├── mcp.ts                 # Standard JSON-RPC 2.0 over stdio MCP Server
│   ├── benchmark.ts           # 32-turn multi-file engineering agent benchmark suite
│   ├── cli.ts                 # CLI entrypoint (serve | mcp | benchmark | demo)
│   ├── index.ts               # Public package exports
│   ├── node-builtins.d.ts     # Zero-dependency Node >= 23.6 / v26 ambient types for strict tsc
│   └── context-graph.test.ts  # end-to-end unit, protocol & benchmark assertion tests
├── LICENSE
├── README.md
├── package.json
└── tsconfig.json
```

## License

MIT
