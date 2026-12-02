/**
 * Declaration-aware code excerpting, application-frame-preserving command
 * diagnostics, and word-boundary-safe text sanitization.
 *
 * Pure zero-dependency helpers designed to avoid character-level 50/50
 * head/tail slicing that corrupts identifiers, numeric literals, line numbers,
 * and source stack frames, while maintaining strictly linear O(N) scanning.
 */

const PRUNED_LINE_RE =
  /^[ \t]*(?:(?:\u2026|\.{3})[ \t]*)?\[(?:pruned|truncated)\b[^\]\[\n]*\][ \t]*$/gim;
const PRUNED_INLINE_RE =
  /(?:(?:\u2026|\.{3})[ \t]*)?\[(?:pruned|truncated)\b[^\]\[\n]*\]/gi;
const HEAD_TAIL_TAG_RE =
  /\[[^\]\[\n]*head\/tail[ \t]+shown[^\]\[\n]*\]/gi;

const BOILERPLATE_ACK_LINE_RE =
  /^(?:successfully\s+)?(?:edited|updated|wrote|written|created|patched|modified|saved|applied\s+patch(?:\s+to)?|file\s+(?:updated|edited|written|saved))\b[^\n]*$/i;

const VENDOR_STACK_FRAME_RE =
  /(?:node_modules[\\/]|node:internal[\\/]|internal[\\/]modules[\\/]|\(node:[a-z0-9_/-]+:\d+|\bat\s+node:[a-z0-9_/-]+:\d+|\(internal\/[a-z0-9_/-]+:\d+|(?:^|[\s(/\\])(?:vendor|site-packages|dist-packages)[\\/]|\/go\/src\/(?:runtime|testing)[\\/]|^runtime(?:\.[a-z0-9_]+\(|\/[a-z0-9_]+(?:\.[a-z0-9_]+\(|\.(?:go|s):\d+)))/i;

const REDUNDANT_CMD_SUMMARY_RE =
  /^(?:tests?\s+\d+\s+(?:failed|passed)|test\s+files?\s+\d+\s+|command\s+exited\s+with\s+code\s+\d+|exit\s+code[:\s]+\d+|duration\s+\d|start\s+at\s+\d|transform\s+\d|npm\s+(?:err!|error)\b|elifecycle\b|>\s+\S+@\S+\s+|>\s+(?:vitest|jest|mocha|node|tsc|pytest|go\s+test|cargo\s+test)\b)/i;

const FAIL_HEADER_RE =
  /^(?:FAIL\b|FAILED\b|---\s*FAIL:|not\s+ok\s+\d|[\u2715\u2717\u2716\u00d7\u25cf\u276f]\s+\S|FAIL\s+\S)/;

const RUNNER_FILE_BANNER_RE =
  /^(?:(?:FAIL|FAILED)\s+|[\u276f\u2713\u2715\u2717\u2716\u00d7\u2022\u25cf]\s*)?[^\s()]+(?:\.(?:test|spec)\.[a-z0-9]+|_test\.[a-z0-9]+)\s*\(\d+\s+tests?\b[^)\n]*\)/i;

const LEADING_TEST_FILE_PREFIX_RE =
  /^[^\s():'"\n]+(?:\.(?:test|spec)\.[a-z0-9]+|_test\.[a-z0-9]+):\d+(?::\d+)?:\s+/i;

const LEADING_ARROW_RE = /^(?:\u2192|->)[ \t]+/;
const GO_FAIL_TIMING_RE = /^(---\s*FAIL:\s+\S+)[ \t]+\(\d+(?:\.\d+)?m?s\)$/;

const ERROR_DIAG_RE =
  /(?:\b(?:AssertionError|TypeError|SyntaxError|ReferenceError|RangeError|URIError|EvalError|AggregateError)\b|\b[A-Z][A-Za-z0-9]*Error\b(?:\s*[:[(]|$)|\bError\s*[:[(]|\b(?:error|fatal)\s*:|\bERR_[A-Z0-9_]+\b|\bE(?:CONNREFUSED|CONNRESET|TIMEDOUT|NOENT|ACCES|ADDRINUSE|PIPE|PERM|EXIST|NOTDIR|ISDIR)\b|^(?:Expected|Received|Actual|Diff|Message|Cause|panic|Traceback|Exception|Assertion\s+failed)\s*[:(]|\berror\s+TS\d+:|\berror\[E\d+\]:)/;

const APP_STACK_FRAME_RE =
  /(?:^\s*at\s+.*(?::\d+(?::\d+)?\)?$)|^\s*File\s+"[^"\n]+",\s+line\s+\d+|(?:^|[\s('"])(?:src|packages|apps|lib|server|client|api|cmd|pkg|internal|tests?|spec|bin)\/[^\s():'"\n]+\.\w+:\d+(?::\d+)?|\([^\s()\n]+\.\w+:\d+(?::\d+)?\))/i;

const TEST_FILE_FRAME_RE =
  /(?:\.(?:test|spec)\.[a-z0-9]+|_test\.[a-z0-9]+|(?:^|[\\/])test_[^\\/\s():'"\n]+\.[a-z0-9]+|(?:^|[\\/])__tests__[\\/])/i;

const SOURCE_ROOT_PREFIXES = [
  "packages/",
  "apps/",
  "src/",
  "pkg/",
  "lib/",
  "internal/",
  "cmd/",
  "server/",
  "client/",
  "api/",
  "bin/",
] as const;

const FILE_EXT_RE = /\.[A-Za-z][A-Za-z0-9]{0,7}$/;

/**
 * Strips trailing `:line` / `:line:col` / trailing `:` suffixes from a path token
 * using a strictly linear O(N) backward scan.
 */
function stripLineColSuffix(token: string): string {
  let end = token.length;
  while (end > 0 && token.charCodeAt(end - 1) === 58) {
    end--;
  }
  // Strip up to two `:digits` segments (`:line:col` or `:line`)
  for (let pass = 0; pass < 2; pass++) {
    let i = end;
    while (i > 0) {
      const c = token.charCodeAt(i - 1);
      if (c >= 48 && c <= 57) i--;
      else break;
    }
    if (i < end && i > 0 && token.charCodeAt(i - 1) === 58) {
      end = i - 1;
    } else {
      break;
    }
  }
  return end === token.length ? token : token.slice(0, end);
}

/**
 * Strictly O(N) extractor returning deduplicated non-vendor relative application
 * source file paths cited in failing command/test outputs (e.g. `src/...`,
 * `packages/...`, `apps/...`, `pkg/...`, `lib/...`, `internal/...`, `cmd/...`),
 * excluding `node_modules/` and `node:internal/`.
 * Non-test source files are ordered ahead of test harness files.
 */
export function extractAppFileReferences(output: string): string[] {
  if (!output) return [];
  const clean = sanitizeNeutralText(output);
  if (!clean) return [];

  const nonTestRefs: string[] = [];
  const testRefs: string[] = [];
  const seen = new Set<string>();

  const lines = clean.split("\n");
  for (const rawLine of lines) {
    if (!rawLine || VENDOR_STACK_FRAME_RE.test(rawLine)) continue;
    const tokens = rawLine.split(/[\s()'"<>,;]+/);
    for (const rawTok of tokens) {
      if (!rawTok || rawTok.length < 4) continue;
      let tok = rawTok.replace(/\\/g, "/");
      if (tok.startsWith("file://")) {
        tok = tok.slice("file://".length);
      }
      const lowerTok = tok.toLowerCase();
      if (
        lowerTok.includes("node_modules/") ||
        lowerTok.startsWith("node:") ||
        lowerTok.includes("internal/modules/")
      ) {
        continue;
      }

      const pathPart = stripLineColSuffix(tok);
      if (!pathPart || !FILE_EXT_RE.test(pathPart)) continue;

      // Find the earliest matching known source root prefix (so `packages/foo/src/a.ts`
      // extracts `packages/foo/src/a.ts` rather than truncating to `src/a.ts`).
      let bestStart = -1;
      for (const prefix of SOURCE_ROOT_PREFIXES) {
        let start = -1;
        if (pathPart.startsWith(prefix)) {
          start = 0;
        } else {
          const idx = pathPart.indexOf(`/${prefix}`);
          if (idx >= 0) {
            start = idx + 1;
          }
        }
        if (start >= 0 && (bestStart === -1 || start < bestStart)) {
          bestStart = start;
        }
      }

      if (bestStart < 0) continue;
      const rel = pathPart.slice(bestStart);
      if (!rel || seen.has(rel)) continue;
      seen.add(rel);
      if (TEST_FILE_FRAME_RE.test(rel)) {
        testRefs.push(rel);
      } else {
        nonTestRefs.push(rel);
      }
    }
  }

  return [...nonTestRefs, ...testRefs];
}

const PASS_SUMMARY_RE =
  /(?:\b\d+\s+(?:passed|passing|tests?\s+passed|specs?\s+passed|succeeded)\b|\bpass\s+\d+|\bPASS\b|\ball\s+\d+.*pass|\b0\s+errors?\b|\bbuild\s+succeeded\b|\bcompiled\s+successfully\b|^ok\s+\S+)/i;

const CLOSING_ONLY_RE = /^[}\])];?,?$/;

const IMPORT_LINE_RE =
  /^(?:import\b|from\s+\S+\s+import\b|export\s+\*\s+from\b|const\s+\S+\s*=\s*require\(|#include\b|using\s+\S+;|use\s+[A-Za-z0-9_:]+;)/;

const TOP_LEVEL_DECL_RE =
  /^(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:abstract\s+)?(?:async\s+)?(?:const|let|var|type|interface|class|function|enum)(?=\s|\*)/;

const EXPORTED_DECL_RE =
  /^(?:export\s+(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?(?:async\s+)?(?:const|let|var|type|interface|class|function|enum)(?=\s|\*)|pub(?:\([^)\n]*\))?\s+(?:async\s+)?(?:struct|enum|trait|fn|type|const|static)(?=\s))/;

const MULTILANG_DECL_RE =
  /^(?:pub(?:\([^)\n]*\))?\s+)?(?:async\s+)?(?:def|class|struct|enum|trait|impl|fn|func|type|const|static|let)(?=\s|<)/;

const ENV_OR_INI_KEY_RE =
  /^(?:[A-Z][A-Z0-9_.-]*\s*[:=]|\[[A-Za-z0-9_.-]+\]$)/;

const CODE_TOP_CONST_ASSIGN_RE = /^[A-Z][A-Z0-9_]*\s*=/;

const JSON_OR_YAML_KEY_RE =
  /^(?:"[A-Za-z0-9_.-]+"\s*:|[A-Za-z_][A-Za-z0-9_.-]*\s*:\s*\S)/;

const NON_KV_CONTROL_RE = /^(?:case\b|default\s*:|https?:)/i;

const LINE_NUMBER_GUTTER_RE = /^\s*\d+\s*(?:\||->|\u2192|\t|:\s)/;

/**
 * Strictly O(N) backward scan trimming trailing horizontal whitespace (` ` / `\t`),
 * avoiding quadratic regex backtracking on long space-prefixed lines.
 */
export function trimHorizontalEnd(line: string): string {
  let end = line.length;
  while (end > 0) {
    const ch = line.charCodeAt(end - 1);
    if (ch === 32 || ch === 9) {
      end--;
    } else {
      break;
    }
  }
  return end === line.length ? line : line.slice(0, end);
}

/**
 * Strictly linear O(N) marker removal with clean adjacent horizontal-space
 * collapse. Expects `re` to have the global flag and NO unanchored leading
 * whitespace quantifier.
 */
export function stripRegexLinear(text: string, re: RegExp): string {
  re.lastIndex = 0;
  let match = re.exec(text);
  if (!match) return text;

  let out = "";
  let cursor = 0;
  const len = text.length;

  while (match) {
    const start = match.index;
    const end = start + match[0]!.length;

    // Expand left over horizontal spaces back to cursor
    let l = start;
    while (l > cursor) {
      const ch = text.charCodeAt(l - 1);
      if (ch === 32 || ch === 9) l--;
      else break;
    }

    // Expand right over horizontal spaces
    let r = end;
    while (r < len) {
      const ch = text.charCodeAt(r);
      if (ch === 32 || ch === 9) r++;
      else break;
    }

    out += text.slice(cursor, l);

    const hasLeftNonNewline = l > 0 && text.charCodeAt(l - 1) !== 10;
    const hasRightNonNewline = r < len && text.charCodeAt(r) !== 10;
    if (hasLeftNonNewline && hasRightNonNewline) {
      out += " ";
    }

    cursor = r;
    if (re.lastIndex < r) {
      re.lastIndex = r;
    }
    if (end === start) {
      re.lastIndex = start + 1;
    }
    match = re.exec(text);
  }

  out += text.slice(cursor);
  return out;
}

/**
 * Strips upstream truncation / pruning markers (e.g. `[pruned 1234 chars; head/tail shown]`)
 * and normalizes line endings & whitespace in strictly linear O(N) time without
 * destroying code indentation.
 */
export function sanitizeNeutralText(text: string): string {
  if (!text) return "";
  let s = text.replace(/\r\n?/g, "\n");
  // Drop standalone marker lines completely
  s = s.replace(PRUNED_LINE_RE, "");
  // Drop inline markers & collapse directly adjacent horizontal spaces linearly
  s = stripRegexLinear(s, PRUNED_INLINE_RE);
  s = stripRegexLinear(s, HEAD_TAIL_TAG_RE);
  // Trim trailing horizontal spaces per line in O(N) and collapse excessive blank runs
  s = s
    .split("\n")
    .map((line) => trimHorizontalEnd(line))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  return s;
}

/**
 * Truncates `text` to at most `maxChars` characters WITHOUT cutting mid-word,
 * mid-identifier, or mid-number. Always backs up to the last clean whitespace,
 * newline, or safe punctuation boundary before appending ` ...`.
 */
export function truncateAtWordBoundary(text: string, maxChars: number): string {
  if (!Number.isFinite(maxChars) || maxChars <= 0) return "";
  const cap = Math.floor(maxChars);
  const s = text.trim();
  if (s.length <= cap) return s;

  if (cap < 4) {
    return s.slice(0, cap);
  }
  const suffix = cap >= 8 ? " ..." : "...";
  const limit = cap - suffix.length;
  if (limit <= 0) {
    return s.slice(0, cap);
  }

  for (let k = limit; k >= 1; k--) {
    const prev = s[k - 1]!;
    const next = k < s.length ? s[k]! : "";

    // 1. Clean whitespace / newline boundary right after kept prefix
    if (next && /\s/.test(next)) {
      const prefix = s.slice(0, k).trimEnd();
      if (prefix.length > 0) {
        if (prefix.endsWith("...") || prefix.endsWith("\u2026")) {
          return prefix;
        }
        return `${prefix}${suffix}`;
      }
      continue;
    }

    // 2. Clean separator / closing punctuation right before cut
    //    (guard against commas inside numeric literals like 1,000)
    if (/[;|)}]/.test(prev)) {
      const prefix = s.slice(0, k).trimEnd();
      if (prefix.length > 0) {
        return `${prefix}${suffix}`;
      }
      continue;
    }
    if (prev === ",") {
      const prev2 = k >= 2 ? s[k - 2]! : "";
      const isNumericComma = /\d/.test(prev2) && /\d/.test(next);
      if (!isNumericComma) {
        const prefix = s.slice(0, k).trimEnd();
        if (prefix.length > 0) {
          return `${prefix}${suffix}`;
        }
      }
      continue;
    }

    // 3. Sentence period ONLY when not followed by digit/identifier/path char
    if (prev === "." && (!next || /[\s;,|)}\]]/.test(next))) {
      const prefix = s.slice(0, k).trimEnd();
      if (prefix.length > 0) {
        if (prefix.endsWith("...") || prefix.endsWith("\u2026")) {
          return prefix;
        }
        return `${prefix}${suffix}`;
      }
    }
  }

  // Fallback only when the very first unbroken token exceeds `limit`
  return `${s.slice(0, limit)}${suffix}`;
}

function stripOptionalLineNumber(line: string, hasGutter: boolean): string {
  if (!hasGutter) return line;
  return line.replace(LINE_NUMBER_GUTTER_RE, "");
}

function detectLineNumberGutter(lines: readonly string[]): boolean {
  let matched = 0;
  const sample = Math.min(lines.length, 8);
  for (let i = 0; i < sample; i++) {
    if (LINE_NUMBER_GUTTER_RE.test(lines[i]!)) {
      matched++;
    }
  }
  return sample >= 2 && matched >= Math.ceil(sample * 0.6);
}

function countLeadingIndent(line: string): number {
  let indent = 0;
  for (let i = 0; i < line.length; i++) {
    const ch = line.charCodeAt(i);
    if (ch === 32) indent += 1;
    else if (ch === 9) indent += 4;
    else break;
  }
  return indent;
}

function hasUnclosedTrailingBrace(line: string): boolean {
  if (!line.endsWith("{")) return false;
  let open = 0;
  let close = 0;
  for (let i = 0; i < line.length; i++) {
    const ch = line.charCodeAt(i);
    if (ch === 123) open++;
    else if (ch === 125) close++;
  }
  return open > close;
}

function stripTrailingOpenBrace(line: string): string {
  if (!hasUnclosedTrailingBrace(line)) return line;
  const withoutBrace = trimHorizontalEnd(line.slice(0, -1));
  if (withoutBrace.endsWith("=")) {
    return trimHorizontalEnd(withoutBrace.slice(0, -1));
  }
  return withoutBrace;
}

function classifyCodeLinePriority(
  rawLine: string,
  idx: number,
  hasGutter: boolean,
  hasCodeDecls: boolean,
  hasExportedDecls: boolean,
): { priority: number; indent: number } {
  const unnumbered = stripOptionalLineNumber(rawLine, hasGutter);
  const trimmed = unnumbered.trim();
  const indent = countLeadingIndent(unnumbered);
  if (!trimmed || CLOSING_ONLY_RE.test(trimmed)) {
    return { priority: 4, indent };
  }

  // Leading module header comment
  if (
    idx < 3 &&
    trimmed.length <= 120 &&
    /^(?:\/\/|\/\*|\*|--|#(?!include\b)|""")/.test(trimmed)
  ) {
    return { priority: 0, indent };
  }

  // Imports go below exported declarations & constants so long import blocks never starve symbols
  if (IMPORT_LINE_RE.test(trimmed)) {
    return { priority: 3, indent };
  }

  // Top-level declarations, constants, function/class/interface signatures.
  // When a module explicitly uses `export`/`pub`, reserve P1 for its exported API
  // surface so unexported trailing private helpers don't crowd the excerpt.
  if (indent <= 2 && (TOP_LEVEL_DECL_RE.test(trimmed) || MULTILANG_DECL_RE.test(trimmed))) {
    if (hasExportedDecls && !EXPORTED_DECL_RE.test(trimmed)) {
      return { priority: 2, indent };
    }
    return { priority: 1, indent };
  }

  // Top-level CONSTANT = value assignments in code files (e.g. Python module constants),
  // or full ENV / INI key assignments in config files
  if (hasCodeDecls) {
    if (!hasExportedDecls && indent <= 2 && CODE_TOP_CONST_ASSIGN_RE.test(trimmed)) {
      return { priority: 1, indent };
    }
    // Indented key: value lines inside code files (TS interfaces, JS objects, Go structs)
    // stay P2 rather than P1 so fields are never orphaned from their enclosing block.
    return { priority: 2, indent };
  }

  // Config / env / INI assignments
  if (indent <= 2 && ENV_OR_INI_KEY_RE.test(trimmed)) {
    return { priority: 1, indent };
  }

  // Shallow JSON / YAML config key-value lines (only for non-code config/data files)
  if (indent <= 4 && JSON_OR_YAML_KEY_RE.test(trimmed) && !NON_KV_CONTROL_RE.test(trimmed)) {
    return { priority: 1, indent };
  }

  // Other meaningful early head/body lines
  return { priority: 2, indent };
}

function stripBoilerplateAcks(text: string): string {
  const lines = text.split("\n");
  const kept: string[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (BOILERPLATE_ACK_LINE_RE.test(trimmed)) continue;
    kept.push(trimHorizontalEnd(line));
  }
  return kept.join("\n").trim();
}

/**
 * Produces a declaration-aware, word/line-boundary-safe excerpt of a source or
 * config file (or an edit diff when `opts.diffText` is supplied).
 *
 * Never performs 50/50 character-level head/tail splitting and never wastes
 * budget on trailing closing braces.
 */
export function compactCodeExcerpt(
  content: string,
  maxChars: number,
  opts?: { diffText?: string },
): string {
  if (!Number.isFinite(maxChars) || maxChars <= 0) return "";
  const cap = Math.floor(maxChars);

  if (opts?.diffText && opts.diffText.trim().length > 0) {
    const cleanDiff = stripBoilerplateAcks(sanitizeNeutralText(opts.diffText));
    if (cleanDiff.length > 0) {
      return packDiffLines(cleanDiff.split("\n"), cap);
    }
  }

  const clean = sanitizeNeutralText(content);
  if (!clean) return "";
  if (clean.length <= cap) {
    return clean;
  }

  const rawLines = clean
    .split("\n")
    .map((l) => trimHorizontalEnd(l))
    .filter((l) => l.trim().length > 0);
  if (rawLines.length === 0) return "";

  // If `content` itself is a stored diff block (containing both `-` and `+` lines),
  // preserve `+` replacement lines ahead of `-` removed lines under tight budgets.
  if (isPureDiffBlock(rawLines)) {
    return packDiffLines(rawLines, cap);
  }

  const hasGutter = detectLineNumberGutter(rawLines);
  let hasCodeDecls = false;
  let hasExportedDecls = false;
  for (const rawLine of rawLines) {
    const unnumbered = stripOptionalLineNumber(rawLine, hasGutter);
    const trimmed = unnumbered.trim();
    if (!trimmed) continue;
    const indent = countLeadingIndent(unnumbered);
    if (indent <= 2 && (TOP_LEVEL_DECL_RE.test(trimmed) || MULTILANG_DECL_RE.test(trimmed))) {
      hasCodeDecls = true;
      if (EXPORTED_DECL_RE.test(trimmed)) {
        hasExportedDecls = true;
      }
    }
  }

  const classified = rawLines.map((line, idx) => {
    const { priority, indent } = classifyCodeLinePriority(
      line,
      idx,
      hasGutter,
      hasCodeDecls,
      hasExportedDecls,
    );
    return {
      idx,
      text: hasGutter ? line.replace(/^\s+/, "") : line,
      priority,
      indent,
    };
  });

  // Pack in priority order: P1 declarations FIRST -> P0 leading comment only when sparse/comment-only -> P2 -> P3
  const selected = new Map<number, string>();
  let usedChars = 0;

  const tryAdd = (idx: number, text: string, allowTruncateSingleLine: boolean): boolean => {
    if (selected.has(idx)) return false;
    const sepLen = selected.size > 0 ? 1 : 0;
    const remaining = cap - usedChars - sepLen;
    if (remaining <= 0) return false;
    if (text.length <= remaining) {
      selected.set(idx, text);
      usedChars += sepLen + text.length;
      return true;
    }
    if (allowTruncateSingleLine && remaining >= 28) {
      const shortened = truncateAtWordBoundary(text, remaining);
      if (shortened.length > 0 && shortened.length <= remaining) {
        selected.set(idx, shortened);
        usedChars += sepLen + shortened.length;
        return true;
      }
    }
    return false;
  };

  // P1: pack real declarations, constants, signatures, and config keys FIRST
  const p1 = classified.filter((c) => c.priority === 1);
  for (const item of p1) {
    if (!tryAdd(item.idx, item.text, selected.size === 0)) {
      if (cap - usedChars >= 48) {
        tryAdd(item.idx, item.text, true);
      }
    }
  }
  const p1UsedChars = usedChars;

  // P0: include at most 1 leading module comment ONLY if no P1 declarations exist
  // or P1 is sparse (< 45% of cap) and the comment fits cleanly within 35% of cap.
  const p0 = classified.filter((c) => c.priority === 0);
  if (
    p0.length > 0 &&
    (p1.length === 0 ||
      (p1UsedChars < Math.floor(cap * 0.45) && p0[0]!.text.length <= Math.floor(cap * 0.35)))
  ) {
    tryAdd(p0[0]!.idx, p0[0]!.text, p1.length === 0 && selected.size === 0);
  }

  // Once top-level declarations/constants (P1) fill >= 65% of cap, stop packing
  // lower-priority P2 body boilerplate and P3 imports so excerpts stay dense.
  const p1FilledEnough = p1.length > 0 && p1UsedChars >= Math.floor(cap * 0.65);

  if (!p1FilledEnough) {
    // P2: meaningful head/body lines in source order
    const p2 = classified.filter((c) => c.priority === 2);
    for (const item of p2) {
      if (cap - usedChars < 16) break;
      if (!tryAdd(item.idx, item.text, selected.size === 0 || cap - usedChars >= 48)) {
        if (cap - usedChars < 48) break;
      }
    }

    // P3: imports only if space still remains
    const p3 = classified.filter((c) => c.priority === 3);
    for (const item of p3) {
      if (cap - usedChars < 24) break;
      tryAdd(item.idx, item.text, false);
    }
  }

  if (selected.size === 0) {
    return truncateAtWordBoundary(classified[0]!.text, cap);
  }

  // Emit in original source line order, cleaning dangling unclosed `{` on P1 code block
  // headers whose indented body lines were not included.
  const orderedEntries = Array.from(selected.entries()).sort((a, b) => a[0] - b[0]);
  const ordered = orderedEntries.map(([origIdx, text], pos) => {
    if (!hasCodeDecls) return text;
    const meta = classified[origIdx]!;
    if (meta.priority !== 1 || !hasUnclosedTrailingBrace(text)) {
      return text;
    }
    const nextEntry = orderedEntries[pos + 1];
    const hasImmediateBody =
      nextEntry !== undefined &&
      nextEntry[0] === origIdx + 1 &&
      classified[nextEntry[0]!]!.indent > meta.indent;
    return hasImmediateBody ? text : stripTrailingOpenBrace(text);
  });

  const joined = ordered.join("\n");
  return joined.length <= cap ? joined : truncateAtWordBoundary(joined, cap);
}

function isPureDiffBlock(lines: readonly string[]): boolean {
  let hasRemoved = false;
  let hasAdded = false;
  for (const line of lines) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith("-") && !trimmed.startsWith("---")) {
      hasRemoved = true;
    } else if (trimmed.startsWith("+") && !trimmed.startsWith("+++")) {
      hasAdded = true;
    } else {
      return false;
    }
  }
  return hasRemoved && hasAdded;
}

/**
 * Packs diff lines within `maxChars` while guaranteeing that `+` (added/new)
 * replacement lines are NEVER dropped to keep `-` (removed/old) lines.
 * Allocates at least 65% of `maxChars` to `+` lines (up to 100% when tight).
 */
function packDiffLines(lines: readonly string[], maxChars: number): string {
  const nonEmpty = lines.map((l) => trimHorizontalEnd(l)).filter((l) => l.trim().length > 0);
  if (nonEmpty.length === 0) return "";
  const full = nonEmpty.join("\n");
  if (full.length <= maxChars) return full;

  const removedLines: string[] = [];
  const addedLines: string[] = [];
  for (const line of nonEmpty) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith("-") && !trimmed.startsWith("---")) {
      removedLines.push(line);
    } else if (trimmed.startsWith("+") && !trimmed.startsWith("+++")) {
      addedLines.push(line);
    }
  }

  if (addedLines.length === 0 || removedLines.length === 0) {
    return packLinesSequentially(nonEmpty, maxChars);
  }

  // ONLY include `-` lines if ALL `+` lines fit completely with room to spare (`<= maxChars - 24`)
  // and at least one non-empty `-` line fits in the leftover budget. Under tight budgets, drop `-`
  // lines completely and give 100% of `maxChars` to `+` replacement lines so new values are never cut!
  const fullAddedRaw = addedLines.join("\n");
  if (fullAddedRaw.length <= maxChars - 24) {
    const remForRemoved = maxChars - fullAddedRaw.length - 1;
    const compactRemoved = packLinesSequentially(removedLines, remForRemoved);
    if (compactRemoved.length > 0 && compactRemoved.length + 1 + fullAddedRaw.length <= maxChars) {
      return `${compactRemoved}\n${fullAddedRaw}`;
    }
    return fullAddedRaw;
  }

  return packLinesSequentially(addedLines, maxChars);
}

function stripTrailingHexOffset(line: string): string {
  const idx = line.lastIndexOf("+0x");
  if (idx <= 1) return line;
  const beforeChar = line.charCodeAt(idx - 1);
  if (beforeChar !== 32 && beforeChar !== 9) return line;
  for (let i = idx + 3; i < line.length; i++) {
    const c = line.charCodeAt(i);
    const isHex =
      (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
    if (!isHex) return line;
  }
  return idx + 3 < line.length ? trimHorizontalEnd(line.slice(0, idx)) : line;
}

/**
 * Strictly O(N) extractor for Go-style stack-trace function lines
 * (e.g. `example.com/mod/pkg/queue.(*WorkerPool).AwaitAck(0xc000...)` ->
 * `queue.(*WorkerPool).AwaitAck`). Returns null for non-call lines.
 */
function extractShortGoFuncName(line: string): string | null {
  const trimmed = line.trim();
  if (trimmed.length < 4 || !trimmed.endsWith(")")) return null;

  // Match the trailing `(...)` argument list with a single backward paren-depth scan
  let depth = 0;
  let argOpenIdx = -1;
  for (let i = trimmed.length - 1; i >= 0; i--) {
    const ch = trimmed.charCodeAt(i);
    if (ch === 41) {
      depth++;
    } else if (ch === 40) {
      depth--;
      if (depth === 0) {
        argOpenIdx = i;
        break;
      }
    }
  }
  if (argOpenIdx <= 0 || depth !== 0) return null;

  const symbol = trimmed.slice(0, argOpenIdx).trim();
  if (
    !symbol ||
    !symbol.includes(".") ||
    symbol.includes(":") ||
    /\s/.test(symbol)
  ) {
    return null;
  }

  const lastSlash = symbol.lastIndexOf("/");
  const shortName = lastSlash >= 0 ? symbol.slice(lastSlash + 1) : symbol;
  if (
    shortName.length < 2 ||
    shortName.length > 80 ||
    !/^[A-Za-z0-9_.*()[\]]+$/.test(shortName)
  ) {
    return null;
  }
  return shortName;
}

function isGoFuncCallCandidate(trimmed: string): boolean {
  if (
    !trimmed ||
    FAIL_HEADER_RE.test(trimmed) ||
    ERROR_DIAG_RE.test(trimmed) ||
    APP_STACK_FRAME_RE.test(trimmed) ||
    /\.\w+:\d+/.test(trimmed)
  ) {
    return false;
  }
  return extractShortGoFuncName(trimmed) !== null;
}

/**
 * Normalizes a bare `<path>:<line>` stack frame by removing trailing hex PC
 * offsets and trimming absolute prefixes down to a known relative source root
 * (e.g. `/abs/repo/pkg/demo/srv.go:42 +0x9a` -> `pkg/demo/srv.go:42`).
 */
function isBarePathFrameLine(line: string): boolean {
  const noHex = stripTrailingHexOffset(line).trim();
  if (!noHex || noHex.includes("://") || /\s/.test(noHex) || !noHex.includes("/")) {
    return false;
  }
  const pathOnly = stripLineColSuffix(noHex);
  return pathOnly.length < noHex.length && FILE_EXT_RE.test(pathOnly);
}

function normalizeFramePathLine(frameLine: string): string {
  let clean = stripTrailingHexOffset(frameLine).trim().replace(/\\/g, "/");
  if (clean.startsWith("file://")) {
    clean = clean.slice("file://".length);
  }
  if (clean.startsWith("/") || /^[A-Za-z]:\//.test(clean)) {
    let bestStart = -1;
    for (const prefix of SOURCE_ROOT_PREFIXES) {
      const idx = clean.indexOf(`/${prefix}`);
      if (idx >= 0) {
        const start = idx + 1;
        if (bestStart === -1 || start < bestStart) {
          bestStart = start;
        }
      }
    }
    if (bestStart >= 0) {
      clean = clean.slice(bestStart);
    }
  }
  return clean;
}

function computeVendorDropMask(rawLines: readonly string[]): {
  drop: Uint8Array;
  strippedLines: number;
} {
  const n = rawLines.length;
  const drop = new Uint8Array(n);
  let strippedLines = 0;

  for (let i = 0; i < n; i++) {
    const trimmed = rawLines[i]!.trim();
    if (trimmed.length > 0 && VENDOR_STACK_FRAME_RE.test(trimmed)) {
      drop[i] = 1;
      strippedLines++;
    }
  }

  // Pair Go vendor/runtime function lines (line i) with their vendor file lines (line i+1)
  for (let i = 0; i + 1 < n; i++) {
    if (drop[i] === 0 && drop[i + 1] === 1) {
      const trimmed = rawLines[i]!.trim();
      if (isGoFuncCallCandidate(trimmed)) {
        drop[i] = 1;
        strippedLines++;
      }
    }
  }

  return { drop, strippedLines };
}

/**
 * Losslessly strips vendor/runtime stack-frame lines (`node_modules/`,
 * `node:internal/`, `vendor/`, `site-packages/`, `dist-packages/`, Go runtime
 * & testing stdlib pairs) from command outputs in strictly linear O(N) time.
 *
 * Preserves all application frames, test lines, error messages, assertions,
 * and headers untouched without inserting `[pruned` or truncation markers.
 */
export function stripVendorStackFrames(output: string): {
  text: string;
  strippedLines: number;
} {
  if (!output) return { text: output, strippedLines: 0 };
  const rawLines = output.split("\n");
  const { drop, strippedLines } = computeVendorDropMask(rawLines);
  if (strippedLines === 0) {
    return { text: output, strippedLines: 0 };
  }

  const kept: string[] = [];
  let prevWasDropped = false;
  let prevKeptWasBlank = false;

  for (let i = 0; i < rawLines.length; i++) {
    if (drop[i] === 1) {
      prevWasDropped = true;
      continue;
    }
    const line = rawLines[i]!;
    const isBlank = line.trim().length === 0;
    if (isBlank && prevWasDropped && prevKeptWasBlank) {
      continue;
    }
    kept.push(line);
    prevKeptWasBlank = isBlank;
    prevWasDropped = false;
  }

  if (prevWasDropped) {
    while (kept.length > 0 && kept[kept.length - 1]!.trim().length === 0) {
      kept.pop();
    }
  }

  return { text: kept.join("\n"), strippedLines };
}

function packLinesSequentially(lines: readonly string[], maxChars: number): string {
  const nonEmpty = lines.map((l) => trimHorizontalEnd(l)).filter((l) => l.trim().length > 0);
  if (nonEmpty.length === 0) return "";
  const full = nonEmpty.join("\n");
  if (full.length <= maxChars) return full;

  const picked: string[] = [];
  let used = 0;
  for (const line of nonEmpty) {
    const sep = picked.length > 0 ? 1 : 0;
    const rem = maxChars - used - sep;
    if (rem <= 0) break;
    if (line.length <= rem) {
      picked.push(line);
      used += sep + line.length;
    } else if (picked.length === 0 || rem >= 28) {
      const cut = truncateAtWordBoundary(line, rem);
      if (cut.length > 0) {
        picked.push(cut);
        used += sep + cut.length;
      }
      break;
    } else {
      break;
    }
  }
  const out = picked.join("\n");
  return out.length <= maxChars ? out : truncateAtWordBoundary(out, maxChars);
}

/**
 * Produces a diagnostic-preserving, vendor-noise-free excerpt of a command or
 * test runner output.
 *
 * When `ok === false`, strips `node_modules/` and `node:internal/` stack frames
 * and prioritizes:
 *   1. Failing suite/test header (`FAIL ...`, `✕ ...`, `FAILED ...`, `--- FAIL: ...`)
 *   2. Primary error diagnostics (`Error ...`, `AssertionError ...`, `ERR_...`, `Expected/Received`)
 *   3. First application-code stack frame (`at ... (src/...:line)`)
 *
 * When `ok === true`, emits a concise 1-line pass summary (`<= Math.min(maxChars, 120)`).
 */
export function compactCommandExcerpt(
  output: string,
  ok: boolean,
  maxChars: number,
): string {
  if (!Number.isFinite(maxChars) || maxChars <= 0) return "";
  const cap = Math.floor(maxChars);
  const clean = sanitizeNeutralText(output);
  if (!clean) return "";

  const allLines = clean
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (allLines.length === 0) return "";

  if (ok) {
    const passCap = Math.min(cap, 120);
    // Prefer an explicit pass/summary line (often near the bottom of test runner output)
    const passMatches = allLines.filter(
      (l) => !VENDOR_STACK_FRAME_RE.test(l) && PASS_SUMMARY_RE.test(l),
    );
    if (passMatches.length > 0) {
      return truncateAtWordBoundary(passMatches[passMatches.length - 1]!, passCap);
    }
    const meaningful = allLines.filter((l) => !/^>\s+/.test(l) && !VENDOR_STACK_FRAME_RE.test(l));
    const chosen = meaningful[0] ?? allLines[0]!;
    return truncateAtWordBoundary(chosen, passCap);
  }

  // Failure path: drop noisy vendor/runtime stack frames (including Go func+file pairs) first
  const { drop: vendorDrop } = computeVendorDropMask(allLines);
  const nonVendorLines: string[] = [];
  for (let i = 0; i < allLines.length; i++) {
    if (vendorDrop[i] === 0) nonVendorLines.push(allLines[i]!);
  }
  const workingLines = nonVendorLines.length > 0 ? nonVendorLines : allLines;

  const headers: string[] = [];
  const runnerBanners: string[] = [];
  const diagnostics: string[] = [];
  const appFrames: Array<{ text: string; idx: number }> = [];
  const fallback: string[] = [];

  for (let lineIdx = 0; lineIdx < workingLines.length; lineIdx++) {
    const line = workingLines[lineIdx]!;
    const isRedundantSummary = REDUNDANT_CMD_SUMMARY_RE.test(line);
    if (!isRedundantSummary && RUNNER_FILE_BANNER_RE.test(line)) {
      runnerBanners.push(line);
      continue;
    }

    const isExplicitStackLine = /^\s*(?:at\s+\S|File\s+"[^"\n]+",\s+line\s+\d+)/.test(line);
    const isHeader = FAIL_HEADER_RE.test(line) && !isRedundantSummary;
    const hasCitedPathWithLine =
      !isRedundantSummary && /:\d+/.test(line) && extractAppFileReferences(line).length > 0;
    const isFrame =
      !isRedundantSummary &&
      (APP_STACK_FRAME_RE.test(line) || hasCitedPathWithLine || isBarePathFrameLine(line));
    const diagProbe = line
      .replace(LEADING_ARROW_RE, "")
      .replace(LEADING_TEST_FILE_PREFIX_RE, "");
    const isDiag =
      !isRedundantSummary && (ERROR_DIAG_RE.test(line) || ERROR_DIAG_RE.test(diagProbe));

    if (isExplicitStackLine && isFrame) {
      appFrames.push({ text: line, idx: lineIdx });
    } else if (isHeader) {
      // Check test/suite headers BEFORE diagnostics so test filenames like
      // `FAIL src/error-handler.test.ts` never displace real Error diagnostics.
      const cleanHeader = line.replace(GO_FAIL_TIMING_RE, "$1");
      headers.push(cleanHeader);
      if (isFrame && /\.\w+:\d+/.test(line)) {
        appFrames.push({ text: line, idx: lineIdx });
      }
    } else if (isDiag) {
      diagnostics.push(line.replace(LEADING_ARROW_RE, ""));
    } else if (isFrame) {
      appFrames.push({ text: line, idx: lineIdx });
    } else if (!isRedundantSummary) {
      fallback.push(line);
    }
  }

  // Strictly prefer a non-test application source frame (e.g. worker.go:118, jwt.ts:142)
  // over test harness frames (*_test.go, *.test.ts, *.spec.ts, test_*.py)
  const nonTestFrameEntry = appFrames.find((f) => !TEST_FILE_FRAME_RE.test(f.text));
  const primaryFrameEntry = nonTestFrameEntry ?? appFrames[0];
  let primaryFrame: string | undefined;
  if (primaryFrameEntry) {
    const rawText = primaryFrameEntry.text;
    const isBarePathFrame = !/^\s*(?:at\s+\S|File\s+"[^"\n]+",\s+line\s+\d+)/.test(rawText);
    if (isBarePathFrame) {
      const cleanPathLine = normalizeFramePathLine(rawText);
      const prevLine = primaryFrameEntry.idx > 0 ? workingLines[primaryFrameEntry.idx - 1] : undefined;
      const shortFunc =
        prevLine &&
        !VENDOR_STACK_FRAME_RE.test(prevLine) &&
        !FAIL_HEADER_RE.test(prevLine) &&
        !ERROR_DIAG_RE.test(prevLine) &&
        !/\.\w+:\d+/.test(prevLine)
          ? extractShortGoFuncName(prevLine)
          : null;
      primaryFrame = shortFunc ? `at ${shortFunc} (${cleanPathLine})` : cleanPathLine;
    } else {
      primaryFrame = stripTrailingHexOffset(rawText);
    }
  }
  const hasNonTestFrame = Boolean(nonTestFrameEntry);

  const primaryHeader = headers[0];
  let primaryDiag = diagnostics[0];
  if (primaryDiag && hasNonTestFrame && LEADING_TEST_FILE_PREFIX_RE.test(primaryDiag)) {
    const strippedDiag = primaryDiag.replace(LEADING_TEST_FILE_PREFIX_RE, "").trim();
    if (strippedDiag.length > 0) {
      primaryDiag = strippedDiag;
    }
  }

  // If no structured failure signals were found, fall back cleanly to non-summary lines
  if (!primaryHeader && !primaryDiag && !primaryFrame) {
    const pool =
      fallback.length > 0 ? fallback : runnerBanners.length > 0 ? runnerBanners : workingLines;
    return packLinesSequentially(pool, cap);
  }

  // Order parts so Error diagnostic + non-test implementation source are NEVER obscured
  // behind a `*.test.ts` / `*_test.go` path; keep named non-file headers (e.g. `--- FAIL: TestFoo`)
  // at the front and place test-file headers after diagnostic + app frame when space allows.
  const headerMentionsTestFile = Boolean(primaryHeader && TEST_FILE_FRAME_RE.test(primaryHeader));
  const leadHeader = primaryHeader && !headerMentionsTestFile ? primaryHeader : undefined;
  const trailingHeader =
    primaryHeader && headerMentionsTestFile && primaryDiag ? primaryHeader : undefined;
  const fallbackOnlyHeader =
    primaryHeader && headerMentionsTestFile && !primaryDiag ? primaryHeader : undefined;

  const essential: string[] = [];
  const pushUnique = (list: string[], value: string | undefined) => {
    if (value && !list.includes(value)) list.push(value);
  };

  pushUnique(essential, leadHeader ?? fallbackOnlyHeader);
  pushUnique(essential, primaryDiag);
  pushUnique(essential, primaryFrame);
  pushUnique(essential, trailingHeader);

  const joinParts = (parts: readonly string[]) => parts.join("\n");

  if (joinParts(essential).length <= cap) {
    // Everything essential fits! Greedily include secondary diagnostics (e.g. Expected / Received)
    const chosen: string[] = [];
    pushUnique(chosen, leadHeader ?? fallbackOnlyHeader);
    pushUnique(chosen, primaryDiag);

    const tailItems: string[] = [];
    pushUnique(tailItems, primaryFrame);
    pushUnique(tailItems, trailingHeader);
    const tailReserve =
      tailItems.filter((t) => !chosen.includes(t)).reduce((acc, t) => acc + t.length + 1, 0);
    let currentLen = joinParts(chosen).length;

    for (let i = 1; i < diagnostics.length && i < 4; i++) {
      let extra = diagnostics[i]!;
      if (hasNonTestFrame && LEADING_TEST_FILE_PREFIX_RE.test(extra)) {
        const cleaned = extra.replace(LEADING_TEST_FILE_PREFIX_RE, "").trim();
        if (cleaned) extra = cleaned;
      }
      if (chosen.includes(extra) || tailItems.includes(extra)) continue;
      const nextLen = currentLen + (chosen.length > 0 ? 1 : 0) + extra.length;
      if (nextLen + tailReserve <= cap) {
        chosen.push(extra);
        currentLen = nextLen;
      }
    }

    for (const t of tailItems) pushUnique(chosen, t);
    return joinParts(chosen);
  }

  // Tight budget: protect primaryDiag and primaryFrame first; shrink or drop header if needed
  const coreWithoutHeader: string[] = [];
  pushUnique(coreWithoutHeader, primaryDiag);
  pushUnique(coreWithoutHeader, primaryFrame);

  if (primaryHeader && coreWithoutHeader.length > 0) {
    const coreLen = joinParts(coreWithoutHeader).length;
    const remForHeader = cap - coreLen - 1;
    if (remForHeader >= 28) {
      const shortHeader = truncateAtWordBoundary(primaryHeader, remForHeader);
      return headerMentionsTestFile
        ? joinParts([...coreWithoutHeader, shortHeader])
        : joinParts([shortHeader, ...coreWithoutHeader]);
    }
    if (coreLen <= cap) {
      return joinParts(coreWithoutHeader);
    }
  }

  // Even coreWithoutHeader exceeds cap: split cleanly between diag and frame at word boundaries
  if (primaryDiag && primaryFrame && primaryFrame !== primaryDiag) {
    const frameBudget = Math.min(primaryFrame.length, Math.max(36, Math.floor(cap * 0.4)));
    const diagBudget = cap - frameBudget - 1;
    if (diagBudget >= 24) {
      return joinParts([
        truncateAtWordBoundary(primaryDiag, diagBudget),
        truncateAtWordBoundary(primaryFrame, frameBudget),
      ]);
    }
  }

  const single = primaryDiag ?? primaryFrame ?? primaryHeader ?? workingLines[0]!;
  return truncateAtWordBoundary(single, cap);
}

// ---------------------------------------------------------------------------
// Zone 1 Historical Interactive Directive Sanitizer (strictly O(N), zero ReDoS)
// ---------------------------------------------------------------------------

const SWITCH_TARGET_LABEL: Record<string, string> = {
  任务: "Task",
  task: "Task",
  项目: "Project",
  project: "Project",
  模式: "Mode",
  mode: "Mode",
  工作流: "Workflow",
  workflow: "Workflow",
  阶段: "Stage",
  stage: "Stage",
  phase: "Phase",
  场景: "Context",
  主题: "Context",
  context: "Context",
  workspace: "Workspace",
};

const EN_SWITCH_STOP_NAMES = new Set([
  "only",
  "and",
  "or",
  "with",
  "that",
  "which",
  "for",
  "the",
  "a",
  "an",
  "is",
  "are",
  "to",
  "in",
  "on",
  "of",
  "mode",
  "based",
  "runner",
  "queue",
  "list",
  "scheduler",
  "selection",
  "handler",
  "manager",
  "worker",
  "reply",
  "respond",
  "please",
  "all",
  "must",
  "never",
  "always",
]);

const EXACT_ACK_TOKEN_RE =
  /^(?:收到(?:啦|了)?|已收到|明白(?:了)?|已明白|了解(?:了)?|已了解|知道了|知悉|已知悉|确认(?:收到)?|已确认|好的|已记住|记住了|已记录|已更新|已纠正|已切换|已进入|切换完成|切换成功|ok|okay|ack|acknowledge(?:d)?|received|understood|got[ \t]+it|noted|confirmed|roger|copy(?:[ \t]+that)?|switched)$/i;

const QUOTED_ACK_PHRASE_START_RE =
  /^(?:(?:收到|已收到|明白|明白了|了解|了解了|确认|已确认|好的|已记住|已切换|切换完成|已进入)(?:[，,。.!！\s：:]|$)|(?:ok|okay|ack|received|understood|got[ \t]+it|acknowledged|noted|confirmed|roger|copy(?:[ \t]+that)?)(?:[.,!?\s:;-]|$)|(?:switching|switched)[ \t]+to[ \t]+(?:task|project|mode|context|workspace|workflow)\b)/i;

const CHOICE_CONNECTOR_RE = /(?:(?:^|\s)(?:or|and\/or)(?:\s|$)|[\/|]|(?:或|或者|还是))/i;

const THIRD_PARTY_SUBJECT_RE =
  /^(?:(?:the[ \t]+)?(?:api|endpoint|server|service|function|method|handler|client|user|system|health[ \t]*check|route|webhook|worker|test|script)\b|(?:接口|服务端|服务器|系统|函数|方法|用户|客户端|健康检查|路由))/i;

const EN_NON_ACK_CONDITION_RE = /^(?:if|when|whenever|unless|otherwise|else)\b/i;
const EN_UNDERSTAND_CONDITION_RE =
  /^(?:if|when)[ \t]+(?:you[ \t]+)?(?:understand|understood|got[ \t]+it|are[ \t]+clear)\b/i;

const ZH_NON_ACK_CONDITION_RE = /^(?:如果|若|当|一旦|只要|否则)/;
const ZH_UNDERSTAND_CONDITION_RE = /^(?:如果|若)(?:你)?(?:已经)?(?:明白|理解|清楚|收到|了解)/;

const ZH_PURE_ACK_PHRASE_RE =
  /^(?:本轮|这一轮|当前轮|此轮|现在|此刻|先|暂时)?(?:请你|请)?(?:仅|只|只需|只需要)?(?:确认收到|确认明白|确认了解|收到即可|明白即可|了解即可|确认即可|记住即可|记下即可|先记住即可|先记下即可)(?:即可|就行|就可以了|就好)?$/;

const ZH_EXPLICIT_TURN_REPLY_RE =
  /^(?:本轮|这一轮|此轮)(?:请你|请)?(?:仅|只|只需|只需要)(?:回复|回答|回应|输出|说)\S/;

const ZH_COLLOQUIAL_ACK_RE =
  /^(?:仅|只|只需)?回(?:收到|明白|了解|确认|好的|ok|ack)(?:即可|就行)?$/i;

const ZH_ONLY_REPLY_RE =
  /^(?:仅|只|只需|只需要|只要|仅仅|只能)(?:需|需要)?(?:回复|回答|回应|输出|返回|说|写|是)[:：\s]*(.+?)(?:即可|就行|就可以了|就好|便好|(?:以|来|表示)?确认)?$/;

const ZH_DIRECT_REPLY_RE =
  /^(?:回复|回答|回应)[:：\s]*(.+?)(?:即可|就行|就可以了|就好|便好|(?:以|来|表示)?确认)?$/;

const EN_EXPLICIT_TURN_REPLY_RE =
  /^(?:for|in)[ \t]+this[ \t]+turn(?:[ \t]+only)?[,\s]+(?:please[ \t]+)?(?:(?:only|just)[ \t]+)?(?:reply|respond|say|answer)\b/i;

const EN_ACK_BARE_RE =
  /^(?:(?:only|just|simply)[ \t]+)?(?:acknowledge(?:[ \t]+(?:receipt|this|understanding|that[ \t]+you[ \t]+understand))?|confirm[ \t]+(?:receipt|understanding|that[ \t]+you[ \t]+understand))(?:[ \t]+(?:only|for[ \t]+now))?$/i;

const EN_ACK_WITH_TARGET_RE =
  /^(?:(?:only|just|simply)[ \t]+)?(?:acknowledge|confirm)(?:[ \t]+(?:receipt|this|understanding))?[ \t]+(?:with|by[ \t]+(?:replying|responding|saying))[ \t]*:?[ \t]*(.+?)(?:[ \t]+(?:only|for[ \t]+now))?$/i;

const EN_ONLY_BEFORE_VERB_RE =
  /^(?:only|just|simply)[ \t]+(?:reply|respond|answer|say|output|be)(?:[ \t]+with)?[ \t]*:?[ \t]*(.+?)(?:[ \t]+(?:only|to[ \t]+confirm|for[ \t]+now|please))?$/i;

const EN_ONLY_AFTER_VERB_RE =
  /^(?:reply|respond|answer|say|be)[ \t]+(?:only|just)(?:[ \t]+with)?[ \t]*:?[ \t]*(.+?)(?:[ \t]+(?:to[ \t]+confirm|for[ \t]+now|please))?$/i;

const EN_DIRECT_REPLY_RE =
  /^(?:reply|respond|answer)(?:[ \t]+with)?[ \t]*:?[ \t]*(.+?)(?:[ \t]+(?:only|to[ \t]+confirm|for[ \t]+now|please))?$/i;

const ZH_COMPANION_UNDERSTAND_RE =
  /^(?:如果|若)?(?:你)?(?:已经)?(?:明白|理解|清楚|了解|收到)(?:了)?(?:以上|上述|这些)?(?:内容|信息|规则|约束|要求|设定)?(?:的话)?$/;

const ZH_COMPANION_SUPPRESS_RE =
  /^(?:本轮|这一轮|当前轮|现在|此刻|先|暂时|暂)?(?:请你|请)?(?:无需|不用|不要|不必|不需要|切勿|勿)(?:做任何|进行任何|给出任何|输出任何|回复任何|添加任何|说任何|回复|输出|说|添加)?(?:额外|其他|其它|多余|别的)?(?:解释|说明|展开|废话|回答|回复|输出|内容|文字|话|执行|开始执行|操作|处理|动作)(?:任何(?:内容|操作|任务|问题)|其他(?:内容|话|文字)|多余(?:内容|说明))?$/;

const ZH_COMPANION_SHORT_RE =
  /^(?:(?:其他|其它|别的)(?:什么都)?(?:不用|不要|无需)(?:说|回复|回答|输出)|(?:先|暂时|暂)不(?:执行|开始执行|操作|回答问题|回答|回复|展开|解释)|无(?:需|须)(?:额外|其他|多余)?(?:解释|说明|回复|回答|其他内容)|(?:请你|请)?(?:先)?(?:记住|记下)(?:以上|上述|这些|此|该)(?:内容|信息|规则|约束|要求|设定|更新|纠正)?(?:即可|就行)?|(?:谢谢|多谢|感谢)(?:配合)?)$/;

const EN_COMPANION_UNDERSTAND_RE =
  /^(?:if[ \t]+(?:you[ \t]+)?(?:understand|understood|got[ \t]+it|are[ \t]+clear)(?:[ \t]+(?:this|these|the[ \t]+above|the[ \t]+rules))?|once[ \t]+(?:you[ \t]+)?understood)$/i;

const EN_COMPANION_SUPPRESS_RE =
  /^(?:(?:for[ \t]+now|first|please)[ \t]+)?(?:do[ \t]+not|don't|no[ \t]+need[ \t]+to)[ \t]+(?:explain|elaborate|execute|act|run|answer|respond|reply|output|say|add)(?:[ \t]+(?:yet|now|anything(?:[ \t]+else)?|any[ \t]+(?:extra|other|additional)[ \t]+(?:text|words|content|explanation)|further|more))?$/i;

const EN_COMPANION_NO_EXTRA_RE =
  /^(?:(?:no|without)[ \t]+(?:any[ \t]+)?(?:extra[ \t]+|further[ \t]+|additional[ \t]+)?(?:explanation|explanations|commentary|elaboration|other[ \t]+(?:text|words|output|content))(?:[ \t]+needed)?|nothing[ \t]+else|thanks(?:[ \t]+a[ \t]+lot)?|thank[ \t]+you|(?:(?:please|just)[ \t]+)?(?:note|remember|keep)[ \t]+(?:this|these|the[ \t]+above)(?:[ \t]+(?:in[ \t]+mind|for[ \t]+now))?)$/i;

const ABBREVIATIONS_RE = /(?:^|[\s(])(?:e\.g|i\.e|etc|vs|mr|mrs|ms|dr|prof|sr|jr|no|fig|inc|ltd)$/i;

function isAsciiLetterCode(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isAsciiWordCode(code: number): boolean {
  return isAsciiLetterCode(code) || (code >= 48 && code <= 57) || code === 95;
}

function isDigitCode(code: number): boolean {
  return code >= 48 && code <= 57;
}

function isCjkCode(code: number): boolean {
  return code >= 0x4e00 && code <= 0x9fff;
}

/**
 * Strictly O(N) balanced quote/parenthesis mask using a difference array so
 * sentence & clause splitting never cuts inside quoted strings or parens.
 */
function computeProtectedMask(line: string): Uint8Array {
  const n = line.length;
  const mask = new Uint8Array(n);
  if (n === 0) return mask;

  const diff = new Int32Array(n + 1);
  const parenStack: number[] = [];
  const fullParenStack: number[] = [];
  const zhQuoteStack: number[] = [];
  const cornerStack: number[] = [];
  const doubleCornerStack: number[] = [];

  let openDouble = -1;
  let openSingle = -1;
  let openBacktick = -1;

  const markRange = (start: number, end: number) => {
    diff[start]! += 1;
    diff[end + 1]! -= 1;
  };

  for (let i = 0; i < n; i++) {
    const ch = line[i]!;
    if (ch === "\\" && i + 1 < n) {
      i++;
      continue;
    }
    if (ch === '"') {
      if (openDouble === -1) {
        openDouble = i;
      } else {
        markRange(openDouble, i);
        openDouble = -1;
      }
      continue;
    }
    if (ch === "'") {
      const prevIsLetter = i > 0 && isAsciiLetterCode(line.charCodeAt(i - 1));
      const nextIsLetter = i + 1 < n && isAsciiLetterCode(line.charCodeAt(i + 1));
      if (prevIsLetter && nextIsLetter) continue;
      if (openSingle === -1) {
        if (i === 0 || !isAsciiWordCode(line.charCodeAt(i - 1))) {
          openSingle = i;
        }
      } else {
        markRange(openSingle, i);
        openSingle = -1;
      }
      continue;
    }
    if (ch === "`") {
      if (openBacktick === -1) {
        openBacktick = i;
      } else {
        markRange(openBacktick, i);
        openBacktick = -1;
      }
      continue;
    }
    if (ch === "(") {
      parenStack.push(i);
    } else if (ch === ")" && parenStack.length > 0) {
      markRange(parenStack.pop()!, i);
    } else if (ch === "（") {
      fullParenStack.push(i);
    } else if (ch === "）" && fullParenStack.length > 0) {
      markRange(fullParenStack.pop()!, i);
    } else if (ch === "“") {
      zhQuoteStack.push(i);
    } else if (ch === "”" && zhQuoteStack.length > 0) {
      markRange(zhQuoteStack.pop()!, i);
    } else if (ch === "「") {
      cornerStack.push(i);
    } else if (ch === "」" && cornerStack.length > 0) {
      markRange(cornerStack.pop()!, i);
    } else if (ch === "『") {
      doubleCornerStack.push(i);
    } else if (ch === "』" && doubleCornerStack.length > 0) {
      markRange(doubleCornerStack.pop()!, i);
    }
  }

  let acc = 0;
  for (let i = 0; i < n; i++) {
    acc += diff[i]!;
    if (acc > 0) mask[i] = 1;
  }
  return mask;
}

function stripSingleQuoteWrapper(raw: string): { inner: string; quoted: boolean } {
  const s = raw.trim();
  if (s.length < 2) return { inner: s, quoted: false };
  const pairs: ReadonlyArray<readonly [string, string]> = [
    ['"', '"'],
    ["'", "'"],
    ["`", "`"],
    ["“", "”"],
    ["「", "」"],
    ["『", "』"],
    ["【", "】"],
  ];
  for (const [open, close] of pairs) {
    if (s.startsWith(open) && s.endsWith(close)) {
      const inner = s.slice(open.length, s.length - close.length);
      if (!inner.includes(close)) {
        return { inner: inner.trim(), quoted: true };
      }
    }
  }
  return { inner: s, quoted: false };
}

function trimEdgeClausePunct(raw: string): string {
  return raw
    .trim()
    .replace(/^[。！？；，,.!?;:\s]+/, "")
    .replace(/[。！？；，,.!?;:\s]+$/, "")
    .trim();
}

function isAckTargetText(raw: string): boolean {
  const cleaned = raw.trim().replace(/[。！？；，,.!?;:\s]+$/, "").trim();
  if (!cleaned) return false;
  const { inner, quoted } = stripSingleQuoteWrapper(cleaned);
  const norm = inner.replace(/[。！？.!?]+$/, "").trim();
  if (!norm || norm.length > 80) return false;

  if (CHOICE_CONNECTOR_RE.test(norm)) {
    return false;
  }
  if (EXACT_ACK_TOKEN_RE.test(norm)) {
    return true;
  }
  if (quoted && QUOTED_ACK_PHRASE_START_RE.test(norm)) {
    return true;
  }
  return false;
}

function isTurnLocalAckClause(clause: string): boolean {
  const s = trimEdgeClausePunct(clause);
  if (!s || s.length > 160) return false;

  // Guard against third-party system specs and business conditional rules
  if (THIRD_PARTY_SUBJECT_RE.test(s)) return false;
  if (EN_NON_ACK_CONDITION_RE.test(s) && !EN_UNDERSTAND_CONDITION_RE.test(s)) return false;
  if (ZH_NON_ACK_CONDITION_RE.test(s) && !ZH_UNDERSTAND_CONDITION_RE.test(s)) return false;

  if (ZH_PURE_ACK_PHRASE_RE.test(s)) return true;
  if (ZH_EXPLICIT_TURN_REPLY_RE.test(s)) return true;
  if (EN_EXPLICIT_TURN_REPLY_RE.test(s)) return true;

  // Chinese ack clause path
  let zh = s;
  zh = zh.replace(
    /^(?:(?:如果|若)(?:你)?(?:已经)?(?:确认)?(?:明白|理解|清楚|收到|了解)(?:了|后|的话)?|(?:确认)?(?:明白|理解|清楚|收到|了解)(?:了|后)|(?:记住|记下)(?:以上|上述|这些)?(?:内容|信息|规则|约束|要求|设定)?(?:后|即可)?)[，,\s]*/,
    "",
  );
  zh = zh.replace(/^(?:本轮|这一轮|当前轮|此轮|现在|此刻|目前|先|暂时)[，,\s]*/, "");
  zh = zh.replace(/^(?:请你|请|你)[，,\s]*/, "");
  zh = zh.replace(/^(?:只需在回复中|仅在回复中|在回复中|回复时|你的回复|回复内容)[，,\s]*/, "");
  zh = zh.trim();

  if (zh) {
    if (ZH_PURE_ACK_PHRASE_RE.test(zh)) return true;
    if (ZH_COLLOQUIAL_ACK_RE.test(zh)) return true;
    const mOnly = ZH_ONLY_REPLY_RE.exec(zh);
    if (mOnly && isAckTargetText(mOnly[1]!)) return true;
    const mDirect = ZH_DIRECT_REPLY_RE.exec(zh);
    if (mDirect && isAckTargetText(mDirect[1]!)) return true;
  }

  // English ack clause path
  let en = s;
  en = en.replace(
    /^(?:(?:if|when)[ \t]+(?:you[ \t]+)?(?:understand|understood|got[ \t]+it|are[ \t]+clear)|once[ \t]+(?:you[ \t]+)?understood)[,\s]+/i,
    "",
  );
  en = en.replace(
    /^(?:(?:for|in)[ \t]+this[ \t]+turn(?:[ \t]+only)?|this[ \t]+turn(?:[ \t]+only)?|for[ \t]+now|now|first)[,\s]+/i,
    "",
  );
  en = en.replace(/^please[ \t]+/i, "");
  en = en.replace(/^your[ \t]+(?:reply|response|answer)[ \t]+(?:must|should|can|shall)[ \t]+/i, "");
  en = en.trim();

  if (en) {
    if (EN_ACK_BARE_RE.test(en)) return true;
    const mAckWith = EN_ACK_WITH_TARGET_RE.exec(en);
    if (mAckWith && isAckTargetText(mAckWith[1]!)) return true;
    const mBefore = EN_ONLY_BEFORE_VERB_RE.exec(en);
    if (mBefore && isAckTargetText(mBefore[1]!)) return true;
    const mAfter = EN_ONLY_AFTER_VERB_RE.exec(en);
    if (mAfter && isAckTargetText(mAfter[1]!)) return true;
    const mDirect = EN_DIRECT_REPLY_RE.exec(en);
    if (mDirect && isAckTargetText(mDirect[1]!)) return true;
  }

  return false;
}

function isAckCompanionClause(clause: string): boolean {
  const s = trimEdgeClausePunct(clause);
  if (!s || s.length > 100) return false;
  if (THIRD_PARTY_SUBJECT_RE.test(s)) return false;
  return (
    ZH_COMPANION_UNDERSTAND_RE.test(s) ||
    ZH_COMPANION_SUPPRESS_RE.test(s) ||
    ZH_COMPANION_SHORT_RE.test(s) ||
    EN_COMPANION_UNDERSTAND_RE.test(s) ||
    EN_COMPANION_SUPPRESS_RE.test(s) ||
    EN_COMPANION_NO_EXTRA_RE.test(s)
  );
}

interface SwitchRewriteResult {
  labelHeader: string;
  remainder: string;
}

const ZH_SWITCH_LEAD_RE =
  /^(?:(?:从现在起|从现在开始|现在起|现在开始|接下来|下面|目前|现在)[，,\s]*)?(?:我们)?(?:请你|请)?(?:现在|立即|立刻|马上|先)?(?:切换到|切换至|切换回|切到|切至|转到|转为|进入|开启新|开始新)(?:新|当前)?(任务|项目|模式|场景|阶段|主题|工作流)[:：\s]*/;

const ZH_SWITCH_INVERTED_RE =
  /^(?:(?:从现在起|从现在开始|现在起|现在开始|接下来|下面|目前|现在)[，,\s]*)?(?:我们)?(?:请你|请)?(?:现在|立即|立刻|马上|先)?(?:切换到|切换至|切换回|切到|切至|转到|转为|进入)[ \t]*(?:[「『“"'【\[]([^」』”"'】\]\r\n]{1,48})[」』”"'】\]]|([A-Za-z0-9][A-Za-z0-9_./-]{0,40}))[ \t]*(任务|项目|模式)/;

const EN_SWITCH_STRONG_RE =
  /^(?:(?:now|next)[,\s]+)?(?:please[ \t]+|let'?s[ \t]+)?(?:switch(?:ing)?[ \t]+(?:back[ \t]+)?to|transition(?:ing)?[ \t]+to|move[ \t]+to|change[ \t]+to)[ \t]+(?:(?:a|the)[ \t]+)?(?:new[ \t]+)?(task|project|mode|context|workspace|workflow|stage|phase)[: \t]+/i;

const EN_SWITCH_ENTER_RE =
  /^(?:(?:now|next)[,\s]+)?(?:please[ \t]+|let'?s[ \t]+)?enter(?:ing)?[ \t]+(?:(?:a|the)[ \t]+)?(?:new[ \t]+)?(task|project|mode|context|workspace|workflow|stage|phase)[: \t]+/i;

function extractSwitchName(
  afterTarget: string,
  requireProperOrQuotedAscii: boolean,
): { name: string; consumed: number } | null {
  if (!afterTarget) return null;

  // 1. Explicitly quoted / bracketed name
  const quotedMatch = /^[「『“"'【\[]([^」』”"'】\]\r\n]{1,48})[」』”"'】\]]/.exec(afterTarget);
  if (quotedMatch) {
    const name = quotedMatch[1]!.trim();
    if (name.length > 0) {
      return { name, consumed: quotedMatch[0]!.length };
    }
  }

  // 2. ASCII identifier (optionally followed by a short uppercase/numeric suffix like `Atlas 2` or `Phase A`)
  const asciiMatch =
    /^([A-Za-z0-9](?:[A-Za-z0-9_./-]{0,39}[A-Za-z0-9])?)(?:([ \t]+)([A-Z0-9](?:[A-Za-z0-9_./-]{0,19}[A-Za-z0-9])?))?/.exec(
      afterTarget,
    );
  if (asciiMatch) {
    const first = asciiMatch[1]!;
    const firstLower = first.toLowerCase();
    if (EN_SWITCH_STOP_NAMES.has(firstLower)) return null;
    if (requireProperOrQuotedAscii) {
      const looksProper =
        (first.charCodeAt(0) >= 65 && first.charCodeAt(0) <= 90) ||
        /[0-9_-]/.test(first);
      if (!looksProper) return null;
    }
    let name = first;
    let consumed = first.length;
    const second = asciiMatch[3];
    if (second && !EN_SWITCH_STOP_NAMES.has(second.toLowerCase())) {
      // Only attach a second token when it looks like a code/version suffix (e.g. `2`, `V2`, `A`, `Alpha`)
      // and is not followed immediately by lowercase prose words like `All responses...`
      const afterSecondIdx = first.length + (asciiMatch[2]?.length ?? 0) + second.length;
      const nextSlice = afterTarget.slice(afterSecondIdx);
      const looksLikeNewSentenceStart = /^[ \t]+[a-z]/.test(nextSlice);
      if (!looksLikeNewSentenceStart && (/^[0-9]/.test(second) || second.length <= 2)) {
        name = `${first} ${second}`;
        consumed = afterSecondIdx;
      }
    }
    return { name, consumed };
  }

  // 3. Short CJK name ending before punctuation / whitespace / end
  if (!requireProperOrQuotedAscii) {
    const cjkMatch =
      /^([\u4e00-\u9fff][^\s，,。.;；:：!！?？（）()「」『』“”"'…]{0,15})(?=[：:，,。.;；!！?？\s…（(]|$)/.exec(
        afterTarget,
      );
    if (cjkMatch) {
      const name = cjkMatch[1]!.trim();
      if (name.length > 0) {
        return { name, consumed: cjkMatch[0]!.length };
      }
    }
  }

  return null;
}

function cleanSwitchRemainder(rawRest: string, isChinese: boolean): string {
  let rest = rawRest.trim();
  if (!rest) return "";
  if (isChinese) {
    // Strip optional trailing type echo / temporal particle right after task name:
    // e.g. `进入任务 Atlas 模式：...` or `切换到任务 Atlas 后，...`
    rest = rest.replace(/^(?:模式|阶段|任务|项目)(?=[\s:：，,。.;；—–\-…（）()]|$)/, "").trim();
    rest = rest.replace(/^(?:之后|后)(?=[\s:：，,。.;；—–\-…]|$)/, "").trim();
  } else {
    rest = rest.replace(/^(?:mode|task|project)(?=[\s:,.;—–\-]|$)/i, "").trim();
  }
  // Preserve leading parenthetical detail (e.g. `（代号 Alpha）`) intact; strip bare separators
  rest = rest.replace(/^[\s:：—–\-…,.，、]+/, "").trim();
  if (isChinese) {
    rest = rest.replace(/^(?:并且|并|然后)(?=\S)/, "").trim();
  } else {
    rest = rest.replace(/^(?:and|then)[ \t]+/i, "").trim();
  }
  return rest;
}

function tryExtractImperativeTaskSwitch(clause: string): SwitchRewriteResult | null {
  const s = clause.trim();
  if (!s) return null;

  // 1. Chinese standard order: `切换到任务 Atlas...`
  const zhLead = ZH_SWITCH_LEAD_RE.exec(s);
  if (zhLead) {
    const targetWord = zhLead[1]!;
    const afterTarget = s.slice(zhLead[0]!.length);
    const extracted = extractSwitchName(afterTarget, false);
    if (extracted) {
      const label = SWITCH_TARGET_LABEL[targetWord] ?? "Task";
      const rest = cleanSwitchRemainder(afterTarget.slice(extracted.consumed), true);
      return { labelHeader: `${label}: ${extracted.name}`, remainder: rest };
    }
  }

  // 2. Chinese inverted order: `切换到 Atlas 任务...`
  const zhInv = ZH_SWITCH_INVERTED_RE.exec(s);
  if (zhInv) {
    const name = (zhInv[1] ?? zhInv[2] ?? "").trim();
    const targetWord = zhInv[3]!;
    if (name) {
      const label = SWITCH_TARGET_LABEL[targetWord] ?? "Task";
      const rest = cleanSwitchRemainder(s.slice(zhInv[0]!.length), true);
      return { labelHeader: `${label}: ${name}`, remainder: rest };
    }
  }

  // 3. English strong switch verbs: `Switch to task Atlas...`
  const enStrong = EN_SWITCH_STRONG_RE.exec(s);
  if (enStrong) {
    const targetWord = enStrong[1]!.toLowerCase();
    const afterTarget = s.slice(enStrong[0]!.length);
    const extracted = extractSwitchName(afterTarget, false);
    if (extracted) {
      const label = SWITCH_TARGET_LABEL[targetWord] ?? "Task";
      const rest = cleanSwitchRemainder(afterTarget.slice(extracted.consumed), false);
      return { labelHeader: `${label}: ${extracted.name}`, remainder: rest };
    }
  }

  // 4. English `enter task/mode <ProperOrQuotedName>`
  const enEnter = EN_SWITCH_ENTER_RE.exec(s);
  if (enEnter) {
    const targetWord = enEnter[1]!.toLowerCase();
    const afterTarget = s.slice(enEnter[0]!.length);
    const extracted = extractSwitchName(afterTarget, true);
    if (extracted) {
      const label = SWITCH_TARGET_LABEL[targetWord] ?? "Task";
      const rest = cleanSwitchRemainder(afterTarget.slice(extracted.consumed), false);
      return { labelHeader: `${label}: ${extracted.name}`, remainder: rest };
    }
  }

  return null;
}

interface SplitPart {
  text: string;
  sep: string;
  trailingSpace: string;
}

function splitSentencesProtected(line: string): SplitPart[] {
  const mask = computeProtectedMask(line);
  const n = line.length;
  const parts: SplitPart[] = [];
  let start = 0;

  for (let i = 0; i < n; i++) {
    if (mask[i] === 1) continue;
    const ch = line[i]!;
    let sepLen = 0;

    if (ch === "。" || ch === "！" || ch === "？" || ch === "；" || ch === ";") {
      sepLen = 1;
    } else if (ch === "…") {
      let j = i;
      while (j < n && line[j] === "…") j++;
      sepLen = j - i;
    } else if (ch === "." && i + 2 < n && line[i + 1] === "." && line[i + 2] === ".") {
      let j = i;
      while (j < n && line[j] === ".") j++;
      sepLen = j - i;
    } else if (ch === "!" || ch === "?") {
      const next = i + 1 < n ? line[i + 1]! : "";
      if (!next || /\s/.test(next) || isCjkCode(next.charCodeAt(0))) {
        sepLen = 1;
      }
    } else if (ch === ".") {
      const prev = i > 0 ? line[i - 1]! : "";
      const next = i + 1 < n ? line[i + 1]! : "";
      const isBoundaryAfter = !next || /\s/.test(next) || isCjkCode(next.charCodeAt(0));
      if (isBoundaryAfter && prev !== ".") {
        const beforeText = line.slice(start, i);
        const isNumberedListPrefix = /^\s*\d+$/.test(beforeText);
        const isAbbrev = ABBREVIATIONS_RE.test(beforeText);
        if (!isNumberedListPrefix && !isAbbrev) {
          sepLen = 1;
        }
      }
    }

    if (sepLen > 0) {
      const text = line.slice(start, i);
      const sep = line.slice(i, i + sepLen);
      let wsEnd = i + sepLen;
      while (wsEnd < n && (line[wsEnd] === " " || line[wsEnd] === "\t")) wsEnd++;
      const trailingSpace = line.slice(i + sepLen, wsEnd);
      parts.push({ text, sep, trailingSpace });
      start = wsEnd;
      i = wsEnd - 1;
    }
  }

  if (start < n) {
    parts.push({ text: line.slice(start), sep: "", trailingSpace: "" });
  }
  return parts;
}

function splitClausesProtected(sentenceText: string): SplitPart[] {
  const mask = computeProtectedMask(sentenceText);
  const n = sentenceText.length;
  const parts: SplitPart[] = [];
  let start = 0;

  for (let i = 0; i < n; i++) {
    if (mask[i] === 1) continue;
    const ch = sentenceText[i]!;
    let isCommaSep = false;
    if (ch === "，" || ch === "、") {
      isCommaSep = true;
    } else if (ch === ",") {
      const prevIsDigit = i > 0 && isDigitCode(sentenceText.charCodeAt(i - 1));
      const nextIsDigit = i + 1 < n && isDigitCode(sentenceText.charCodeAt(i + 1));
      if (!(prevIsDigit && nextIsDigit)) {
        isCommaSep = true;
      }
    }
    if (isCommaSep) {
      const text = sentenceText.slice(start, i);
      let wsEnd = i + 1;
      while (wsEnd < n && (sentenceText[wsEnd] === " " || sentenceText[wsEnd] === "\t")) wsEnd++;
      const trailingSpace = sentenceText.slice(i + 1, wsEnd);
      parts.push({ text, sep: ch, trailingSpace });
      start = wsEnd;
      i = wsEnd - 1;
    }
  }

  if (start < n) {
    parts.push({ text: sentenceText.slice(start), sep: "", trailingSpace: "" });
  }
  return parts;
}

const EXPLICIT_TRAILING_ACK_MARKER_RE =
  /(?:^(?:仅|只|只需|只需要|请|本轮|这一轮|此轮|确认收到)|(?:即可|就行)$|^(?:only|just|simply|please|acknowledge|for[ \t]+this[ \t]+turn)\b|^(?:reply|respond|answer|say)[ \t]+(?:only|just)\b|\b(?:only|to[ \t]+confirm)$)/i;

function stripTrailingInlineAck(clauseText: string): { text: string; changed: boolean } {
  const trimmed = trimHorizontalEnd(clauseText);
  if (!trimmed) return { text: clauseText, changed: false };

  // Never strip inside third-party specs or conditional rules
  const lead = trimmed.trimStart();
  if (
    THIRD_PARTY_SUBJECT_RE.test(lead) ||
    (EN_NON_ACK_CONDITION_RE.test(lead) && !EN_UNDERSTAND_CONDITION_RE.test(lead)) ||
    (ZH_NON_ACK_CONDITION_RE.test(lead) && !ZH_UNDERSTAND_CONDITION_RE.test(lead))
  ) {
    return { text: clauseText, changed: false };
  }

  // 1. Dash-delimited trailing ack (e.g. `规则：仅输出数字 — 仅回复收到`)
  const mask = computeProtectedMask(trimmed);
  for (let i = trimmed.length - 1; i >= 1; i--) {
    if (mask[i] === 1) continue;
    const ch = trimmed[i]!;
    if (ch === "—" || ch === "–" || (ch === "-" && trimmed[i - 1] === "-")) {
      let dashStart = i;
      while (
        dashStart > 0 &&
        (trimmed[dashStart - 1] === "—" ||
          trimmed[dashStart - 1] === "–" ||
          trimmed[dashStart - 1] === "-")
      ) {
        dashStart--;
      }
      const right = trimmed.slice(i + 1).trim();
      const left = trimHorizontalEnd(trimmed.slice(0, dashStart));
      if (left.length > 0 && right.length > 0 && isTurnLocalAckClause(right)) {
        return { text: left, changed: true };
      }
      break;
    }
  }

  // 2. Strictly O(N) backward token scan for unpunctuated trailing ack
  //    (e.g. `规则：只输出英文 仅回复收到` or `Output JSON reply only 'Received'`)
  let scanIdx = trimmed.length;
  for (let tokensBack = 0; tokensBack < 5 && scanIdx > 0; tokensBack++) {
    // Skip current non-whitespace token (respecting protected quotes/parens)
    while (scanIdx > 0) {
      const c = trimmed.charCodeAt(scanIdx - 1);
      if ((c === 32 || c === 9) && mask[scanIdx - 1] === 0) break;
      scanIdx--;
    }
    const tokenStart = scanIdx;
    // Skip horizontal whitespace before this token
    while (scanIdx > 0) {
      const c = trimmed.charCodeAt(scanIdx - 1);
      if ((c === 32 || c === 9) && mask[scanIdx - 1] === 0) scanIdx--;
      else break;
    }
    if (scanIdx === 0) break;
    const tail = trimmed.slice(tokenStart);
    if (tail.length > 120) break;
    if (EXPLICIT_TRAILING_ACK_MARKER_RE.test(tail) && isTurnLocalAckClause(tail)) {
      const left = trimHorizontalEnd(trimmed.slice(0, scanIdx));
      if (left.length > 0) {
        return { text: left, changed: true };
      }
    }
  }

  return { text: clauseText, changed: false };
}

function isPureAckBlock(text: string): boolean {
  const sents = splitSentencesProtected(text);
  if (sents.length === 0) return false;
  let sawAck = false;
  for (const sent of sents) {
    const clauses = splitClausesProtected(sent.text);
    const isAck = clauses.map((c) => isTurnLocalAckClause(c.text));
    const isComp = clauses.map((c, idx) => !isAck[idx] && isAckCompanionClause(c.text));
    const drop = new Array<boolean>(clauses.length).fill(false);
    for (let i = 0; i < clauses.length; i++) {
      if (isAck[i]) {
        sawAck = true;
        drop[i] = true;
        for (let l = i - 1; l >= 0 && isComp[l]; l--) drop[l] = true;
        for (let r = i + 1; r < clauses.length && isComp[r]; r++) drop[r] = true;
      }
    }
    for (let i = 0; i < clauses.length; i++) {
      if (!drop[i] && trimEdgeClausePunct(clauses[i]!.text).length > 0) {
        return false;
      }
    }
  }
  return sawAck;
}

/**
 * Strips parenthetical turn-local acknowledgement asides such as
 * `（仅回复收到）` or `(Reply only "Received")` in strictly O(N) time.
 */
function stripParentheticalAcks(line: string): { text: string; changed: boolean } {
  const n = line.length;
  const spans: Array<{ start: number; end: number }> = [];
  const asciiStack: number[] = [];
  const fullStack: number[] = [];

  for (let i = 0; i < n; i++) {
    const ch = line[i]!;
    if (ch === "(") {
      asciiStack.push(i);
    } else if (ch === ")" && asciiStack.length > 0) {
      const start = asciiStack.pop()!;
      if (asciiStack.length === 0 && fullStack.length === 0) {
        spans.push({ start, end: i });
      }
    } else if (ch === "（") {
      fullStack.push(i);
    } else if (ch === "）" && fullStack.length > 0) {
      const start = fullStack.pop()!;
      if (fullStack.length === 0 && asciiStack.length === 0) {
        spans.push({ start, end: i });
      }
    }
  }

  if (spans.length === 0) return { text: line, changed: false };

  let out = "";
  let cursor = 0;
  let changed = false;

  for (const span of spans) {
    if (span.start < cursor) continue;
    const inner = line.slice(span.start + 1, span.end).trim();
    if (inner.length > 0 && inner.length <= 160 && isPureAckBlock(inner)) {
      changed = true;
      let leftEnd = span.start;
      while (leftEnd > cursor && (line[leftEnd - 1] === " " || line[leftEnd - 1] === "\t")) {
        leftEnd--;
      }
      let rightStart = span.end + 1;
      while (rightStart < n && (line[rightStart] === " " || line[rightStart] === "\t")) {
        rightStart++;
      }
      out += line.slice(cursor, leftEnd);
      const hasLeft = leftEnd > 0 && !/[\s(（]/.test(line[leftEnd - 1]!);
      const hasRight = rightStart < n && !/[\s)）.,。！？；;，、:：]/.test(line[rightStart]!);
      if (hasLeft && hasRight) {
        out += " ";
      }
      cursor = rightStart;
    }
  }

  if (!changed) return { text: line, changed: false };
  out += line.slice(cursor);
  return { text: out, changed: true };
}

interface SanitizedSentence {
  text: string;
  sep: string;
  trailingSpace: string;
  bareSwitchHeader: boolean;
}

function sanitizeZone1Line(line: string): { text: string; changed: boolean } {
  if (!line.trim()) return { text: line, changed: false };

  let working = line;
  let anyChanged = false;

  const parenRes = stripParentheticalAcks(working);
  if (parenRes.changed) {
    working = parenRes.text;
    anyChanged = true;
  }

  const rawSentences = splitSentencesProtected(working);
  const keptSentences: SanitizedSentence[] = [];

  for (const sent of rawSentences) {
    const rawClauses = splitClausesProtected(sent.text);
    interface ClauseItem {
      text: string;
      sep: string;
      trailingSpace: string;
      isSwitchHeader: boolean;
    }
    const items: ClauseItem[] = [];
    let sentChanged = false;

    for (let idx = 0; idx < rawClauses.length; idx++) {
      const c = rawClauses[idx]!;
      // Only rewrite imperative task-switch phrasing at the start of a sentence (first clause)
      if (idx === 0) {
        const sw = tryExtractImperativeTaskSwitch(c.text);
        if (sw) {
          sentChanged = true;
          if (sw.remainder.length > 0) {
            items.push({
              text: sw.labelHeader,
              sep: "",
              trailingSpace: "",
              isSwitchHeader: true,
            });
            items.push({
              text: sw.remainder,
              sep: c.sep,
              trailingSpace: c.trailingSpace,
              isSwitchHeader: false,
            });
          } else {
            items.push({
              text: sw.labelHeader,
              sep: c.sep,
              trailingSpace: c.trailingSpace,
              isSwitchHeader: true,
            });
          }
          continue;
        }
      }
      items.push({
        text: c.text,
        sep: c.sep,
        trailingSpace: c.trailingSpace,
        isSwitchHeader: false,
      });
    }

    const isAck = items.map((it) => !it.isSwitchHeader && isTurnLocalAckClause(it.text));
    const isComp = items.map(
      (it, idx) => !it.isSwitchHeader && !isAck[idx] && isAckCompanionClause(it.text),
    );
    const drop = new Array<boolean>(items.length).fill(false);

    for (let i = 0; i < items.length; i++) {
      if (isAck[i]) {
        drop[i] = true;
        sentChanged = true;
        for (let l = i - 1; l >= 0 && isComp[l]; l--) {
          drop[l] = true;
        }
        for (let r = i + 1; r < items.length && isComp[r]; r++) {
          drop[r] = true;
        }
      }
    }

    const surviving: ClauseItem[] = [];
    for (let i = 0; i < items.length; i++) {
      if (drop[i]) continue;
      const item = items[i]!;
      if (!item.isSwitchHeader) {
        const inlineRes = stripTrailingInlineAck(item.text);
        if (inlineRes.changed) {
          sentChanged = true;
          if (trimEdgeClausePunct(inlineRes.text).length === 0) {
            continue;
          }
          surviving.push({ ...item, text: inlineRes.text });
          continue;
        }
      }
      if (trimEdgeClausePunct(item.text).length === 0 && !item.isSwitchHeader) {
        continue;
      }
      surviving.push(item);
    }

    if (surviving.length === 0) {
      if (sent.text.trim().length > 0) {
        anyChanged = true;
      }
      continue;
    }

    if (!sentChanged) {
      keptSentences.push({
        text: sent.text,
        sep: sent.sep,
        trailingSpace: sent.trailingSpace,
        bareSwitchHeader: false,
      });
      continue;
    }

    anyChanged = true;
    const bareSwitchHeader = surviving.length === 1 && surviving[0]!.isSwitchHeader;
    let rebuilt = "";
    for (let i = 0; i < surviving.length; i++) {
      const cur = surviving[i]!;
      const next = surviving[i + 1];
      const textPart = i === 0 ? cur.text.trimStart() : cur.text.trim();
      rebuilt += textPart;
      if (next) {
        if (cur.isSwitchHeader) {
          const nextTrim = next.text.trimStart();
          if (nextTrim.startsWith("（") || nextTrim.startsWith("(")) {
            rebuilt += "";
          } else {
            rebuilt += ". ";
          }
        } else {
          rebuilt += cur.sep ? `${cur.sep}${cur.trailingSpace}` : ", ";
        }
      }
    }

    keptSentences.push({
      text: rebuilt.trimEnd(),
      sep: sent.sep,
      trailingSpace: sent.trailingSpace,
      bareSwitchHeader,
    });
  }

  if (!anyChanged) {
    return { text: line, changed: false };
  }

  if (keptSentences.length === 0) {
    return { text: "", changed: true };
  }

  let result = "";
  for (let i = 0; i < keptSentences.length; i++) {
    const cur = keptSentences[i]!;
    const hasNext = i + 1 < keptSentences.length;
    result += cur.text;
    if (hasNext) {
      if (cur.bareSwitchHeader) {
        result += ". ";
      } else if (cur.sep && !/^[.…]+$/.test(cur.sep)) {
        result += `${cur.sep}${cur.trailingSpace}`;
      } else if (cur.sep === ".") {
        result += `.${cur.trailingSpace || " "}`;
      } else {
        result += ". ";
      }
    } else if (!cur.bareSwitchHeader && cur.sep && !/^(?:\.{2,}|…+)$/.test(cur.sep)) {
      result += cur.sep;
    }
  }

  return { text: result.trim(), changed: true };
}

/**
 * Deterministically strips ephemeral historical interactive directives from
 * Zone 1 (`pinned_prefix` / `stable_frame`) text to prevent cross-turn
 * instruction leakage (e.g. echoing `Received. Switching to task Atlas` or
 * copying Chinese setup phrases into exact-match outputs), while preserving
 * all durable constraints, facts, identifiers, and Zone 1 KV-Cache stability.
 *
 * Strictly O(N) linear time, zero external dependencies, and exact identity on
 * clean inputs with no historical interactive directives.
 */
export function sanitizeZone1DirectiveText(text: string): string {
  if (!text) return "";
  const hasCr = text.includes("\r");
  const normalized = hasCr ? text.replace(/\r\n?/g, "\n") : text;
  const lines = normalized.split("\n");
  const outLines: string[] = [];
  let anyChanged = false;

  for (const line of lines) {
    const res = sanitizeZone1Line(line);
    if (res.changed) {
      anyChanged = true;
      if (res.text.length > 0) {
        outLines.push(res.text);
      }
    } else {
      outLines.push(line);
    }
  }

  if (!anyChanged) {
    return text;
  }

  return outLines.join("\n").replace(/\n{3,}/g, "\n\n").trim();
}
