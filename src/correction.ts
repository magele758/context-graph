/**
 * Quote-protected clause splitting (with zero length threshold), Chinese/ASCII
 * quotation normalization, structured directive decomposition, and deterministic
 * conversational correction parsing & in-place node patching.
 *
 * Strictly O(N) linear time, zero ReDoS risk, zero external runtime dependencies,
 * and exact identity on ordinary non-directive / non-correction prose.
 */

import { sanitizeZone1DirectiveText } from "./excerpt.ts";

export interface ClauseSpan {
  /** Trimmed clause text */
  text: string;
  /** Exact start offset of trimmed clause in the input string */
  start: number;
  /** Exact end offset (exclusive) of trimmed clause in the input string */
  end: number;
  /** Delimiter immediately following this clause (e.g. "；", ";", "。", "？", "") */
  sep: string;
}

export interface ParsedKeyValue {
  field: string;
  normalizedField: string;
  separator: string;
  value: string;
  /** Start offset of value within the trimmed clause */
  valueStart: number;
  /** End offset (exclusive) of value within the trimmed clause */
  valueEnd: number;
}

export type CorrectionOperation =
  | {
      kind: "replace";
      oldText: string;
      newText: string;
      rawClause: string;
      targetScopeHint?: string;
    }
  | {
      kind: "field_update";
      field: string;
      normalizedField: string;
      oldValue?: string;
      newValue: string;
      rawClause: string;
      targetScopeHint?: string;
    }
  | {
      kind: "typed_correction";
      targetKind: "goal" | "constraint" | "decision";
      content: string;
      field?: string;
      normalizedField?: string;
      newValue?: string;
      rawClause: string;
      targetScopeHint?: string;
    };

export interface ExtractedDirective {
  kind: "goal" | "constraint" | "decision";
  content: string;
  rawClause: string;
  /** Canonical normalized attribute key for single key-value directives (e.g. "负责人", "预算") */
  attributeKey?: string;
}

export interface TaskSwitchInfo {
  scope: string;
  name: string;
  isReturn: boolean;
}

export interface DecomposedUtterance {
  clauses: ClauseSpan[];
  switchedScope?: string;
  switchedTaskName?: string;
  isReturnSwitch?: boolean;
  corrections: CorrectionOperation[];
  directives: ExtractedDirective[];
  residualClauses: string[];
  hasStructuredSemantics: boolean;
}

export interface PatchNodeContentResult {
  applied: boolean;
  content: string;
  matchedCount: number;
  /** 1 = exact/normalized whole node, 2 = clause/subclause match, 3 = key-value field match, 4 = boundary-safe phrase match */
  bestTier: 0 | 1 | 2 | 3 | 4;
}

const ABBREVIATIONS_RE =
  /(?:^|[\s(])(?:e\.g|i\.e|etc|vs|mr|mrs|ms|dr|prof|sr|jr|no|fig|inc|ltd)$/i;

const DOUBLE_QUOTE_OPENS = new Set(['"', "“", "＂", "〝"]);
const DOUBLE_QUOTE_CLOSES = new Set(['"', "”", "＂", "〞"]);
const SINGLE_QUOTE_OPENS = new Set(["'", "‘", "＇"]);
const SINGLE_QUOTE_CLOSES = new Set(["'", "’", "＇"]);

const QUOTE_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ["“", "”"],
  ["‘", "’"],
  ["「", "」"],
  ["『", "』"],
  ["【", "】"],
  ["《", "》"],
  ["〝", "〞"],
  ["＂", "＂"],
  ["＇", "＇"],
  ['"', '"'],
  ["'", "'"],
  ["`", "`"],
];

const OPEN_TO_CLOSE = new Map<string, string>(QUOTE_PAIRS);

const ZH_REPLACE_VERBS: readonly string[] = [
  "修改为",
  "更改为",
  "替换为",
  "更换为",
  "更新为",
  "变更为",
  "调整为",
  "修改成",
  "更改成",
  "替换成",
  "更换成",
  "更新成",
  "变成",
  "调整成",
  "改为",
  "改作",
  "改成",
  "换成",
];

const CONDITIONAL_LEAD_RE =
  /^(?:如果|若|假如|假设|倘若|要是|只要|一旦|当|是否|能否|能不能|可不可以|要不要|要不要把|为什么|为何|怎么|如何|(?:if|when|whenever|unless|whether|suppose|assuming|should|could|would|can|do|does|did|is|are|was|were|what|who|why|how)\b)/i;

const KEEP_UNCHANGED_RE =
  /(?:保持不变|维持不变|均不变|不变|无需修改|不用改|不改动|不调整|\b(?:remains?\s+unchanged|stay(?:s)?\s+(?:the\s+)?same|keep\s+.*\s+unchanged|unchanged)\b)$/i;

const ZH_LABEL_PREFIX_RE =
  /^(?:(当前目标|任务目标|目标|goal|objective)|(约束|限制|要求|规则|原则|constraints?|rule|requirement)|(决策|决定|结论|decision))[ \t]*[:：][ \t]*/i;

const NATURAL_CONSTRAINT_RE =
  /^(?:仅限|不得|禁止|必须|严禁|不能|只读|只允许|只能|仅允许|严禁在|do\s+not\b|must\s+(?:not\s+)?\b|never\b|only\s+(?:use|allow|deploy|in|on|for)\b)/i;

const KV_FORBIDDEN_FIELD_RE =
  /^(?:如果|若|当|是否|什么|为什么|谁|怎么|如何|把|将|请|不要|不得|禁止|切换|切回|返回|进入|更正|修正|不是|而是|仅|只|本轮|这一轮|当前轮|此轮|现在|以下|上述|以上|备注|说明|注意|提示|this|that|it|there|here|what|who|why|how|when|where|if|return|continue|note|remember|keep|please|only|just|do|don't|must|never|always|switch|replace|change|update|correct|unrelated|completed|checkpoint|no|the|a|an)$/i;

const FIELD_UPDATE_FORBIDDEN_FIELD_RE =
  /^(?:请|请你|我们|你们|他们|我|你|他|她|它|这|那|这个|那个|这里|那里|代码|函数|文件|脚本|方法|接口|路径|如果|若|当|是否|仅|只|本轮|把|将|不是|不再|原|旧|新|现在|已经|已|都|全部|所有|this|that|it|we|you|they|code|function|file|script|method|if|when|only|just)$/i;

const ZH_CORRECTION_HEADER_RE =
  /^(?:(?:更正|修正|纠正|纠错)(?:(?:一下)?(?:[\u4e00-\u9fffA-Za-z0-9_-]{1,20}?)(?:项目|任务|计划|方案)?)?|(?:更新|修改)(?:(?:一下)?(?:[\u4e00-\u9fffA-Za-z0-9_-]{1,20}?)(?:项目|任务|约束|规则|目标|要求|配置|设定))?)[ \t]*[:：][ \t]*/;

const ZH_CORRECTION_SCOPE_EXTRACT_RE =
  /^(?:更正|修正|纠正|纠错|更新|修改)(?:一下)?[ \t]*[“"「『【]?([\u4e00-\u9fffA-Za-z0-9_-]{1,20}?)[”"」』】]?(?:(项目)|(任务))[ \t]*[:：]/;

const EN_CORRECTION_HEADER_RE =
  /^(?:correction|corrected|amendment|update(?:\s+(?:constraint|goal|decision|rule))?)(?:\s+(?:for|on|to)\s+(?:task\s+|project\s+)?["“']?([A-Za-z0-9_-]{1,32})["”']?)?[ \t]*:[ \t]*/i;

const ZH_TASK_SWITCH_RE =
  /^(?:(?:从现在起|从现在开始|现在起|现在开始|接下来|下面|目前|现在)[，,\s]*)?(?:我们)?(?:请你|请)?(?:现在|立即|立刻|马上|先)?(切换到|切换至|切回|切换回|切到|切至|转到|转为|返回到|返回|进入|开启|开始)(?:新|当前)?(任务|项目)[ \t]*[“"「『【\[]?([^\s，,。.;；:：!！?？”"」』】\]]{1,40})[”"」』】\]]?$/;

const ZH_TASK_SWITCH_INVERTED_RE =
  /^(?:(?:从现在起|从现在开始|现在起|现在开始|接下来|下面|目前|现在)[，,\s]*)?(?:我们)?(?:请你|请)?(?:现在|立即|立刻|马上|先)?(切换到|切换至|切回|切换回|切到|切至|转到|转为|返回到|返回|进入)[ \t]*[“"「『【\[]?([^\s，,。.;；:：!！?？”"」』】\]]{1,24}?)[”"」』】\]]?[ \t]*(任务|项目)$/;

const ZH_PROJECT_INIT_RE =
  /^[“"「『【\[]?([\u4e00-\u9fffA-Za-z0-9_-]{1,20})[”"」』】\]]?(?:项目)(?:立项|启动|开始|新建)$/;

const ZH_RETURN_SHORT_RE =
  /^(?:请你|请)?(切回|切换回|返回到|返回)[ \t]*[“"「『【\[]?([\u4e00-\u9fffA-Za-z0-9_-]{1,20})[”"」』】\]]?(?:项目|任务)?$/;

const EN_TASK_SWITCH_RE =
  /^(?:(?:now|next)[,\s]+)?(?:please[ \t]+|let'?s[ \t]+)?(switch(?:ing)?[ \t]+back[ \t]+to|return(?:ing)?[ \t]+to|switch(?:ing)?[ \t]+to|move[ \t]+to|enter(?:ing)?)[ \t]+(?:(?:a|the)[ \t]+)?(?:new[ \t]+)?(task|project)[ \t:]+["“'「]?([A-Za-z0-9][A-Za-z0-9_.-]{0,39})["”'」]?$/i;

function isAsciiLetterCode(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isDigitCode(code: number): boolean {
  return code >= 48 && code <= 57;
}

function isAsciiWordCode(code: number): boolean {
  return isAsciiLetterCode(code) || isDigitCode(code) || code === 95;
}

function isCjkCode(code: number): boolean {
  return (
    (code >= 0x4e00 && code <= 0x9fff) ||
    (code >= 0x3400 && code <= 0x4dbf) ||
    (code >= 0xf900 && code <= 0xfaff)
  );
}

function isWhitespaceChar(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\u3000";
}

function trimSpan(text: string, rawStart: number, rawEnd: number): { start: number; end: number } {
  let start = rawStart;
  let end = rawEnd;
  while (start < end && isWhitespaceChar(text[start]!)) start++;
  while (end > start && isWhitespaceChar(text[end - 1]!)) end--;
  return { start, end };
}

/**
 * Strictly O(N) balanced quote & parenthesis mask using a difference array.
 * Protects ALL Chinese and ASCII paired quotes (`“”`, `‘’`, `「」`, `『』`, `【】`,
 * `《》`, `〝〞`, `""`, `''`, `` `` ``, `＂＂`, `＇＇`) and parentheses (`()`, `（）`).
 * Unmatched stray quotes do not swallow the remainder of the string.
 */
export function computeQuoteProtectedMask(text: string): Uint8Array {
  const n = text.length;
  const mask = new Uint8Array(n);
  if (n === 0) return mask;

  const diff = new Int32Array(n + 1);
  const parenStack: number[] = [];
  const fullParenStack: number[] = [];
  const zhDoubleStack: number[] = [];
  const zhSingleStack: number[] = [];
  const cornerStack: number[] = [];
  const doubleCornerStack: number[] = [];
  const lenticularStack: number[] = [];
  const bookStack: number[] = [];
  const primeStack: number[] = [];

  let openDouble = -1;
  let openFullDouble = -1;
  let openSingle = -1;
  let openFullSingle = -1;
  let openBacktick = -1;

  const markRange = (start: number, end: number) => {
    diff[start]! += 1;
    diff[end + 1]! -= 1;
  };

  for (let i = 0; i < n; i++) {
    const ch = text[i]!;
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
    if (ch === "＂") {
      if (openFullDouble === -1) {
        openFullDouble = i;
      } else {
        markRange(openFullDouble, i);
        openFullDouble = -1;
      }
      continue;
    }
    if (ch === "'") {
      const prevIsLetter = i > 0 && isAsciiLetterCode(text.charCodeAt(i - 1));
      const nextIsLetter = i + 1 < n && isAsciiLetterCode(text.charCodeAt(i + 1));
      if (prevIsLetter && nextIsLetter) continue;
      if (openSingle === -1) {
        if (i === 0 || !isAsciiWordCode(text.charCodeAt(i - 1))) {
          openSingle = i;
        }
      } else {
        markRange(openSingle, i);
        openSingle = -1;
      }
      continue;
    }
    if (ch === "＇") {
      if (openFullSingle === -1) {
        openFullSingle = i;
      } else {
        markRange(openFullSingle, i);
        openFullSingle = -1;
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
      zhDoubleStack.push(i);
    } else if (ch === "”" && zhDoubleStack.length > 0) {
      markRange(zhDoubleStack.pop()!, i);
    } else if (ch === "‘") {
      zhSingleStack.push(i);
    } else if (ch === "’" && zhSingleStack.length > 0) {
      markRange(zhSingleStack.pop()!, i);
    } else if (ch === "「") {
      cornerStack.push(i);
    } else if (ch === "」" && cornerStack.length > 0) {
      markRange(cornerStack.pop()!, i);
    } else if (ch === "『") {
      doubleCornerStack.push(i);
    } else if (ch === "』" && doubleCornerStack.length > 0) {
      markRange(doubleCornerStack.pop()!, i);
    } else if (ch === "【") {
      lenticularStack.push(i);
    } else if (ch === "】" && lenticularStack.length > 0) {
      markRange(lenticularStack.pop()!, i);
    } else if (ch === "《") {
      bookStack.push(i);
    } else if (ch === "》" && bookStack.length > 0) {
      markRange(bookStack.pop()!, i);
    } else if (ch === "〝") {
      primeStack.push(i);
    } else if (ch === "〞" && primeStack.length > 0) {
      markRange(primeStack.pop()!, i);
    }
  }

  let acc = 0;
  for (let i = 0; i < n; i++) {
    acc += diff[i]!;
    if (acc > 0) mask[i] = 1;
  }
  return mask;
}

/**
 * Strictly O(N) quote-protected clause/sentence splitter with ZERO length threshold.
 * Splits on unprotected newlines, semicolons (`；` / `;`), and sentence enders
 * (`。`, `！`, `？`, boundary `.` / `!` / `?`), regardless of how short the string is.
 */
export function splitDirectiveClauses(text: string): ClauseSpan[] {
  if (!text) return [];
  const mask = computeQuoteProtectedMask(text);
  const n = text.length;
  const spans: ClauseSpan[] = [];
  let start = 0;

  for (let i = 0; i < n; i++) {
    if (mask[i] === 1) continue;
    const ch = text[i]!;
    let sepLen = 0;

    if (ch === "\r") {
      sepLen = i + 1 < n && text[i + 1] === "\n" ? 2 : 1;
    } else if (ch === "\n" || ch === "；" || ch === ";" || ch === "。" || ch === "！" || ch === "？") {
      sepLen = 1;
    } else if (ch === "!" || ch === "?") {
      const next = i + 1 < n ? text[i + 1]! : "";
      if (!next || isWhitespaceChar(next) || isCjkCode(next.charCodeAt(0))) {
        sepLen = 1;
      }
    } else if (ch === ".") {
      const prev = i > 0 ? text[i - 1]! : "";
      const next = i + 1 < n ? text[i + 1]! : "";
      const isBoundaryAfter = !next || isWhitespaceChar(next) || isCjkCode(next.charCodeAt(0));
      if (isBoundaryAfter && prev !== ".") {
        const before = text.slice(start, i);
        const isNumberedPrefix = /^\s*\d+$/.test(before);
        const isAbbrev = ABBREVIATIONS_RE.test(before);
        if (!isNumberedPrefix && !isAbbrev) {
          sepLen = 1;
        }
      }
    }

    if (sepLen > 0) {
      const trimmed = trimSpan(text, start, i);
      if (trimmed.end > trimmed.start) {
        spans.push({
          text: text.slice(trimmed.start, trimmed.end),
          start: trimmed.start,
          end: trimmed.end,
          sep: text.slice(i, i + sepLen),
        });
      }
      start = i + sepLen;
      i = start - 1;
    }
  }

  if (start < n) {
    const trimmed = trimSpan(text, start, n);
    if (trimmed.end > trimmed.start) {
      spans.push({
        text: text.slice(trimmed.start, trimmed.end),
        start: trimmed.start,
        end: trimmed.end,
        sep: "",
      });
    }
  }

  return spans;
}

/**
 * Splits a clause on unprotected commas (`，`, `,`, `、`), skipping numeric
 * thousands separators like `1,000`.
 */
export function splitCommaSubclauses(text: string, baseOffset = 0): ClauseSpan[] {
  if (!text) return [];
  const mask = computeQuoteProtectedMask(text);
  const n = text.length;
  const spans: ClauseSpan[] = [];
  let start = 0;

  for (let i = 0; i < n; i++) {
    if (mask[i] === 1) continue;
    const ch = text[i]!;
    let isComma = false;
    if (ch === "，" || ch === "、") {
      isComma = true;
    } else if (ch === ",") {
      const prevDigit = i > 0 && isDigitCode(text.charCodeAt(i - 1));
      const nextDigit = i + 1 < n && isDigitCode(text.charCodeAt(i + 1));
      if (!(prevDigit && nextDigit)) {
        isComma = true;
      }
    }
    if (isComma) {
      const trimmed = trimSpan(text, start, i);
      if (trimmed.end > trimmed.start) {
        spans.push({
          text: text.slice(trimmed.start, trimmed.end),
          start: baseOffset + trimmed.start,
          end: baseOffset + trimmed.end,
          sep: ch,
        });
      }
      start = i + 1;
    }
  }

  if (start < n) {
    const trimmed = trimSpan(text, start, n);
    if (trimmed.end > trimmed.start) {
      spans.push({
        text: text.slice(trimmed.start, trimmed.end),
        start: baseOffset + trimmed.start,
        end: baseOffset + trimmed.end,
        sep: "",
      });
    }
  }

  return spans;
}

/**
 * Strips up to two layers of matching Chinese or ASCII outer quotes (including
 * mixed curly/straight double or single quotes).
 */
export function stripOuterQuotes(raw: string): { text: string; wasQuoted: boolean } {
  let curr = raw.trim();
  let wasQuoted = false;

  for (let pass = 0; pass < 2; pass++) {
    if (curr.length < 2) break;
    const first = curr[0]!;
    const last = curr[curr.length - 1]!;
    const expectedClose = OPEN_TO_CLOSE.get(first);
    let matched = false;

    if (expectedClose && last === expectedClose) {
      const inner = curr.slice(1, -1);
      // Ensure this is a single outer wrapper rather than `"A" and "B"`
      if (first === last ? !inner.includes(last) : !inner.includes(expectedClose)) {
        curr = inner.trim();
        wasQuoted = true;
        matched = true;
      }
    } else if (
      (DOUBLE_QUOTE_OPENS.has(first) && DOUBLE_QUOTE_CLOSES.has(last)) ||
      (SINGLE_QUOTE_OPENS.has(first) && SINGLE_QUOTE_CLOSES.has(last))
    ) {
      const inner = curr.slice(1, -1);
      const isDouble = DOUBLE_QUOTE_OPENS.has(first);
      const hasInnerClose = isDouble
        ? inner.includes('"') || inner.includes("”") || inner.includes("＂")
        : inner.includes("'") || inner.includes("’") || inner.includes("＇");
      if (!hasInnerClose) {
        curr = inner.trim();
        wasQuoted = true;
        matched = true;
      }
    }

    if (!matched) break;
  }

  return { text: curr, wasQuoted };
}

/**
 * Normalizes text for deterministic correction target matching:
 * strips outer Chinese/ASCII quotes, trims trailing punctuation, collapses
 * whitespace, removes optional spacing between CJK and ASCII tokens, and
 * lowercases ASCII.
 */
export function normalizeMatchKey(raw: string): string {
  const unquoted = stripOuterQuotes(raw).text;
  const noTrail = unquoted.replace(/[。！？；，,.!?;:\s]+$/, "").trim();
  if (!noTrail) return "";
  const collapsed = noTrail.replace(/[\s\u3000]+/g, " ");
  let out = "";
  for (let i = 0; i < collapsed.length; i++) {
    const ch = collapsed[i]!;
    if (ch === " " && i > 0 && i + 1 < collapsed.length) {
      const prevCjk = isCjkCode(collapsed.charCodeAt(i - 1));
      const nextCjk = isCjkCode(collapsed.charCodeAt(i + 1));
      if (prevCjk || nextCjk) continue;
    }
    out += ch.toLowerCase();
  }
  return out;
}

export function normalizeFieldKey(field: string): string {
  return normalizeMatchKey(field);
}

/**
 * Strips an explicit directive label prefix (e.g. `约束：`, `目标：`, `Constraint: `)
 * and reports both the recognized kind and exact consumed character length.
 */
export function stripDirectiveLabelPrefix(raw: string): {
  labelKind?: "goal" | "constraint" | "decision";
  body: string;
  prefixLen: number;
} {
  const m = ZH_LABEL_PREFIX_RE.exec(raw);
  if (!m) {
    return { body: raw, prefixLen: 0 };
  }
  const labelKind: "goal" | "constraint" | "decision" = m[1]
    ? "goal"
    : m[2]
      ? "constraint"
      : "decision";
  return {
    labelKind,
    body: raw.slice(m[0]!.length).trim(),
    prefixLen: m[0]!.length,
  };
}

/**
 * Parses a concise key-value assertion such as `负责人为 Iris`, `预算为73万元`,
 * `负责人：林岚`, `owner: Iris`, or `release owner is Iris`.
 */
export function parseKeyValueClause(rawClause: string): ParsedKeyValue | null {
  const leadTrim = trimSpan(rawClause, 0, rawClause.length);
  const clause = rawClause.slice(leadTrim.start, leadTrim.end);
  if (!clause || clause.length > 160) return null;
  if (CONDITIONAL_LEAD_RE.test(clause) || KEEP_UNCHANGED_RE.test(clause)) return null;

  // 1. Chinese/mixed `Field 为/是/:/：/= Value`
  const zhMatch = /^([\u4e00-\u9fff][^\s:：=为是，,。.;；!！?？“”"'（）()]{0,11}|[A-Za-z][A-Za-z0-9_-]{1,23})([ \t]*(?:为|是|[:：=])[ \t]*)(.+)$/.exec(
    clause,
  );
  if (zhMatch) {
    const field = zhMatch[1]!.trim();
    const separator = zhMatch[2]!;
    const rawVal = zhMatch[3]!;
    const valLeadTrim = trimSpan(rawVal, 0, rawVal.length);
    const valTrimmed = rawVal.slice(valLeadTrim.start, valLeadTrim.end);
    const valClean = valTrimmed.replace(/[。！？；，,.!?;:\s]+$/, "").trim();
    if (
      field.length >= 1 &&
      valClean.length >= 1 &&
      valClean.length <= 100 &&
      !KV_FORBIDDEN_FIELD_RE.test(field) &&
      !KEEP_UNCHANGED_RE.test(valClean)
    ) {
      // Avoid matching Chinese verb-object clauses like `是否为真` or `仅为测试` or `认为不错`
      const sepTrim = separator.trim();
      if ((sepTrim === "为" || sepTrim === "是") && field.length === 1) {
        return null;
      }
      // Avoid matching `改为` / `变为` / `称为` / `作为` / `成为` / `设为`
      if (
        sepTrim === "为" &&
        /[改替换变更调成作称设视认定视作]$/.test(field)
      ) {
        return null;
      }
      const valueStart = leadTrim.start + zhMatch[1]!.length + separator.length + valLeadTrim.start;
      const valueEnd = valueStart + valClean.length;
      return {
        field,
        normalizedField: normalizeFieldKey(field),
        separator,
        value: valClean,
        valueStart,
        valueEnd,
      };
    }
  }

  // 2. English `field: value` / `field = value` / `field is value` (up to 3 words in field)
  const enMatch = /^([A-Za-z][A-Za-z0-9_-]{1,19}(?:[ \t]+[A-Za-z][A-Za-z0-9_-]{1,19}){0,2})([ \t]*(?:[:=]|is\b)[ \t]+|[ \t]*[:=][ \t]*)(.+)$/i.exec(
    clause,
  );
  if (enMatch) {
    const field = enMatch[1]!.trim();
    const firstWord = field.split(/\s+/)[0]!;
    const separator = enMatch[2]!;
    const rawVal = enMatch[3]!;
    const valLeadTrim = trimSpan(rawVal, 0, rawVal.length);
    const valTrimmed = rawVal.slice(valLeadTrim.start, valLeadTrim.end);
    const valClean = valTrimmed.replace(/[.!?;,\s]+$/, "").trim();
    if (
      valClean.length >= 1 &&
      valClean.length <= 100 &&
      !KV_FORBIDDEN_FIELD_RE.test(field) &&
      !KV_FORBIDDEN_FIELD_RE.test(firstWord) &&
      !KEEP_UNCHANGED_RE.test(valClean)
    ) {
      const valueStart = leadTrim.start + enMatch[1]!.length + separator.length + valLeadTrim.start;
      const valueEnd = valueStart + valClean.length;
      return {
        field,
        normalizedField: normalizeFieldKey(field),
        separator,
        value: valClean,
        valueStart,
        valueEnd,
      };
    }
  }

  return null;
}

function isPureTurnLocalAck(clause: string): boolean {
  const trimmed = clause.trim();
  if (!trimmed) return true;
  return sanitizeZone1DirectiveText(trimmed).length === 0;
}

function normalizeScopeSlug(prefix: "task" | "project", name: string): string {
  const cleaned = stripOuterQuotes(name).text.trim().replace(/\s+/g, "_");
  const slug = /^[A-Za-z0-9_.-]+$/.test(cleaned) ? cleaned.toLowerCase() : cleaned;
  return `${prefix}:${slug}`;
}

/**
 * Detects explicit conversational task or project switch clauses such as
 * `切换到任务 Atlas`, `切回任务 Atlas`, `海棠项目立项`, `切换到白桦项目`,
 * `切回海棠`, or `Switch to task Atlas`.
 */
export function extractTaskSwitch(rawClause: string): TaskSwitchInfo | null {
  const clause = rawClause.trim();
  if (!clause || clause.length > 80) return null;

  const mZh = ZH_TASK_SWITCH_RE.exec(clause);
  if (mZh) {
    const verb = mZh[1]!;
    const kindWord = mZh[2]!;
    const name = stripOuterQuotes(mZh[3]!).text.trim();
    if (name) {
      const prefix = kindWord === "项目" ? "project" : "task";
      return {
        scope: normalizeScopeSlug(prefix, name),
        name,
        isReturn: verb.includes("回") || verb.includes("返回"),
      };
    }
  }

  const mZhInv = ZH_TASK_SWITCH_INVERTED_RE.exec(clause);
  if (mZhInv) {
    const verb = mZhInv[1]!;
    const name = stripOuterQuotes(mZhInv[2]!).text.trim();
    const kindWord = mZhInv[3]!;
    if (name) {
      const prefix = kindWord === "项目" ? "project" : "task";
      return {
        scope: normalizeScopeSlug(prefix, name),
        name,
        isReturn: verb.includes("回") || verb.includes("返回"),
      };
    }
  }

  const mProjInit = ZH_PROJECT_INIT_RE.exec(clause);
  if (mProjInit) {
    const name = stripOuterQuotes(mProjInit[1]!).text.trim();
    if (name) {
      return {
        scope: normalizeScopeSlug("project", name),
        name,
        isReturn: false,
      };
    }
  }

  const mRetShort = ZH_RETURN_SHORT_RE.exec(clause);
  if (mRetShort) {
    const name = stripOuterQuotes(mRetShort[2]!).text.trim();
    if (name && name !== "任务" && name !== "项目" && name !== "上一" && name !== "刚才") {
      const isTask = clause.endsWith("任务");
      const prefix = isTask ? "task" : /^[A-Za-z]/.test(name) ? "task" : "project";
      return {
        scope: normalizeScopeSlug(prefix, name),
        name,
        isReturn: true,
      };
    }
  }

  const mEn = EN_TASK_SWITCH_RE.exec(clause);
  if (mEn) {
    const verb = mEn[1]!.toLowerCase();
    const kindWord = mEn[2]!.toLowerCase();
    const name = stripOuterQuotes(mEn[3]!).text.trim();
    if (name) {
      const prefix = kindWord === "project" ? "project" : "task";
      return {
        scope: normalizeScopeSlug(prefix, name),
        name,
        isReturn: verb.includes("back") || verb.includes("return"),
      };
    }
  }

  return null;
}

/**
 * Reads a quote-wrapped segment starting at `startIdx` in `text`.
 * Supports all Chinese/ASCII quote pairs (`“”`, `‘’`, `「」`, `『』`, `【】`,
 * `《》`, `""`, `''`, `` `` ``) and tolerates mixed curly/straight quote families.
 * Strictly O(N).
 */
function scanQuotedSegment(
  text: string,
  startIdx: number,
): { inner: string; nextIdx: number } | null {
  if (startIdx >= text.length) return null;
  const open = text[startIdx]!;
  const exactClose = OPEN_TO_CLOSE.get(open);
  if (!exactClose) return null;

  const isAsymmetric = open !== exactClose;
  let depth = 1;
  let fallbackCloseIdx = -1;
  const isDoubleFamily = DOUBLE_QUOTE_OPENS.has(open);
  const isSingleFamily = SINGLE_QUOTE_OPENS.has(open);

  for (let i = startIdx + 1; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === "\\" && i + 1 < text.length) {
      i++;
      continue;
    }
    if (isAsymmetric && ch === open) {
      depth++;
      continue;
    }
    if (ch === exactClose) {
      depth--;
      if (depth === 0) {
        return { inner: text.slice(startIdx + 1, i).trim(), nextIdx: i + 1 };
      }
      continue;
    }
    if (
      depth === 1 &&
      ((isDoubleFamily && DOUBLE_QUOTE_CLOSES.has(ch)) ||
        (isSingleFamily && SINGLE_QUOTE_CLOSES.has(ch)))
    ) {
      if (fallbackCloseIdx === -1) {
        fallbackCloseIdx = i;
      }
      // If a mixed-family close quote is immediately followed by a correction bridge or end, close here
      const tail = text.slice(i + 1).trimStart();
      if (
        tail.length === 0 ||
        matchPrefixFromList(tail, 0, ZH_REPLACE_VERBS) !== null ||
        /^(?:with|to|into|by|but|instead)\b/i.test(tail) ||
        /^[，,。！？；;.]/.test(tail)
      ) {
        return { inner: text.slice(startIdx + 1, i).trim(), nextIdx: i + 1 };
      }
    }
  }

  if (fallbackCloseIdx > startIdx) {
    return {
      inner: text.slice(startIdx + 1, fallbackCloseIdx).trim(),
      nextIdx: fallbackCloseIdx + 1,
    };
  }
  return null;
}

function matchPrefixFromList(
  text: string,
  pos: number,
  candidates: readonly string[],
): string | null {
  for (const cand of candidates) {
    if (text.startsWith(cand, pos)) {
      return cand;
    }
  }
  return null;
}

/**
 * Finds the first unprotected occurrence of any replacement verb from
 * `ZH_REPLACE_VERBS` in `text`. Strictly O(N).
 */
function findUnprotectedZhVerb(
  text: string,
  startFrom = 0,
): { index: number; verb: string } | null {
  const mask = computeQuoteProtectedMask(text);
  for (let i = startFrom; i < text.length; i++) {
    if (mask[i] === 1) continue;
    const verb = matchPrefixFromList(text, i, ZH_REPLACE_VERBS);
    if (verb) {
      return { index: i, verb };
    }
  }
  return null;
}

function parseZhBaReplace(
  clause: string,
  targetScopeHint?: string,
): CorrectionOperation | null {
  // Optional leading polite/temporal prefix + 把/将 + optional `原(约束|规则|目标|...)`
  const leadRe =
    /^(?:(?:现在|现|接下来|下面)[，,\s]*)?(?:请你|请)?(?:把|将)(?:(?:原来的?|之前的?|旧的?|先前的?)?(?:约束|规则|目标|要求|限制|设定|配置|内容|条目|字段))?[ \t]*/;
  const leadMatch = leadRe.exec(clause);
  if (!leadMatch) return null;

  let pos = leadMatch[0]!.length;
  if (pos >= clause.length) return null;

  // Path 1: Quoted old target (handles Chinese quotes `“”`, `「」`, `‘’`, ASCII `""`, etc.)
  const quotedOld = scanQuotedSegment(clause, pos);
  if (quotedOld) {
    let afterOld = quotedOld.nextIdx;
    // Skip optional filler between old target and replacement verb (e.g. `这条约束`, `的内容`)
    const fillerMatch =
      /^[ \t]*(?:(?:这|该|此|上述)(?:条|项|个)?(?:约束|规则|目标|要求|限制|设定|内容)?|的(?:内容|值))?[ \t]*/.exec(
        clause.slice(afterOld),
      );
    if (fillerMatch) afterOld += fillerMatch[0]!.length;

    const verb = matchPrefixFromList(clause, afterOld, ZH_REPLACE_VERBS);
    if (verb) {
      let afterVerb = afterOld + verb.length;
      while (
        afterVerb < clause.length &&
        (isWhitespaceChar(clause[afterVerb]!) ||
          clause[afterVerb] === ":" ||
          clause[afterVerb] === "：")
      ) {
        afterVerb++;
      }
      const quotedNew = scanQuotedSegment(clause, afterVerb);
      const rawNew = quotedNew
        ? quotedNew.inner
        : stripOuterQuotes(clause.slice(afterVerb).replace(/[。！？；，,.!?;:\s]+$/, "")).text;

      const oldText = quotedOld.inner.replace(/[。！？；，,.!?;:\s]+$/, "").trim();
      const newText = rawNew.replace(/[。！？；，,.!?;:\s]+$/, "").trim();
      if (oldText && newText && normalizeMatchKey(oldText) !== normalizeMatchKey(newText)) {
        return {
          kind: "replace",
          oldText,
          newText,
          rawClause: clause,
          ...(targetScopeHint ? { targetScopeHint } : {}),
        };
      }
    }
  }

  // Path 2: Unquoted old target (e.g. `把负责人为 Iris 改为负责人为 Noura` or `把负责人从 Iris 改为 Noura` or `把负责人改为 Noura`)
  const rest = clause.slice(pos);
  const foundVerb = findUnprotectedZhVerb(rest);
  if (!foundVerb || foundVerb.index === 0) return null;

  const leftRaw = rest.slice(0, foundVerb.index).trim();
  const rightRaw = rest
    .slice(foundVerb.index + foundVerb.verb.length)
    .replace(/^[ \t:：]+/, "")
    .replace(/[。！？；，,.!?;:\s]+$/, "")
    .trim();
  const newText = stripOuterQuotes(rightRaw).text.trim();
  if (!leftRaw || !newText) return null;

  // Check `field 从/由 oldVal`
  const fromMatch = /^([\u4e00-\u9fffA-Za-z0-9_-]{1,20})[ \t]*(?:从|由)[ \t]*(.+)$/.exec(leftRaw);
  if (fromMatch) {
    const field = fromMatch[1]!.trim();
    const oldValue = stripOuterQuotes(fromMatch[2]!).text.trim();
    if (field && oldValue && !FIELD_UPDATE_FORBIDDEN_FIELD_RE.test(field)) {
      return {
        kind: "field_update",
        field,
        normalizedField: normalizeFieldKey(field),
        oldValue,
        newValue: newText,
        rawClause: clause,
        ...(targetScopeHint ? { targetScopeHint } : {}),
      };
    }
  }

  const oldText = stripOuterQuotes(leftRaw).text.trim();
  if (!oldText || normalizeMatchKey(oldText) === normalizeMatchKey(newText)) return null;

  // If left side is a bare field name (not already a KV expression) and right side is a value, emit field_update
  if (
    !parseKeyValueClause(oldText) &&
    /^[\u4e00-\u9fffA-Za-z0-9_-]{1,12}$/.test(oldText) &&
    !FIELD_UPDATE_FORBIDDEN_FIELD_RE.test(oldText) &&
    !parseKeyValueClause(newText)
  ) {
    return {
      kind: "field_update",
      field: oldText,
      normalizedField: normalizeFieldKey(oldText),
      newValue: newText,
      rawClause: clause,
      ...(targetScopeHint ? { targetScopeHint } : {}),
    };
  }

  return {
    kind: "replace",
    oldText,
    newText,
    rawClause: clause,
    ...(targetScopeHint ? { targetScopeHint } : {}),
  };
}

function parseZhNegationReplace(
  clause: string,
  targetScopeHint?: string,
): CorrectionOperation | null {
  // e.g. `不是“负责人为 Iris”，而是“负责人为 Noura”`
  // or   `不再是“负责人为 Iris”，改为“负责人为 Noura”`
  // or   `原约束“负责人为 Iris”作废，改为“负责人为 Noura”`
  const leadNeg =
    /^(?:(?:请)?(?:不再是|不是|取消|撤销|作废)|原(?:约束|规则|目标|要求|限制|设定)?)[ \t]*/.exec(
      clause,
    );
  if (!leadNeg) return null;

  const pos = leadNeg[0]!.length;
  const quotedOld = scanQuotedSegment(clause, pos);
  if (!quotedOld) return null;

  const afterOld = clause.slice(quotedOld.nextIdx);
  const bridge =
    /^[ \t]*(?:(?:已)?(?:作废|失效|取消|撤销|删除))?[ \t]*[，,、；;\s]*(?:而是|改为|修改为|更改为|替换为|更新为|变更为|换成|改成|应为|应该是|现在是)[ \t:：]*/.exec(
      afterOld,
    );
  if (!bridge) return null;

  const restNew = afterOld.slice(bridge[0]!.length).trim();
  const quotedNew = scanQuotedSegment(restNew, 0);
  const newText = (
    quotedNew
      ? quotedNew.inner
      : stripOuterQuotes(restNew.replace(/[。！？；，,.!?;:\s]+$/, "")).text
  ).trim();
  const oldText = quotedOld.inner.replace(/[。！？；，,.!?;:\s]+$/, "").trim();

  if (!oldText || !newText || normalizeMatchKey(oldText) === normalizeMatchKey(newText)) {
    return null;
  }

  return {
    kind: "replace",
    oldText,
    newText,
    rawClause: clause,
    ...(targetScopeHint ? { targetScopeHint } : {}),
  };
}

function parseZhFieldUpdate(
  clause: string,
  targetScopeHint?: string,
): CorrectionOperation | null {
  if (KEEP_UNCHANGED_RE.test(clause)) return null;

  const foundVerb = findUnprotectedZhVerb(clause);
  if (!foundVerb || foundVerb.index === 0) return null;

  const leftRaw = clause.slice(0, foundVerb.index).trim();
  const rightRaw = clause
    .slice(foundVerb.index + foundVerb.verb.length)
    .replace(/^[ \t:：]+/, "")
    .replace(/[。！？；，,.!?;:\s]+$/, "")
    .trim();
  const newValue = stripOuterQuotes(rightRaw).text.trim();
  if (!leftRaw || !newValue || newValue.length > 100) return null;

  // Strip optional leading `原`/`当前`
  const leftClean = leftRaw.replace(/^(?:当前|目前|原|该|此)(?:的)?/, "").trim();

  // Case 1: `负责人由 Iris 改为 Noura` / `预算从 73 改为 19`
  const fromMatch = /^([\u4e00-\u9fffA-Za-z0-9_-]{1,16})[ \t]*(?:从|由)[ \t]*(.+)$/.exec(leftClean);
  if (fromMatch) {
    const field = fromMatch[1]!.trim();
    const oldValue = stripOuterQuotes(fromMatch[2]!).text.trim();
    if (field && oldValue && !FIELD_UPDATE_FORBIDDEN_FIELD_RE.test(field)) {
      return {
        kind: "field_update",
        field,
        normalizedField: normalizeFieldKey(field),
        oldValue,
        newValue,
        rawClause: clause,
        ...(targetScopeHint ? { targetScopeHint } : {}),
      };
    }
  }

  // Case 2: `负责人改为周宁` / `预算改为 19`
  if (
    /^[\u4e00-\u9fffA-Za-z0-9_-]{1,16}$/.test(leftClean) &&
    !FIELD_UPDATE_FORBIDDEN_FIELD_RE.test(leftClean)
  ) {
    return {
      kind: "field_update",
      field: leftClean,
      normalizedField: normalizeFieldKey(leftClean),
      newValue,
      rawClause: clause,
      ...(targetScopeHint ? { targetScopeHint } : {}),
    };
  }

  // Case 3: Quoted left side without `把/将` (e.g. `“负责人为 Iris”改为“负责人为 Noura”`)
  const quotedLeft = scanQuotedSegment(leftRaw, 0);
  if (quotedLeft && quotedLeft.nextIdx === leftRaw.length) {
    const oldText = quotedLeft.inner.replace(/[。！？；，,.!?;:\s]+$/, "").trim();
    if (oldText && normalizeMatchKey(oldText) !== normalizeMatchKey(newValue)) {
      return {
        kind: "replace",
        oldText,
        newText: newValue,
        rawClause: clause,
        ...(targetScopeHint ? { targetScopeHint } : {}),
      };
    }
  }

  return null;
}

function parseEnCorrection(
  clause: string,
  targetScopeHint?: string,
): CorrectionOperation | null {
  // 1. Quoted replace/change/update: `Replace "owner is Iris" with "owner is Noura"` / `Change “owner: Iris” to “owner: Noura”`
  const enReplaceLead =
    /^(?:please[ \t]+)?(?:replace|change|update|correct|substitute)[ \t]+(?:(?:the[ \t]+)?(?:constraint|rule|goal|requirement)[ \t]+)?/i.exec(
      clause,
    );
  if (enReplaceLead) {
    const quotedOld = scanQuotedSegment(clause, enReplaceLead[0]!.length);
    if (quotedOld) {
      const afterOld = clause.slice(quotedOld.nextIdx);
      const bridge = /^[ \t]+(?:with|to|into|by)[ \t]+/i.exec(afterOld);
      if (bridge) {
        const rest = afterOld.slice(bridge[0]!.length).trim();
        const quotedNew = scanQuotedSegment(rest, 0);
        const newText = (
          quotedNew ? quotedNew.inner : stripOuterQuotes(rest.replace(/[.!?;,\s]+$/, "")).text
        ).trim();
        const oldText = quotedOld.inner.replace(/[.!?;,\s]+$/, "").trim();
        if (oldText && newText && normalizeMatchKey(oldText) !== normalizeMatchKey(newText)) {
          return {
            kind: "replace",
            oldText,
            newText,
            rawClause: clause,
            ...(targetScopeHint ? { targetScopeHint } : {}),
          };
        }
      }
    }
  }

  // 2. Quoted negation: `Not "owner is Iris", but "owner is Noura"`
  const enNotLead = /^not[ \t]+/i.exec(clause);
  if (enNotLead) {
    const quotedOld = scanQuotedSegment(clause, enNotLead[0]!.length);
    if (quotedOld) {
      const afterOld = clause.slice(quotedOld.nextIdx);
      const bridge = /^[ \t]*,?[ \t]*(?:but|instead)[ \t]+/i.exec(afterOld);
      if (bridge) {
        const rest = afterOld.slice(bridge[0]!.length).trim();
        const quotedNew = scanQuotedSegment(rest, 0);
        if (quotedNew) {
          const oldText = quotedOld.inner.replace(/[.!?;,\s]+$/, "").trim();
          const newText = quotedNew.inner.replace(/[.!?;,\s]+$/, "").trim();
          if (oldText && newText && normalizeMatchKey(oldText) !== normalizeMatchKey(newText)) {
            return {
              kind: "replace",
              oldText,
              newText,
              rawClause: clause,
              ...(targetScopeHint ? { targetScopeHint } : {}),
            };
          }
        }
      }
    }
  }

  // 3. Explicit `change/update <field> from <old> to <new>`
  const enFromTo =
    /^(?:please[ \t]+)?(?:change|update|correct)[ \t]+(?:the[ \t]+)?([A-Za-z][A-Za-z0-9 _-]{1,28}?)[ \t]+from[ \t]+(.+?)[ \t]+to[ \t]+(.+)$/i.exec(
      clause,
    );
  if (enFromTo) {
    const field = enFromTo[1]!.trim();
    const firstWord = field.split(/\s+/)[0]!;
    const oldValue = stripOuterQuotes(enFromTo[2]!).text.trim();
    const newValue = stripOuterQuotes(enFromTo[3]!.replace(/[.!?;,\s]+$/, "")).text.trim();
    if (
      field &&
      oldValue &&
      newValue &&
      !FIELD_UPDATE_FORBIDDEN_FIELD_RE.test(firstWord) &&
      normalizeMatchKey(oldValue) !== normalizeMatchKey(newValue)
    ) {
      return {
        kind: "field_update",
        field,
        normalizedField: normalizeFieldKey(field),
        oldValue,
        newValue,
        rawClause: clause,
        ...(targetScopeHint ? { targetScopeHint } : {}),
      };
    }
  }

  return null;
}

function parseSingleCorrectionClause(
  clause: string,
  targetScopeHint?: string,
): CorrectionOperation | null {
  const trimmed = clause.trim();
  if (!trimmed || trimmed.length > 260) return null;
  if (CONDITIONAL_LEAD_RE.test(trimmed) || KEEP_UNCHANGED_RE.test(trimmed)) return null;

  return (
    parseZhBaReplace(trimmed, targetScopeHint) ??
    parseZhNegationReplace(trimmed, targetScopeHint) ??
    parseZhFieldUpdate(trimmed, targetScopeHint) ??
    parseEnCorrection(trimmed, targetScopeHint)
  );
}

/**
 * Extracts explicit correction operations from a single clause.
 * Handles Chinese/ASCII quotes, `更正...：...` headers with comma-separated
 * updates, `把“X”改为“Y”`, `不是“X”，而是“Y”`, `负责人改为周宁`, and English forms.
 */
export function extractCorrectionsFromClause(
  rawClause: string,
  sep = "",
  defaultScopeHint?: string,
): CorrectionOperation[] {
  const clause = rawClause.trim();
  if (!clause) return [];
  if (sep === "?" || sep === "？" || clause.endsWith("?") || clause.endsWith("？")) {
    return [];
  }
  if (CONDITIONAL_LEAD_RE.test(clause)) {
    return [];
  }

  // Check for explicit Chinese correction header (`更正海棠项目：...`, `更正：...`, `修正：...`)
  const zhHeader = ZH_CORRECTION_HEADER_RE.exec(clause);
  if (zhHeader) {
    let scopeHint = defaultScopeHint;
    const scopeExtract = ZH_CORRECTION_SCOPE_EXTRACT_RE.exec(clause);
    if (scopeExtract && scopeExtract[1]) {
      const name = stripOuterQuotes(scopeExtract[1]).text.trim();
      const prefix = scopeExtract[2] ? "project" : "task";
      if (name) scopeHint = normalizeScopeSlug(prefix, name);
    }

    const body = clause.slice(zhHeader[0]!.length).trim();
    if (!body) return [];

    // Check labeled typed correction: `更正：约束：负责人为 Noura`
    const labeled = stripDirectiveLabelPrefix(body);
    if (labeled.labelKind && labeled.body) {
      const kv = parseKeyValueClause(labeled.body);
      return [
        {
          kind: "typed_correction",
          targetKind: labeled.labelKind,
          content: labeled.body,
          ...(kv
            ? { field: kv.field, normalizedField: kv.normalizedField, newValue: kv.value }
            : {}),
          rawClause: clause,
          ...(scopeHint ? { targetScopeHint: scopeHint } : {}),
        },
      ];
    }

    // Parse comma sub-clauses inside a correction header (`负责人改为周宁，预算保持不变`)
    const subClauses = splitCommaSubclauses(body);
    const ops: CorrectionOperation[] = [];
    for (const sub of subClauses) {
      if (KEEP_UNCHANGED_RE.test(sub.text)) continue;
      const parsed = parseSingleCorrectionClause(sub.text, scopeHint);
      if (parsed) {
        ops.push(parsed);
        continue;
      }
      // Fallback inside explicit `更正：` header: `更正：负责人为 Noura`
      const kv = parseKeyValueClause(sub.text);
      if (kv) {
        ops.push({
          kind: "field_update",
          field: kv.field,
          normalizedField: kv.normalizedField,
          newValue: kv.value,
          rawClause: clause,
          ...(scopeHint ? { targetScopeHint: scopeHint } : {}),
        });
      }
    }
    return ops;
  }

  // Check for explicit English correction header (`Correction: ...`, `Update constraint: ...`)
  const enHeader = EN_CORRECTION_HEADER_RE.exec(clause);
  if (enHeader) {
    let scopeHint = defaultScopeHint;
    if (enHeader[1]) {
      scopeHint = normalizeScopeSlug("task", enHeader[1]);
    }
    const body = clause.slice(enHeader[0]!.length).trim();
    if (!body) return [];
    const labeled = stripDirectiveLabelPrefix(body);
    if (labeled.labelKind && labeled.body) {
      const kv = parseKeyValueClause(labeled.body);
      return [
        {
          kind: "typed_correction",
          targetKind: labeled.labelKind,
          content: labeled.body,
          ...(kv
            ? { field: kv.field, normalizedField: kv.normalizedField, newValue: kv.value }
            : {}),
          rawClause: clause,
          ...(scopeHint ? { targetScopeHint: scopeHint } : {}),
        },
      ];
    }
    const direct = parseSingleCorrectionClause(body, scopeHint);
    if (direct) return [direct];
    const kv = parseKeyValueClause(body);
    if (kv) {
      return [
        {
          kind: "field_update",
          field: kv.field,
          normalizedField: kv.normalizedField,
          newValue: kv.value,
          rawClause: clause,
          ...(scopeHint ? { targetScopeHint: scopeHint } : {}),
        },
      ];
    }
    return [];
  }

  const single = parseSingleCorrectionClause(clause, defaultScopeHint);
  if (single) return [single];

  // Check if comma-separated clauses inside a single sentence contain a `把...改为...` or `不是...而是...` or `field改为val`
  if (clause.includes("，") || clause.includes(",")) {
    const subs = splitCommaSubclauses(clause);
    if (subs.length > 1) {
      const ops: CorrectionOperation[] = [];
      for (const sub of subs) {
        if (KEEP_UNCHANGED_RE.test(sub.text)) continue;
        const parsed = parseSingleCorrectionClause(sub.text, defaultScopeHint);
        if (parsed) ops.push(parsed);
      }
      if (ops.length > 0) return ops;
    }
  }

  return [];
}

/**
 * Extracts all explicit correction operations across a full utterance
 * (splitting on semicolons and sentence boundaries with ZERO length threshold).
 */
export function extractCorrections(text: string): CorrectionOperation[] {
  const clauses = splitDirectiveClauses(text);
  const out: CorrectionOperation[] = [];
  let scopeHint: string | undefined;

  for (const c of clauses) {
    const sw = extractTaskSwitch(c.text);
    if (sw) {
      scopeHint = sw.scope;
      continue;
    }
    out.push(...extractCorrectionsFromClause(c.text, c.sep, scopeHint));
  }
  return out;
}

/**
 * Decomposes a user utterance into task switches, explicit corrections,
 * structured directives (`goal` / `constraint` / `decision`), and residual
 * clauses, splitting on semicolons (`；`/`;`) and sentence enders with ZERO
 * length threshold and full Chinese/ASCII quote protection.
 */
export function decomposeDirectiveUtterance(text: string): DecomposedUtterance {
  const clauses = splitDirectiveClauses(text);
  let switchedScope: string | undefined;
  let switchedTaskName: string | undefined;
  let isReturnSwitch: boolean | undefined;
  const corrections: CorrectionOperation[] = [];
  const directives: ExtractedDirective[] = [];
  const residualClauses: string[] = [];
  let hasStructuredSemantics = false;

  for (const clause of clauses) {
    const raw = clause.text;
    if (!raw) continue;

    // 1. Task / project switch
    const sw = extractTaskSwitch(raw);
    if (sw) {
      switchedScope = sw.scope;
      switchedTaskName = sw.name;
      isReturnSwitch = sw.isReturn;
      hasStructuredSemantics = true;
      continue;
    }

    // 2. Explicit correction(s)
    const corrOps = extractCorrectionsFromClause(raw, clause.sep, switchedScope);
    if (corrOps.length > 0) {
      corrections.push(...corrOps);
      hasStructuredSemantics = true;
      continue;
    }

    // 3. Explicit labeled directive (`目标：...`, `约束：...`, `决策：...`, `Constraint: ...`)
    const labeled = stripDirectiveLabelPrefix(raw);
    if (labeled.labelKind && labeled.body) {
      // Check if labeled directive itself contains multiple comma-separated KV constraints
      // e.g. `约束：负责人为 Iris，预算为 73`
      const subs = splitCommaSubclauses(labeled.body);
      if (subs.length > 1 && subs.every((s) => parseKeyValueClause(s.text) !== null)) {
        for (const sub of subs) {
          const kv = parseKeyValueClause(sub.text)!;
          directives.push({
            kind: labeled.labelKind,
            content: sub.text,
            rawClause: raw,
            attributeKey: kv.normalizedField,
          });
        }
      } else {
        const kv = parseKeyValueClause(labeled.body);
        directives.push({
          kind: labeled.labelKind,
          content: labeled.body,
          rawClause: raw,
          ...(kv ? { attributeKey: kv.normalizedField } : {}),
        });
      }
      hasStructuredSemantics = true;
      continue;
    }

    // 4. Turn-local acknowledgement noise (`仅回复收到`, `Reply only "Received"`)
    if (isPureTurnLocalAck(raw)) {
      continue;
    }

    // 5. Natural constraint clause (`不得部署生产`, `只读文档`, `仅限 staging-eu 环境`)
    //    Only promote when utterance already has structured context (e.g. semicolon-joined with task/goal/constraint)
    if (hasStructuredSemantics && NATURAL_CONSTRAINT_RE.test(raw) && !raw.endsWith("?") && !raw.endsWith("？")) {
      const kv = parseKeyValueClause(raw);
      directives.push({
        kind: "constraint",
        content: raw,
        rawClause: raw,
        ...(kv ? { attributeKey: kv.normalizedField } : {}),
      });
      continue;
    }

    // 6. Comma-separated KV assertions following a task/project switch
    //    e.g. `海棠项目立项。负责人为林岚，预算为73万元。`
    if (switchedScope && !raw.endsWith("?") && !raw.endsWith("？")) {
      const subs = splitCommaSubclauses(raw);
      if (subs.length >= 1 && subs.every((s) => parseKeyValueClause(s.text) !== null)) {
        for (const sub of subs) {
          const kv = parseKeyValueClause(sub.text)!;
          directives.push({
            kind: "constraint",
            content: sub.text,
            rawClause: raw,
            attributeKey: kv.normalizedField,
          });
        }
        hasStructuredSemantics = true;
        continue;
      }
    }

    residualClauses.push(raw);
  }

  return {
    clauses,
    ...(switchedScope ? { switchedScope, switchedTaskName, isReturnSwitch } : {}),
    corrections,
    directives,
    residualClauses,
    hasStructuredSemantics,
  };
}

/**
 * Strictly O(N) search for a literal match in `haystack` respecting ASCII word
 * boundaries on ends that start/end with `[A-Za-z0-9_]`, while tolerating
 * optional single-space differences adjacent to CJK characters (e.g.
 * `"负责人为 Iris"` matching `"负责人为Iris"`).
 */
function findFlexibleBoundaryMatch(
  haystack: string,
  needle: string,
): { start: number; end: number } | null {
  const nClean = stripOuterQuotes(needle).text.trim();
  if (!nClean) return null;

  // Build normalized haystack -> original index map (strictly O(N))
  const normChars: string[] = [];
  const origIdx: number[] = [];
  for (let i = 0; i < haystack.length; i++) {
    const ch = haystack[i]!;
    if (isWhitespaceChar(ch)) {
      const prevCjk = i > 0 && isCjkCode(haystack.charCodeAt(i - 1));
      const nextCjk = i + 1 < haystack.length && isCjkCode(haystack.charCodeAt(i + 1));
      if (prevCjk || nextCjk) continue;
      if (normChars.length > 0 && normChars[normChars.length - 1] === " ") continue;
      normChars.push(" ");
      origIdx.push(i);
    } else {
      normChars.push(ch.toLowerCase());
      origIdx.push(i);
    }
  }

  const normNeedle = normalizeMatchKey(nClean);
  if (!normNeedle) return null;

  const normHaystack = normChars.join("");
  const checkLeft = isAsciiWordCode(normNeedle.charCodeAt(0));
  const checkRight = isAsciiWordCode(normNeedle.charCodeAt(normNeedle.length - 1));

  let pos = 0;
  let foundStart = -1;
  let foundEnd = -1;
  let matchCount = 0;

  while (pos <= normHaystack.length - normNeedle.length) {
    const idx = normHaystack.indexOf(normNeedle, pos);
    if (idx < 0) break;
    const origStart = origIdx[idx]!;
    const origEnd = origIdx[idx + normNeedle.length - 1]! + 1;
    const leftOk =
      !checkLeft || origStart === 0 || !isAsciiWordCode(haystack.charCodeAt(origStart - 1));
    const rightOk =
      !checkRight ||
      origEnd >= haystack.length ||
      !isAsciiWordCode(haystack.charCodeAt(origEnd));
    if (leftOk && rightOk) {
      foundStart = origStart;
      foundEnd = origEnd;
      matchCount++;
      if (matchCount > 1) break;
    }
    pos = idx + 1;
  }

  return matchCount === 1 ? { start: foundStart, end: foundEnd } : null;
}

function spliceLiteral(text: string, start: number, end: number, replacement: string): string {
  return text.slice(0, start) + replacement + text.slice(end);
}

function applySingleReplaceToText(
  content: string,
  oldText: string,
  newText: string,
): { applied: boolean; content: string; tier: 0 | 1 | 2 | 3 | 4 } {
  const oldStripped = stripDirectiveLabelPrefix(stripOuterQuotes(oldText).text);
  const oldNorm = normalizeMatchKey(oldStripped.body);
  const oldFullNorm = normalizeMatchKey(oldText);
  if (!oldNorm) return { applied: false, content, tier: 0 };

  const newClean = stripOuterQuotes(newText).text.trim();
  if (!newClean) return { applied: false, content, tier: 0 };

  // Tier 1: Whole-node normalized equality (with or without directive label prefix)
  const wholeTrim = content.trim();
  const wholeLabel = stripDirectiveLabelPrefix(wholeTrim);
  if (
    normalizeMatchKey(wholeTrim) === oldFullNorm ||
    normalizeMatchKey(wholeLabel.body) === oldNorm
  ) {
    const newHasLabel = stripDirectiveLabelPrefix(newClean).prefixLen > 0;
    const updated =
      wholeLabel.prefixLen > 0 && !newHasLabel
        ? `${wholeTrim.slice(0, wholeLabel.prefixLen)}${newClean}`
        : newClean;
    return { applied: true, content: updated, tier: 1 };
  }

  // Tier 2: Clause-level (semicolon/sentence) or comma-subclause match inside a compound node
  const clauses = splitDirectiveClauses(content);
  for (const clause of clauses) {
    const clauseLabel = stripDirectiveLabelPrefix(clause.text);
    if (
      normalizeMatchKey(clause.text) === oldFullNorm ||
      normalizeMatchKey(clauseLabel.body) === oldNorm
    ) {
      const newHasLabel = stripDirectiveLabelPrefix(newClean).prefixLen > 0;
      const replaceStart =
        clauseLabel.prefixLen > 0 && !newHasLabel
          ? clause.start + clauseLabel.prefixLen
          : clause.start;
      return {
        applied: true,
        content: spliceLiteral(content, replaceStart, clause.end, newClean),
        tier: 2,
      };
    }

    // Check comma sub-clauses inside this clause (e.g. `负责人为林岚，预算为73万元`)
    const bodyStart = clause.start + clauseLabel.prefixLen;
    const bodyText = content.slice(bodyStart, clause.end);
    if (bodyText.includes("，") || bodyText.includes(",") || bodyText.includes("、")) {
      const subs = splitCommaSubclauses(bodyText, bodyStart);
      for (const sub of subs) {
        if (
          normalizeMatchKey(sub.text) === oldFullNorm ||
          normalizeMatchKey(sub.text) === oldNorm
        ) {
          return {
            applied: true,
            content: spliceLiteral(content, sub.start, sub.end, newClean),
            tier: 2,
          };
        }
      }
    }
  }

  // Tier 3: Structured key-value match (handles separator mismatch, e.g. `负责人：Iris` vs `负责人为 Iris`)
  const oldKv = parseKeyValueClause(oldStripped.body);
  const newKv = parseKeyValueClause(stripDirectiveLabelPrefix(newClean).body);
  if (oldKv && newKv && oldKv.normalizedField === newKv.normalizedField) {
    const kvRes = applyFieldUpdateToText(content, oldKv.field, oldKv.normalizedField, newKv.value, oldKv.value);
    if (kvRes.applied) {
      return { applied: true, content: kvRes.content, tier: 3 };
    }
  }

  // Tier 4: Boundary-safe literal phrase replacement (only for non-trivial oldText)
  const hasCjk = Array.from(oldStripped.body).some((c) => isCjkCode(c.charCodeAt(0)));
  const minLen = hasCjk ? 2 : 3;
  if (oldStripped.body.length >= minLen) {
    const match = findFlexibleBoundaryMatch(content, oldStripped.body);
    if (match) {
      return {
        applied: true,
        content: spliceLiteral(content, match.start, match.end, newClean),
        tier: 4,
      };
    }
  }

  return { applied: false, content, tier: 0 };
}

function applyFieldUpdateToText(
  content: string,
  _field: string,
  normalizedField: string,
  newValue: string,
  oldValue?: string,
): { applied: boolean; content: string; tier: 0 | 1 | 2 | 3 } {
  const targetOldNorm = oldValue ? normalizeMatchKey(oldValue) : undefined;
  const targetNewNorm = normalizeMatchKey(newValue);
  const clauses = splitDirectiveClauses(content);

  for (const clause of clauses) {
    const clauseLabel = stripDirectiveLabelPrefix(clause.text);
    const rawBodyStart = clause.start + clauseLabel.prefixLen;
    const bodyTrimmed = trimSpan(content, rawBodyStart, clause.end);
    const bodyText = content.slice(bodyTrimmed.start, bodyTrimmed.end);

    const candidates =
      bodyText.includes("，") || bodyText.includes(",") || bodyText.includes("、")
        ? splitCommaSubclauses(bodyText, bodyTrimmed.start)
        : [{ text: bodyText, start: bodyTrimmed.start, end: bodyTrimmed.end, sep: "" }];

    for (const cand of candidates) {
      const kv = parseKeyValueClause(cand.text);
      if (!kv) continue;
      if (kv.normalizedField !== normalizedField) continue;
      if (targetOldNorm && normalizeMatchKey(kv.value) !== targetOldNorm) continue;
      // Avoid churning a Zone 1 node when it already holds the exact target value
      if (normalizeMatchKey(kv.value) === targetNewNorm) continue;
      const valStart = cand.start + kv.valueStart;
      const valEnd = cand.start + kv.valueEnd;
      return {
        applied: true,
        content: spliceLiteral(content, valStart, valEnd, newValue),
        tier: clauses.length === 1 && candidates.length === 1 ? 1 : 3,
      };
    }
  }

  return { applied: false, content, tier: 0 };
}

/**
 * Attempts to apply one or more correction operations to a candidate active node's
 * content. Preserves unrelated clauses in compound nodes and never uses regex
 * replacement strings (100% immune to `$&` / `$$` injection).
 */
export function applyCorrectionsToNodeContent(
  nodeContent: string,
  corrections: readonly CorrectionOperation[],
  nodeKind?: string,
): PatchNodeContentResult {
  let current = nodeContent;
  let matchedCount = 0;
  let bestTier: 0 | 1 | 2 | 3 | 4 = 0;

  const recordTier = (tier: 1 | 2 | 3 | 4) => {
    if (bestTier === 0 || tier < bestTier) bestTier = tier;
  };

  for (const op of corrections) {
    if (op.kind === "replace") {
      const res = applySingleReplaceToText(current, op.oldText, op.newText);
      if (res.applied && res.tier !== 0) {
        current = res.content;
        matchedCount++;
        recordTier(res.tier);
      }
    } else if (op.kind === "field_update") {
      const res = applyFieldUpdateToText(
        current,
        op.field,
        op.normalizedField,
        op.newValue,
        op.oldValue,
      );
      if (res.applied && res.tier !== 0) {
        current = res.content;
        matchedCount++;
        recordTier(res.tier);
      }
    } else if (op.kind === "typed_correction") {
      if (op.field && op.normalizedField && op.newValue) {
        const res = applyFieldUpdateToText(
          current,
          op.field,
          op.normalizedField,
          op.newValue,
        );
        if (res.applied && res.tier !== 0) {
          current = res.content;
          matchedCount++;
          recordTier(res.tier);
          continue;
        }
      }
      // If no KV field, only supersede a matching typed node when explicitly targeting same kind
      if (nodeKind && nodeKind === op.targetKind) {
        const wholeLabel = stripDirectiveLabelPrefix(current.trim());
        const updated =
          wholeLabel.prefixLen > 0
            ? `${current.trim().slice(0, wholeLabel.prefixLen)}${op.content}`
            : op.content;
        if (normalizeMatchKey(updated) !== normalizeMatchKey(current)) {
          current = updated;
          matchedCount++;
          recordTier(3);
        }
      }
    }
  }

  return {
    applied: matchedCount > 0,
    content: current,
    matchedCount,
    bestTier,
  };
}

/**
 * Formats a standalone declarative text for a correction operation when no
 * prior node was matched (so the replacement assertion is preserved cleanly
 * without stale old values).
 */
export function formatStandaloneCorrectionContent(op: CorrectionOperation): string {
  if (op.kind === "replace") {
    return op.newText;
  }
  if (op.kind === "field_update") {
    const isCjkField = Array.from(op.field).some((c) => isCjkCode(c.charCodeAt(0)));
    return isCjkField ? `${op.field}为${op.newValue}` : `${op.field}: ${op.newValue}`;
  }
  return op.content;
}
