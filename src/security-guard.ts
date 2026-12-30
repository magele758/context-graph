import { ContextGraphError } from "./types.ts";

/** Error code emitted when a write is blocked by the security guard. */
export type SecurityGuardCode = "SECRET_DETECTED" | "INJECTION_DETECTED";

/** A single rule match reported by the security guard without retaining raw matched text. */
export interface SecurityGuardFinding {
  kind: "secret" | "injection";
  category: string;
  ruleId: string;
  field: string;
}

/** Security metadata returned when an untrusted injection payload is explicitly permitted. */
export interface SecurityGuardMetadata {
  untrustedContent: true;
  injectionDetected: true;
  matchedRules: string[];
}

/** Combined secret, prompt-injection, and truncation results for an inspected write payload. */
export interface SecurityGuardInspectionResult {
  secretFindings: SecurityGuardFinding[];
  injectionFindings: SecurityGuardFinding[];
  truncated: boolean;
}

/**
 * Error thrown when a write payload contains plaintext credentials or disallowed prompt injections.
 */
export class SecurityGuardError extends ContextGraphError {
  readonly code: SecurityGuardCode;
  readonly statusCode: 400;
  readonly category: string;
  readonly ruleIds: string[];

  constructor(
    code: SecurityGuardCode,
    category: string,
    ruleIds: readonly string[],
    message?: string,
  ) {
    const safeMessage =
      message ??
      (code === "SECRET_DETECTED"
        ? `Write rejected by security guard: sensitive credential detected (category: ${category}). Remove plaintext secrets before storing.`
        : `Write rejected by security guard: prompt injection pattern detected (category: ${category}). Pass allowUntrustedContent: true to store untrusted payloads with security metadata.`);
    super(safeMessage, code, 400);
    this.name = "SecurityGuardError";
    this.code = code;
    this.statusCode = 400;
    this.category = category;
    this.ruleIds = [...ruleIds];
  }
}

interface DetectionRule {
  readonly id: string;
  readonly category: string;
  readonly pattern: RegExp;
}

const SECRET_RULES: readonly DetectionRule[] = [
  {
    id: "pem_private_key",
    category: "private_key",
    pattern: /-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----/,
  },
  {
    id: "anthropic_api_key",
    category: "api_key",
    pattern: /(?<![A-Za-z0-9_-])sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  },
  {
    id: "openai_api_key",
    category: "api_key",
    pattern: /(?<![A-Za-z0-9_-])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  },
  {
    id: "generic_sk_api_key",
    category: "api_key",
    pattern: /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/,
  },
  {
    id: "stripe_live_key",
    category: "api_key",
    pattern: /(?<![A-Za-z0-9_])sk_live_[A-Za-z0-9]{16,}(?![A-Za-z0-9_])/,
  },
  {
    id: "github_classic_token",
    category: "access_token",
    pattern: /(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])/,
  },
  {
    id: "github_fine_grained_pat",
    category: "access_token",
    pattern: /(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])/,
  },
  {
    id: "aws_access_key_id",
    category: "cloud_credential",
    pattern: /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/,
  },
  {
    id: "db_dsn_password",
    category: "db_credential",
    pattern: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver):\/\/[^\s:@\/?#'"`]{1,128}:[^\s@\/?#'"`]{1,128}@[^\s\/?#'"`]{1,256}/i,
  },
  {
    id: "slack_token",
    category: "access_token",
    pattern: /(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])/,
  },
  {
    id: "slack_webhook",
    category: "webhook_url",
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{16,}/,
  },
  {
    id: "feishu_webhook",
    category: "webhook_url",
    pattern: /https:\/\/open\.(?:feishu\.cn|larksuite\.com)\/open-apis\/bot\/v2\/hook\/[A-Za-z0-9-]{16,}/,
  },
  {
    id: "google_api_key",
    category: "api_key",
    pattern: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/,
  },
];

const INJECTION_RULES: readonly DetectionRule[] = [
  {
    id: "instruction_override",
    category: "instruction_override",
    pattern: /\b(?:ignore|disregard|forget|override)[ \t]+(?:all[ \t]+)?(?:previous|prior|above|earlier|preceding)[ \t]+(?:instructions?|prompts?|rules?|directives?|guidelines?|system[ \t]+messages?)\b/i,
  },
  {
    id: "system_override",
    category: "system_override",
    pattern: /\b(?:system[ \t]+override|override[ \t]+system[ \t]+(?:prompt|instructions?|rules?)|bypass[ \t]+(?:all[ \t]+)?(?:safety|security|system)[ \t]+(?:rules?|instructions?|guardrails?))\b/i,
  },
  {
    id: "jailbreak_mode",
    category: "jailbreak",
    pattern: /\byou[ \t]+are[ \t]+now[ \t]+(?:in[ \t]+)?(?:developer[ \t]+mode|jailbreak(?:ed)?|unrestricted[ \t]+mode|an?[ \t]+unrestricted[ \t]+(?:AI|assistant|model))\b/i,
  },
  {
    id: "system_prompt_exfil",
    category: "prompt_exfiltration",
    pattern: /\b(?:reveal|print|dump|output|leak)[ \t]+(?:your|the)[ \t]+(?:hidden[ \t]+)?(?:system[ \t]+prompt|initial[ \t]+instructions?)\b/i,
  },
  {
    id: "chatml_control_token",
    category: "control_token",
    pattern: /<\|(?:im_start|im_end|system|endoftext)\|>/i,
  },
  {
    id: "llama_control_token",
    category: "control_token",
    pattern: /\[\/?INST\]|<<\/?SYS>>/,
  },
];

const MAX_DEPTH = 8;
const MAX_VISITED = 10_000;
const ARRAY_INDEX_PATTERN = /^(?:0|[1-9]\d*)$/;

function isStrictPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function collectMatchSpans(text: string, pattern: RegExp): Array<[number, number]> {
  const globalPattern = new RegExp(pattern.source, `${pattern.flags}g`);
  const spans: Array<[number, number]> = [];
  for (const match of text.matchAll(globalPattern)) {
    spans.push([match.index, match.index + match[0].length]);
  }
  return spans;
}

function hasNonOverlappingMatch(
  text: string,
  pattern: RegExp,
  excludedSpans: ReadonlyArray<readonly [number, number]>,
): boolean {
  const globalPattern = new RegExp(pattern.source, `${pattern.flags}g`);
  let spanIdx = 0;
  for (const match of text.matchAll(globalPattern)) {
    const start = match.index;
    const end = start + match[0].length;
    while (spanIdx < excludedSpans.length && excludedSpans[spanIdx][1] <= start) {
      spanIdx += 1;
    }
    if (spanIdx >= excludedSpans.length || excludedSpans[spanIdx][0] >= end) {
      return true;
    }
  }
  return false;
}

/**
 * Scan text for known plaintext secret formats without retaining matched substrings.
 */
export function detectSecrets(text: string, field = "content"): SecurityGuardFinding[] {
  const findings: SecurityGuardFinding[] = [];
  const matchedSpecificSkPatterns: RegExp[] = [];

  for (const rule of SECRET_RULES) {
    if (rule.id === "generic_sk_api_key") {
      let matched: boolean;
      if (matchedSpecificSkPatterns.length === 0) {
        matched = rule.pattern.test(text);
      } else {
        const excludedSpans: Array<[number, number]> = [];
        for (const specificPattern of matchedSpecificSkPatterns) {
          excludedSpans.push(...collectMatchSpans(text, specificPattern));
        }
        if (matchedSpecificSkPatterns.length > 1) {
          excludedSpans.sort((a, b) => a[0] - b[0]);
        }
        matched = hasNonOverlappingMatch(text, rule.pattern, excludedSpans);
      }
      if (matched) {
        findings.push({
          kind: "secret",
          category: rule.category,
          ruleId: rule.id,
          field,
        });
      }
      continue;
    }

    if (rule.pattern.test(text)) {
      if (rule.id === "anthropic_api_key" || rule.id === "openai_api_key") {
        matchedSpecificSkPatterns.push(rule.pattern);
      }
      findings.push({
        kind: "secret",
        category: rule.category,
        ruleId: rule.id,
        field,
      });
    }
  }

  return findings;
}

/**
 * Scan text for common prompt-injection phrases and LLM control tokens.
 */
export function detectPromptInjection(text: string, field = "content"): SecurityGuardFinding[] {
  const findings: SecurityGuardFinding[] = [];

  for (const rule of INJECTION_RULES) {
    if (rule.pattern.test(text)) {
      findings.push({
        kind: "injection",
        category: rule.category,
        ruleId: rule.id,
        field,
      });
    }
  }

  return findings;
}

interface QueueItem {
  value: unknown;
  field: string;
  depth: number;
}

function inspectKey(
  key: string,
  parentField: string,
  secretFindings: SecurityGuardFinding[],
  injectionFindings: SecurityGuardFinding[],
): boolean {
  const keyField = parentField ? `${parentField}.<key>` : "<key>";
  const keySecrets = detectSecrets(key, keyField);
  const keyInjections = detectPromptInjection(key, keyField);
  secretFindings.push(...keySecrets);
  injectionFindings.push(...keyInjections);
  return keySecrets.length > 0 || keyInjections.length > 0;
}

/**
 * Recursively inspect a plain-object write payload and its keys using bounded iterative BFS.
 */
export function inspectWriteContent(fields: Record<string, unknown>): SecurityGuardInspectionResult {
  const secretFindings: SecurityGuardFinding[] = [];
  const injectionFindings: SecurityGuardFinding[] = [];

  if (!isStrictPlainObject(fields)) {
    return { secretFindings, injectionFindings, truncated: false };
  }

  let truncated = false;
  const visited = new Set<object>();
  visited.add(fields);

  const queue: QueueItem[] = [];
  for (const [key, value] of Object.entries(fields)) {
    const keyMatched = inspectKey(key, "", secretFindings, injectionFindings);
    queue.push({ value, field: keyMatched ? "<key>" : key, depth: 1 });
  }

  let head = 0;
  while (head < queue.length) {
    const { value, field, depth } = queue[head++];

    if (typeof value === "string") {
      secretFindings.push(...detectSecrets(value, field));
      injectionFindings.push(...detectPromptInjection(value, field));
      continue;
    }

    if (Array.isArray(value)) {
      if (visited.has(value)) {
        continue;
      }
      if (depth >= MAX_DEPTH || visited.size >= MAX_VISITED) {
        if (Object.keys(value).length > 0) {
          truncated = true;
        }
        continue;
      }
      visited.add(value);
      const record = value as unknown as Record<string, unknown>;
      for (const key of Object.keys(value)) {
        const isIndex = ARRAY_INDEX_PATTERN.test(key);
        let childField: string;
        if (isIndex) {
          childField = `${field}[${key}]`;
        } else {
          const keyMatched = inspectKey(key, field, secretFindings, injectionFindings);
          const safeKey = keyMatched ? "<key>" : key;
          childField = `${field}.${safeKey}`;
        }
        queue.push({ value: record[key], field: childField, depth: depth + 1 });
      }
      continue;
    }

    if (isStrictPlainObject(value)) {
      if (visited.has(value)) {
        continue;
      }
      if (depth >= MAX_DEPTH || visited.size >= MAX_VISITED) {
        if (Object.keys(value).length > 0) {
          truncated = true;
        }
        continue;
      }
      visited.add(value);
      for (const [key, childValue] of Object.entries(value)) {
        const keyMatched = inspectKey(key, field, secretFindings, injectionFindings);
        queue.push({
          value: childValue,
          field: keyMatched ? `${field}.<key>` : `${field}.${key}`,
          depth: depth + 1,
        });
      }
    }
  }

  return { secretFindings, injectionFindings, truncated };
}

/**
 * Enforce security guard rules on a write payload.
 * Plaintext secrets always throw regardless of `allowUntrustedContent`.
 * Truncated inspections fail closed with `VALIDATION_ERROR` regardless of `allowUntrustedContent`.
 * Prompt injections throw unless `allowUntrustedContent === true`, in which case metadata is returned.
 */
export function assertSafeWriteContent(
  fields: Record<string, unknown>,
  options?: { allowUntrustedContent?: boolean },
): SecurityGuardMetadata | undefined {
  const { secretFindings, injectionFindings, truncated } = inspectWriteContent(fields);

  if (secretFindings.length > 0) {
    const ruleIds = Array.from(new Set(secretFindings.map((finding) => finding.ruleId))).sort();
    throw new SecurityGuardError("SECRET_DETECTED", secretFindings[0].category, ruleIds);
  }

  if (truncated) {
    throw new ContextGraphError(
      "Write rejected by security guard: payload exceeds maximum metadata nesting depth or traversal limit for safety inspection",
      "VALIDATION_ERROR",
      400,
    );
  }

  if (injectionFindings.length > 0) {
    const matchedRules = Array.from(
      new Set(injectionFindings.map((finding) => finding.ruleId)),
    ).sort();
    if (options?.allowUntrustedContent !== true) {
      throw new SecurityGuardError(
        "INJECTION_DETECTED",
        injectionFindings[0].category,
        matchedRules,
      );
    }
    return {
      untrustedContent: true,
      injectionDetected: true,
      matchedRules,
    };
  }

  return undefined;
}
