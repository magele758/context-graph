import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  canonicalizeIsoTimestamp,
  compareTimestamps,
  computeValidToFromTtl,
  hasPrivateOrDeniedScope,
  isNodeVisibleToScopes,
  isValidIsoTimestamp,
  parseTimestampMs,
  resolveAclPolicy,
  scopeMatchesPattern,
  validateTtlOptions,
} from "./acl.ts";
import { ContextGraphError } from "./types.ts";

function aclTest(name: string, run: () => void) {
  it(name, () => {
    const keys = ["CG_PRIVATE_SCOPES", "CG_DENY_SCOPES", "CG_STRICT_CODING_AGENT_MODE"];
    const saved = keys.map((key) => [key, process.env[key]] as const);
    try {
      for (const key of keys) delete process.env[key];
      run();
    } finally {
      for (const [key, value] of saved) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });
}

const node = (...aclScopes: string[]) => ({ aclScopes });

describe("domain ACL", () => {
  aclTest("normalizes environment lists and merges private scopes into strict denies once", () => {
    process.env.CG_PRIVATE_SCOPES = "";
    process.env.CG_DENY_SCOPES = "";
    assert.deepEqual(resolveAclPolicy(), {
      privateScopes: ["personal:private"], denyScopes: [], strictCodingAgentMode: false, effectiveDenyScopes: [],
    });
    process.env.CG_PRIVATE_SCOPES = " team:secret, ,team:secret, personal:* ";
    process.env.CG_DENY_SCOPES = " ops:*,team:secret,, ops:* ";
    for (const flag of ["1", "true", "yes", "on", " YES "]) {
      process.env.CG_STRICT_CODING_AGENT_MODE = flag;
      assert.deepEqual(resolveAclPolicy(), {
        privateScopes: ["team:secret", "personal:*"],
        denyScopes: ["ops:*", "team:secret"],
        strictCodingAgentMode: true,
        effectiveDenyScopes: ["ops:*", "team:secret", "personal:*"],
      });
    }
    process.env.CG_STRICT_CODING_AGENT_MODE = "false";
    assert.deepEqual(resolveAclPolicy().effectiveDenyScopes, ["ops:*", "team:secret"]);
    assert.equal(isNodeVisibleToScopes(node("team:secret")), false);
    assert.equal(isNodeVisibleToScopes(node("personal:work"), ["personal:work"]), true);
  });

  aclTest("overrides environment settings independently, including false and empty lists", () => {
    process.env.CG_PRIVATE_SCOPES = "team:secret";
    process.env.CG_DENY_SCOPES = "ops:*";
    process.env.CG_STRICT_CODING_AGENT_MODE = "1";
    assert.deepEqual(resolveAclPolicy({ privateScopes: [" coding:* ", "", "coding:*"] }).effectiveDenyScopes,
      ["ops:*", "coding:*"]);
    assert.deepEqual(resolveAclPolicy({
      privateScopes: [], denyScopes: [" team:core ", " ", "team:core"], strictCodingAgentMode: false,
    }), {
      privateScopes: [], denyScopes: ["team:core"], strictCodingAgentMode: false, effectiveDenyScopes: ["team:core"],
    });
    assert.deepEqual(resolveAclPolicy({ denyScopes: [] }).effectiveDenyScopes, ["team:secret"]);
  });

  it("matches exact names, global grants and nonempty domain suffixes only", () => {
    assert.equal(scopeMatchesPattern("team:core", "team:core"), true);
    assert.equal(scopeMatchesPattern("team:core", "team:secret"), false);
    assert.equal(scopeMatchesPattern("*", "ops:fleet"), true);
    assert.equal(scopeMatchesPattern("ops:*", "ops:fleet"), true);
    assert.equal(scopeMatchesPattern("coding:*", "coding:context-graph"), true);
    for (const target of ["coding", "coding:", "codingx:app", "ops:fleet"]) {
      assert.equal(scopeMatchesPattern("coding:*", target), false, target);
    }
    assert.equal(scopeMatchesPattern(":*", ":app"), false);
    assert.equal(scopeMatchesPattern("coding*", "coding:app"), false);
  });

  aclTest("keeps public and legacy access while filtering explicit viewers in either direction", () => {
    assert.equal(isNodeVisibleToScopes(node(), [], { denyScopes: ["*"] }), true);
    assert.equal(hasPrivateOrDeniedScope(node()), false);
    for (const scope of ["coding:context-graph", "ops:fleet", "team:core", "team:secret"]) {
      const item = node(scope);
      assert.equal(hasPrivateOrDeniedScope(item), false);
      assert.equal(isNodeVisibleToScopes(item), true);
      assert.equal(isNodeVisibleToScopes(item, []), false);
      assert.equal(isNodeVisibleToScopes(item, [scope]), true);
      assert.equal(isNodeVisibleToScopes(item, ["*"]), true);
      const pattern = scope.split(":")[0] + ":*";
      assert.equal(isNodeVisibleToScopes(item, [pattern]), true);
      assert.equal(isNodeVisibleToScopes(node(pattern), [scope]), true);
    }
    assert.equal(isNodeVisibleToScopes(node("team:secret"), ["team:core"]), false);
    assert.equal(isNodeVisibleToScopes(node("ops:fleet", "coding:app"), ["team:core", "coding:*"]), true);
  });

  aclTest("requires each concrete private grant even alongside an ordinary matching scope", () => {
    for (const item of [node("personal:private"), node("coding:app", "personal:private")]) {
      assert.equal(hasPrivateOrDeniedScope(item), true);
      for (const viewer of [undefined, [], ["personal:*"], ["coding:app"], ["coding:*", "personal:*"]]) {
        assert.equal(isNodeVisibleToScopes(item, viewer), false);
      }
      assert.equal(isNodeVisibleToScopes(item, ["personal:private"]), true);
      assert.equal(isNodeVisibleToScopes(item, ["*"]), true);
    }
    const policy = resolveAclPolicy({ privateScopes: ["personal:*"] });
    const item = node("personal:private", "personal:work");
    assert.equal(hasPrivateOrDeniedScope(node("personal:work"), policy), true);
    assert.equal(isNodeVisibleToScopes(item, ["personal:private", "personal:*"], policy), false);
    assert.equal(isNodeVisibleToScopes(item, ["personal:private", "personal:work"], policy), true);
    assert.equal(isNodeVisibleToScopes(item, ["*"], policy), true);
  });

  aclTest("hard denies override omission, exact access, global access and unrelated grants", () => {
    process.env.CG_STRICT_CODING_AGENT_MODE = "1";
    process.env.CG_DENY_SCOPES = "ops:*";
    for (const scope of ["personal:private", "ops:fleet"]) {
      const item = node("coding:app", scope);
      assert.equal(hasPrivateOrDeniedScope(item), true);
      for (const viewer of [undefined, [scope], ["*"], ["coding:app", scope]]) {
        assert.equal(isNodeVisibleToScopes(item, viewer), false);
      }
    }
    const item = node("personal:private", "team:secret");
    const policy = { strictCodingAgentMode: false, denyScopes: ["team:secret"] };
    assert.equal(isNodeVisibleToScopes(item, ["*"], policy), false);
    assert.equal(isNodeVisibleToScopes(item, ["*"], { ...policy, denyScopes: [] }), true);
  });
});

function expectValidation(run: () => unknown, message?: string) {
  assert.throws(run, (error: unknown) => {
    assert.ok(error instanceof ContextGraphError);
    assert.equal(error.code, "VALIDATION_ERROR");
    assert.equal(error.statusCode, 400);
    if (message !== undefined) assert.equal(error.message, message);
    return true;
  });
}

describe("UTC timestamps", () => {
  it("canonicalizes dates, fractions and both offset directions across calendar boundaries", () => {
    for (const [input, expected] of [
      ["2024-02-29", "2024-02-29T00:00:00.000Z"],
      ["2000-02-29T23:59:59.1Z", "2000-02-29T23:59:59.100Z"],
      ["2026-01-01T00:15:00+05:30", "2025-12-31T18:45:00.000Z"],
      ["2024-02-29T23:30:00.123-01:00", "2024-03-01T00:30:00.123Z"],
    ]) {
      assert.equal(isValidIsoTimestamp(input), true, input);
      assert.equal(canonicalizeIsoTimestamp(input, "validFrom"), expected);
    }
  });

  it("rejects malformed, impossible or unzoned instants rather than rolling them forward", () => {
    for (const input of [
      "", "2024-2-01", "2024-00-01", "2024-13-01", "2024-01-00", "2024-02-31", "2023-02-29",
      "1900-02-29", "2024-04-31T01:00:00Z", "2026-01-01T00:00:00", "2026-01-01T24:00:00Z",
      "2026-01-01T12:60:00Z", "2026-01-01T12:00:60Z", "2026-01-01T00:00:00+25:00",
      "2026-01-01T00:00:00-03:60", "2026-01-01T00:00:00+0800", "2026-01-01T00:00:00Zextra",
    ]) {
      assert.equal(isValidIsoTimestamp(input), false, input);
      expectValidation(() => canonicalizeIsoTimestamp(input, "validFrom"));
    }
    for (const input of [null, undefined, 0, true]) {
      expectValidation(() => canonicalizeIsoTimestamp(input, "validTo"));
    }
  });

  it("compares instants with naive timestamps in UTC and falls back to lexical order", () => {
    assert.equal(parseTimestampMs("2026-01-01"), Date.UTC(2026, 0, 1));
    assert.equal(parseTimestampMs("2026-01-01T13:45:00.456"), Date.UTC(2026, 0, 1, 13, 45, 0, 456));
    assert.equal(compareTimestamps("2026-01-01T00:00:00", "2025-12-31T19:00:00-05:00"), 0);
    assert.ok(compareTimestamps("2026-01-01T01:00:00+02:00", "2026-01-01") < 0);
    assert.ok(compareTimestamps("2026-01-01", "2026-01-01T01:00:00+02:00") > 0);
    assert.ok(compareTimestamps("alpha", "beta") < 0);
    assert.ok(compareTimestamps("unknown", "2026-01-01") > 0);
    assert.equal(compareTimestamps("unknown", "unknown"), 0);
  });
});

describe("TTL", () => {
  const start = "2024-02-29T23:59:59.750Z";

  it("distinguishes no expiration from fractional seconds or days", () => {
    assert.equal(validateTtlOptions(undefined, undefined), undefined);
    assert.equal(computeValidToFromTtl(start, undefined, undefined), null);
    assert.equal(validateTtlOptions(0.5, undefined), 500);
    assert.equal(computeValidToFromTtl(start, 0.5, undefined), "2024-03-01T00:00:00.250Z");
    assert.equal(validateTtlOptions(undefined, 0.25), 21_600_000);
    assert.equal(computeValidToFromTtl(start, undefined, 0.25), "2024-03-01T05:59:59.750Z");
  });

  it("rejects invalid values in either unit and mutually exclusive options", () => {
    for (const value of [0, -1, NaN, Infinity, "1", true, null]) {
      expectValidation(() => validateTtlOptions(value, undefined), "'ttlSeconds' must be a positive finite number");
      expectValidation(() => validateTtlOptions(undefined, value), "'ttlDays' must be a positive finite number");
    }
    const message = "Specify at most one of 'ttlSeconds' or 'ttlDays'";
    expectValidation(() => validateTtlOptions(1, 1), message);
    expectValidation(() => computeValidToFromTtl(start, 1, 1), message);
  });

  it("reports both numeric overflow and finite targets outside the Date range", () => {
    const message = "TTL produces a validTo timestamp outside supported UTC ISO range (year <= 9999)";
    expectValidation(() => computeValidToFromTtl(start, Number.MAX_VALUE, undefined), message);
    expectValidation(() => computeValidToFromTtl(start, undefined, 100_000_000), message);
  });

  it("enforces the canonical 4-digit ISO year-9999 boundary", () => {
    const message = "TTL produces a validTo timestamp outside supported UTC ISO range (year <= 9999)";
    expectValidation(() => computeValidToFromTtl("9999-12-31T23:59:59.000Z", 2, undefined), message);
    expectValidation(() => computeValidToFromTtl("9999-12-31T23:59:59.000Z", 1, undefined), message);
    expectValidation(() => computeValidToFromTtl("9999-12-31T00:00:00.000Z", undefined, 1), message);

    const lastSecond = computeValidToFromTtl("9999-12-31T23:59:58.000Z", 1, undefined);
    assert.equal(lastSecond, "9999-12-31T23:59:59.000Z");
    assert.equal(isValidIsoTimestamp(lastSecond), true);
    assert.equal(canonicalizeIsoTimestamp(lastSecond, "validTo"), "9999-12-31T23:59:59.000Z");

    const lastMillisecond = computeValidToFromTtl("9999-12-31T23:59:59.000Z", 0.999, undefined);
    assert.equal(lastMillisecond, "9999-12-31T23:59:59.999Z");
    assert.equal(canonicalizeIsoTimestamp(lastMillisecond, "validTo"), "9999-12-31T23:59:59.999Z");
  });
});
