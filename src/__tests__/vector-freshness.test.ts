import { describe, expect, it } from "vitest";
import { checkFreshnessExpectation } from "../vector-freshness.js";

describe("checkFreshnessExpectation", () => {
  it("does nothing for vectors without freshness_expired", () => {
    expect(checkFreshnessExpectation({}, {})).toBeUndefined();
  });

  it("passes when the verifier reports freshness.expired=true", () => {
    expect(
      checkFreshnessExpectation(
        { freshness_expired: true },
        { freshness: { expired: true } }
      )
    ).toBeUndefined();
  });

  it("fails when the freshness report is missing", () => {
    expect(checkFreshnessExpectation({ freshness_expired: true }, {})).toMatch(
      /absent/
    );
  });

  it("fails when freshness.expired is false", () => {
    expect(
      checkFreshnessExpectation(
        { freshness_expired: true },
        { freshness: { expired: false } }
      )
    ).toMatch(/got false/);
  });
});
