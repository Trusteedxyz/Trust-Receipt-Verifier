/**
 * Freshness check for conformance vectors.
 *
 * A vector that declares `freshness_expired: true` (TC-007) must verify as
 * valid AND report `freshness.expired === true`. A verifier that verifies it
 * but drops the freshness report would silently pass a plain "valid" check.
 */
export type FreshnessExpectation = { freshness_expired?: boolean };
export type FreshnessResult = {
  freshness?: { expired: boolean } | undefined;
};

/** Returns an error message, or undefined when the expectation is met. */
export function checkFreshnessExpectation(
  entry: FreshnessExpectation,
  result: FreshnessResult
): string | undefined {
  if (entry.freshness_expired === undefined) return undefined;
  if (result.freshness === undefined) {
    return "expected freshness.expired to be reported but freshness is absent";
  }
  return result.freshness.expired === entry.freshness_expired
    ? undefined
    : `expected freshness.expired=${entry.freshness_expired} but got ${result.freshness.expired}`;
}
