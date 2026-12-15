import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

// The CLI resolves test-vectors/ two levels above dist/bin, so it is built into
// a throwaway <pkg>/.cli-conformance-*/dist with a test-vectors symlink next to it.
const sandbox = mkdtempSync(join(PKG_DIR, ".cli-conformance-"));

afterAll(() => rmSync(sandbox, { recursive: true, force: true }));

describe("CLI `conformance` and TC-007", () => {
  it("checks that TC-007 reports freshness.expired=true (no refreshed timestamps)", () => {
    symlinkSync(join(PKG_DIR, "test-vectors"), join(sandbox, "test-vectors"));
    const build = spawnSync(
      "npx",
      [
        "tsc",
        "-p",
        join(PKG_DIR, "tsconfig.cli.json"),
        "--outDir",
        join(sandbox, "dist"),
      ],
      { encoding: "utf-8", cwd: PKG_DIR, timeout: 120_000 }
    );
    expect(build.status, build.stdout + build.stderr).toBe(0);

    const r = spawnSync(
      "node",
      [join(sandbox, "dist/bin/trust-receipt.js"), "conformance"],
      { encoding: "utf-8", cwd: PKG_DIR, timeout: 60_000 }
    );
    expect(r.stderr).not.toMatch(/✗/);
    expect(r.stdout).toMatch(/✓ TC-007 — valid, freshness\.expired=true/);
    expect(r.stdout).toMatch(/10\/10 conformance vectors passed/);
    expect(r.status).toBe(0);
  }, 200_000);
});
