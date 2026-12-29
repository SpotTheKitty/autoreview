import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

// Updating the CI package pin requires an explicit decision about saved-home support.
// A missing help line on an arbitrary vendor cannot qualify a refusal.
export function verifyStockKeyringVendor(vendor, home, env) {
  const lock = JSON.parse(readFileSync(new URL("../qualification-packages/package-lock.json", import.meta.url)));
  const pin = lock.packages["node_modules/@openai/codex"].version;
  assert.equal(pin, "0.179.0", "review the keyring expectation for the new Codex pin");
  const options = { cwd: home, env: { ...env, CODEX_HOME: home }, encoding: "utf8", timeout: 15000 };
  assert.equal(execFileSync(vendor, ["--version"], options).trim(), "codex-cli " + pin);
  const help = execFileSync(vendor, ["exec", "--help"], options);
  assert.match(help, /^Usage: codex exec\b/m);
  assert.match(help, /^\s*--ephemeral(?:\s|$)/m);
  assert.doesNotMatch(help, /^\s*--ignore-user-instructions(?:\s|$)/m);
  return pin;
}

export function checkSavedKeyringLogin(vendor, home, env) {
  // Query only the disposable login. Keep the producer's masked identity out of logs.
  const result = spawnSync(vendor, ["login", "status"], {
    cwd: home, env, encoding: "utf8", timeout: 15000,
  });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, "saved fixture login unavailable");
  assert.ok(result.stderr.split(/\r?\n/).includes("API key configured - fixture-***yring"),
    "saved fixture login changed");
}

export function checkKeyringRefusal(result) {
  assert.equal(result.code, 1, result.diagnostic);
  assert.ok(result.status, "refused review did not write a fresh terminal status");
  assert.equal(result.status.status, "reviewer_unavailable");
  assert.equal(result.status.reason, "codex_home_instructions_unsupported");
  assert.equal(result.status.report_produced, false);
  assert.equal(result.status.reviewer_exit_code, null);
  assert.equal(result.status.timed_out, false);
  assert.match(result.diagnostic, /--ignore-user-instructions/);
}
