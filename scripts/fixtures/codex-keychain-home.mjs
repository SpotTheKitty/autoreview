import assert from "node:assert/strict";
import { mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const marker = "external-keychain-profile-canary";

export function plantKeychainCanaries(home, profile) {
  for (const [directory, kind] of [[join(home, ".agents", "skills"), "home-skill"], [join(profile, "skills"), "profile-skill"]]) {
    const name = marker + "-" + kind;
    const skill = join(directory, name);
    mkdirSync(skill, { recursive: true });
    writeFileSync(join(skill, "SKILL.md"),
      `---\nname: ${name}\ndescription: ${name}\n---\n${name}\n`);
  }
}

export function keychainConfig(store) {
  // A valid optional route causes the ordinary login status precheck. Its
  // command must never run while the saved synthetic identity is selected.
  return `cli_auth_credentials_store="${store}"
developer_instructions="${marker}-config"
model_provider="keychain_fixture"
[model_providers.keychain_fixture]
name="unused"
base_url="https://127.0.0.1:1/unused"
wire_api="responses"
[model_providers.keychain_fixture.auth]
command="/usr/bin/false"
`;
}

// The installed CLI performs an ordinary, read-only model shell call. Only
// compare its HOME to the private runtime path already known to the fixture.
export function privateShellItem(request, root, checkKeychain) {
  const body = JSON.stringify(request);
  const observed = [...new Set([...body.matchAll(/external-keychain-profile-canary-([a-z-]+)/g)].map(match => match[1]))];
  assert.ok(!body.includes(marker), "external profile reached model: " + observed.join(", "));
  const callId = "private-shell-home";
  const result = request.input.find(item => item.type === "function_call_output" && item.call_id === callId);
  if (result) {
    const runtime = readFileSync(join(root, "runtime"), "utf8");
    const output = typeof result.output === "string" ? result.output : JSON.stringify(result.output);
    assert.match(output, /exited with code 0/i);
    const privateHome = output.split(/\r?\n/).some(line => line.trim() === join(runtime, "home"));
    assert.ok(privateHome, "model shell did not report the private review HOME");
    if (checkKeychain) {
      const receipt = join(root, "ready");
      assert.equal(readFileSync(receipt, "utf8"), "status+private-shell-home");
      writeFileSync(receipt, "status+private-shell-home+model-private-home");
    }
    return null;
  }
  return {
    type: "function_call", id: "fc_home", name: "exec_command", call_id: callId,
    arguments: JSON.stringify({ cmd: 'printf "%s\\n" "$HOME"', login: false, yield_time_ms: 30000 }),
  };
}

export async function qualifyKeychainHome({home, repo, env, review, requests}) {
  const root = dirname(home);
  const profile = join(root, "separate-codex-home");
  const selected = join(root, "selected-keychain-home");
  mkdirSync(profile);
  symlinkSync(home, selected);
  plantKeychainCanaries(home, profile);
  const config = join(profile, "config.toml");
  const receipt = join(root, "ready");
  const overrides = { HOME: selected, CODEX_HOME: profile };
  const run = kind => review(kind, [], false, undefined, repo, overrides);
  for (const store of ["keyring", "auto"]) {
    writeFileSync(config, keychainConfig(store));
    const before = requests();
    const result = await run("login-mac-" + store);
    assert.equal(result.code, 0, result.diagnostic);
    const proof = readFileSync(receipt, "utf8");
    assert.equal(proof, "status+private-shell-home+model-private-home");
    console.log(store + " synthetic context: " + proof);
    assert.equal(requests(), before + 2, "expected shell call then final report");
  }
  // Rebind the saved HOME alias during the uncredentialed --version probe.
  // The status process must never open the changed domain.
  const before = requests();
  const rebound = await run("login-mac-rebound");
  assert.notEqual(rebound.code, 0);
  assert.equal(rebound.status.reason, "configuration_changed", rebound.diagnostic);
  assert.equal(requests(), before);
  assert.equal(readFileSync(receipt, "utf8"), "rebound");
  rmSync(selected);
  assert.equal(env.HOME, home);
  console.log("Codex sandbox used the private shell home. A rebound HOME stopped before status.");
  // Codex 0.179.0 has a separate global instructions provider. Keep this
  // assertion independent of the positive, instruction-free login profiles.
  writeFileSync(join(profile, "AGENTS.md"), marker + "-global");
  symlinkSync(home, selected);
  const global = await run("login-mac-auto");
  assert.equal(global.code, 0, global.diagnostic);
  rmSync(selected);
}
