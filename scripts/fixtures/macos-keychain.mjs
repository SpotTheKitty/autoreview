import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { finishFixture } from "./qualification.mjs";

function keychainPaths(stdout) {
  // security prints literal quoted paths, or <NULL> for an unset domain.
  const text = stdout.trim();
  if (!text || text === "<NULL>") return [];
  return text.split(/\r?\n/).map((line) => {
    const path = line.trim();
    assert.ok(path.startsWith('"') && path.endsWith('"'), "unexpected keychain path");
    return path.slice(1, -1);
  });
}

// The injected domain driver lets tests model Security.framework without ever
// changing the test machine's keychains. Only the hosted wrapper runs security.
export async function withKeychainDomain(home, exercise, { run, mkdir, exists }) {
  // DLDBListCFPref.cpp:280-315 ignores failed preference writes. The private
  // parent must exist before selecting the fixture keychain for the real login.
  mkdir(join(home, "Library", "Preferences"), { recursive: true, mode: 0o700 });
  const checked = (args) => {
    const result = run(args);
    if (result.error) throw result.error;
    assert.equal(result.signal, null, "security command interrupted");
    return result;
  };
  const security = (...args) => {
    const result = checked(args);
    assert.equal(result.status, 0, "security " + args[0] + " failed: " + result.stderr.trim());
    return result.stdout;
  };
  const defaultKeychain = () => {
    const result = checked(["default-keychain", "-d", "user"]);
    if (result.status === 0) return keychainPaths(result.stdout);
    assert.ok(Number.isInteger(result.status) && result.status > 0);
    assert.equal(result.stdout.trim(), "");
    assert.match(result.stderr, /default keychain could not be found/i);
    return [];
  };
  const search = keychainPaths(security("list-keychains", "-d", "user"));
  const previous = defaultKeychain();
  assert.ok(previous.length <= 1);
  const fixture = join(home, "fixture.keychain-db");
  const password = "public-fixture-password";
  assert.equal(exists(fixture), false, "fixture keychain already exists");
  let primaryError;
  try {
    security("create-keychain", "-p", password, fixture);
    security("list-keychains", "-d", "user", "-s", fixture, ...search);
    security("default-keychain", "-d", "user", "-s", fixture);
    security("unlock-keychain", "-p", password, fixture);
    assert.deepEqual(defaultKeychain(), [fixture], "fixture default was not selected");
    assert.deepEqual(
      keychainPaths(security("list-keychains", "-d", "user")),
      [fixture, ...search],
      "fixture search list was not selected",
    );
    return await exercise();
  } catch (error) {
    primaryError = error;
    throw error;
  } finally {
    await finishFixture(primaryError, [
      () =>
        previous.length ? security("default-keychain", "-d", "user", "-s", previous[0]) : undefined,
      // StorageManager.cpp:945-961 clears a deleted default. An empty -s does
      // not express this operation and fails on runners with no prior default.
      () => security("delete-keychain", fixture),
      () => security("list-keychains", "-d", "user", "-s", ...search),
      () => assert.deepEqual(defaultKeychain(), previous, "prior default was not restored"),
      () =>
        assert.deepEqual(
          keychainPaths(security("list-keychains", "-d", "user")),
          search,
          "prior search list was not restored",
        ),
      () => assert.equal(exists(fixture), false, "fixture keychain was not deleted"),
    ]);
  }
}

// Compare only the two synthetic homes. Codex status can print part of the key,
// and security prints a path, so neither subprocess stream belongs in a receipt.
export function inspectKeyringHomes(vendor, store, env, reviewerHome, run) {
  const fixture = join(env.HOME, "fixture.keychain-db");
  const result = {};
  for (const [role, home] of [["operator", env.HOME], ["reviewer", reviewerHome]]) {
    const options = {
      cwd: env.HOME, env: { ...env, HOME: home, USERPROFILE: home }, encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"], timeout: 3000, maxBuffer: 65536,
    };
    const selected = run("/usr/bin/security", ["default-keychain", "-d", "user"], options);
    const status = run(vendor, ["-c", `cli_auth_credentials_store="${store}"`, "login", "status"], options);
    let selection = "unknown";
    if (selected.status === 0) {
      const path = selected.stdout.trim();
      if (path === `"${fixture}"`) selection = "fixture";
      else if (!path || path === "<NULL>") selection = "unset";
      else if (path.startsWith('"') && path.endsWith('"')) selection = "other";
    } else if (selected.status > 0 && /default keychain could not be found/i.test(selected.stderr)) {
      selection = "unset";
    }
    let login = "unknown";
    if (status.status === 0 && /^API key configured - /m.test(status.stderr)) login = "api-key";
    else if (status.status === 1 && /^Not logged in\r?$/m.test(status.stderr)) login = "logged-out";
    result[role] = { default_keychain: selection, login };
  }
  return result;
}

// Stock Codex can qualify the producer's Keychain selection before an integrated
// review checks for personal-guide suppression. All three launches use one seed.
export async function compareProducerHomes({ env, reviewerHome, origin, run, publish }) {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.ok(env.CODEX_HOME === join(env.HOME, ".codex") && env.HOME !== reviewerHome);
  assert.ok(!env.CODEX_API_KEY && !env.OPENAI_API_KEY);
  const failed = [];
  for (const store of ["keyring", "auto"]) {
    const configs = [
      `openai_base_url=${JSON.stringify(origin + "/v1")}`,
      `chatgpt_base_url=${JSON.stringify(origin + "/backend-api/")}`,
      `cli_auth_credentials_store="${store}"`,
      'approval_policy="never"', 'web_search="disabled"', "analytics.enabled=false", "features.plugins=false",
      "features.hooks=false", "features.shell_snapshot=false", "allow_login_shell=false",
      'shell_environment_policy.inherit="core"', "shell_environment_policy.experimental_use_profile=false",
      `shell_environment_policy.set.HOME=${JSON.stringify(reviewerHome)}`,
      `shell_environment_policy.set.USERPROFILE=${JSON.stringify(reviewerHome)}`,
    ];
    const args = [...configs.flatMap(value => ["-c", value]), "exec", "--ignore-user-config",
      "--ignore-rules", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only",
      "--model", "gpt-5.4", "--", "Read the environment requested by the fixture."];
    for (const phase of ["private-first", "operator", "private-last"]) {
      const operator = phase === "operator";
      const home = operator ? env.HOME : reviewerHome;
      const receipt = { store, phase, absent: 0, matched: 0, unexpected: 0, private_tool_home: false };
      const reply = (authorization, input) => {
        if (authorization !== "Bearer fixture-os-keyring") {
          if (authorization === undefined) receipt.absent++;
          else receipt.unexpected++;
          return null;
        }
        if (++receipt.matched === 1) {
          return { type: "function_call", id: "fc_home", name: "exec_command", call_id: "home",
            arguments: JSON.stringify({ cmd: 'printf "%s\\n" "$HOME" "$USERPROFILE"', login: false, yield_time_ms: 30000 }) };
        }
        const output = input.find(item => item.type === "function_call_output" && item.call_id === "home")?.output;
        const lines = typeof output === "string" ? output.trimEnd().split(/\r?\n/) : [];
        receipt.private_tool_home = lines.includes("Process exited with code 0") &&
          lines.at(-2) === reviewerHome && lines.at(-1) === reviewerHome;
        return { type: "message", role: "assistant", id: "msg_home",
          content: [{ type: "output_text", text: "done" }] };
      };
      const exit = await run(args, { ...env, HOME: home, USERPROFILE: home }, reply);
      publish({ ...receipt, exit: exit === 0 ? "success" : Number.isInteger(exit) ? "failure" : "interrupted" });
      assert.ok(receipt.unexpected === 0, "unexpected producer identity");
      const qualified = operator
        ? exit === 0 && receipt.matched === 2 && receipt.absent === 0 && receipt.private_tool_home
        : Number.isInteger(exit) && exit !== 0 && receipt.absent > 0 && receipt.matched === 0;
      if (!qualified) failed.push(store + "/" + phase);
    }
  }
  assert.ok(failed.length === 0, "unqualified producer control: " + failed.join(", "));
}

// A GitHub-hosted macOS runner can start without a default login keychain.
export async function withHostedKeychain(home, env, exercise) {
  if (process.platform !== "darwin") return exercise();
  assert.ok(
    process.env.GITHUB_ACTIONS === "true" && process.env.RUNNER_ENVIRONMENT === "github-hosted",
    "macOS keyring qualification requires an isolated GitHub-hosted runner",
  );
  assert.equal(env.HOME, home);
  assert.equal(env.CODEX_HOME, join(home, ".codex"));
  const options = { env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 15000 };
  const inspectHomes = (vendor, store, reviewerHome) =>
    inspectKeyringHomes(vendor, store, env, reviewerHome, spawnSync);
  return withKeychainDomain(home, () => exercise(inspectHomes), {
    run: (args) => spawnSync("/usr/bin/security", args, options),
    mkdir: mkdirSync,
    exists: existsSync,
  });
}
