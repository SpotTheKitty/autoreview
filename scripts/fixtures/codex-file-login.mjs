import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { assertShellToolsDisabled } from "./qualification.mjs";

// All identities and endpoints belong to this loopback fixture. The installed
// CLI still owns policy lookup, refresh locking and credential replacement.
const segment = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const head = segment({ alg: "HS256", typ: "JWT" });
const payload = segment({
  "https://api.openai.com/auth": {
    chatgpt_plan_type: "enterprise",
    chatgpt_account_id: "fixture-workspace",
  },
});
const signature = createHmac("sha256", "local mock issuer")
  .update(head + "." + payload)
  .digest("base64url");
const idToken = [head, payload, signature].join(".");

async function replyWhileLocked(shim, reply) {
  const holder = spawn(shim, ["hold-file-login"], { stdio: ["pipe", "pipe", "inherit"], timeout: 15000 });
  const exited = once(holder, "exit");
  try {
    const [data] = await Promise.race([
      once(holder.stdout, "data"),
      exited.then(() => { throw new Error("unable to establish the shared Codex file lock"); }),
    ]);
    assert.equal(data.toString().trim(), "held");
    await reply();
  } finally {
    if (holder.exitCode === null && holder.signalCode === null) holder.stdin.end("x");
    const [code] = await exited;
    assert.equal(code, 0, "Codex file lock witness failed");
  }
}

export async function loginEndpoints(req, res, state) {
  if (req.url === "/oauth/token") {
    assert.equal(req.method, "POST");
    state.refresh++;
    const reply = () => {
      const finished = once(res, "finish");
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({
        id_token: idToken,
        access_token: "fixture-refreshed",
        refresh_token: "fixture-rotated",
      }));
      return finished;
    };
    if (state.lockWitness) await replyWhileLocked(state.lockWitness, reply);
    else await reply();
    return true;
  }
  if (req.url === "/backend-api/wham/config/bundle") {
    assert.equal(req.method, "GET");
    assert.equal(req.headers["chatgpt-account-id"], "fixture-workspace");
    assert.ok(
      ["Bearer fixture-workspace-token", "Bearer fixture-refreshed"].includes(
        req.headers.authorization,
      ),
    );
    state.policy++;
    const managed = state.deny
      ? [
          {
            id: "fixture",
            name: "Workspace network",
            contents: "[application.network]\nenabled = true",
          },
        ]
      : [];
    res
      .writeHead(200, { "Content-Type": "application/json" })
      .end(JSON.stringify({ requirements_toml: { enterprise_managed: managed } }));
    return true;
  }
  return false;
}

export async function qualifyFileLogin({ env, home, repo, review, jsonPath, state, vendor, requests, shim, proxyUrl }) {
  const external = join(home, ".codex");
  mkdirSync(external);
  const auth = join(external, "auth.json"),
    config = join(external, "config.toml");
  const save = (v) => writeFileSync(auth, JSON.stringify(v), { mode: 0o600 });
  const callerInstructions = join(repo, "AGENTS.md");
  const marker = "file-login-private-instruction-canary";
  writeFileSync(callerInstructions, marker + "-checkout", { flag: "wx" });
  try {
    // The untracked checkout guide is outside the selected commit. The profile
    // override appears after inference starts, before the POSIX shell follow-up.
    writeFileSync(join(external, "AGENTS.md"), marker + "-profile", { flag: "wx" });
    let observed = 0;
    state.checkInstructions = (request) => {
      assert.ok(!JSON.stringify(request).includes(marker), "file-backed review included personal instructions");
      if (++observed === 1) {
        writeFileSync(join(external, "AGENTS.override.md"), marker + "-refresh", { flag: "wx" });
      }
    };
    save({ OPENAI_API_KEY: "fixture-file" });
    writeFileSync(config, 'cli_auth_credentials_store="file"\nforced_login_method="api"\n');
    delete env.CODEX_API_KEY;
    const beforeFile = requests();
    let result = await review("login-file");
    assert.equal(result.code, 0, result.diagnostic);
    assert.equal(requests() - beforeFile, process.platform === "win32" ? 1 : 2);
    const fileConfig = readFileSync(config, "utf8");
    const noProxy = "127.0.0.1,localhost,autoreview-proxy-control.invalid";
    const proxyEnv = { HTTP_PROXY: proxyUrl, http_proxy: proxyUrl, NO_PROXY: noProxy, no_proxy: noProxy };
    const checkGuides = state.checkInstructions;
    for (const enabled of [true, false]) {
      writeFileSync(config, fileConfig + `features.respect_system_proxy = ${enabled}\nfeatures.system_proxy_fallback = false\n`);
      const before = requests();
      result = await review("login-file-proxy-" + (enabled ? "enabled" : "disabled"), [], false, undefined, repo, proxyEnv);
      assert.equal(result.code, 0, result.diagnostic);
      assert.ok(!result.diagnostic.includes("fixture-proxy-token"));
      assert.ok(!readFileSync(jsonPath, "utf8").includes("fixture-proxy-token"));
      const shellFollowup = enabled && process.platform !== "win32";
      assert.equal(requests(), before + (shellFollowup ? 2 : 1));
    }
    const priorProxyReport = readFileSync(jsonPath);
    state.checkInstructions = request => {
      checkGuides(request);
      writeFileSync(config, fileConfig + "features.respect_system_proxy = false\nfeatures.system_proxy_fallback = true\n");
    };
    result = await review("login-file-proxy-disabled", [], false, undefined, repo, proxyEnv);
    assert.equal(result.status.reason, "configuration_changed", result.diagnostic);
    assert.deepEqual(readFileSync(jsonPath), priorProxyReport);
    const beforeMalformed = requests();
    result = await review("login-file-proxy-disabled", [], false, undefined, repo, { ...proxyEnv, HTTP_PROXY: "http://fixture:private-fixture-value@proxy.invalid/path" });
    assert.notEqual(result.code, 0);
    assert.equal(requests(), beforeMalformed);
    assert.ok(!result.diagnostic.includes("private-fixture-value"));
    assert.deepEqual(readFileSync(jsonPath), priorProxyReport);
    let changeRestriction = false, restrictedRequests = 0;
    state.checkInstructions = request => {
      checkGuides(request);
      assertShellToolsDisabled(request);
      restrictedRequests++;
      if (changeRestriction) writeFileSync(config, fileConfig);
    };
    writeFileSync(config, fileConfig + "features.shell_tool = false\n");
    result = await review("login-file-restricted");
    assert.equal(result.code, 0, result.diagnostic);
    const restrictedReport = readFileSync(jsonPath);
    changeRestriction = true;
    result = await review("login-file-restricted");
    assert.equal(result.code, 1, result.diagnostic);
    assert.equal(result.status.reason, "configuration_changed");
    assert.deepEqual(readFileSync(jsonPath), restrictedReport);
    assert.equal(restrictedRequests, 2);
    state.checkInstructions = checkGuides;
    env.CODEX_API_KEY = "fixture";
    result = await review("login-both");
    assert.equal(result.code, 0, result.diagnostic);
    const previous = readFileSync(jsonPath);
    writeFileSync(
      config,
      'cli_auth_credentials_store="file"\nforced_chatgpt_workspace_id=["fixture-workspace"]\n',
    );
    save({
      auth_mode: "chatgpt",
      tokens: {
        id_token: idToken,
        access_token: "fixture-workspace-token",
        refresh_token: "fixture-refresh",
        account_id: "fixture-workspace",
      },
      last_refresh: "2099-01-01T00:00:00Z",
    });
    state.deny = true;
    const calls = requests(),
      policies = state.policy;
    result = await review("login-denied");
    assert.notEqual(result.code, 0);
    assert.ok(state.policy > policies, result.diagnostic);
    assert.equal(requests(), calls);
    assert.deepEqual(readFileSync(jsonPath), previous);
    state.deny = false;
    save({
      auth_mode: "chatgpt",
      tokens: {
        id_token: idToken,
        access_token: "fixture-workspace-token",
        refresh_token: "fixture-refresh",
        account_id: "fixture-workspace",
      },
      last_refresh: "2001-01-01T00:00:00Z",
    });
    const refresh = state.refresh;
    state.lockWitness = shim;
    result = await review("login-refresh");
    delete state.lockWitness;
    assert.equal(result.code, 0, result.diagnostic);
    assert.ok(state.refresh > refresh);
    assert.equal(JSON.parse(readFileSync(auth)).tokens.refresh_token, "fixture-rotated");
    const refreshed = state.refresh;
    result = await review("login-reuse");
    assert.equal(result.code, 0, result.diagnostic);
    assert.equal(state.refresh, refreshed);
    delete env.CODEX_API_KEY;
    writeFileSync(
      config,
      'cli_auth_credentials_store="file"\nforced_chatgpt_workspace_id=[" ", " fixture-workspace "]\n',
    );
    result = await review("login-subscription");
    assert.equal(result.code, 0, result.diagnostic);
    assert.equal(state.refresh, refreshed);
    assert.equal(observed, requests() - beforeFile);
    delete state.checkInstructions;
    rmSync(join(external, "AGENTS.override.md"));
    rmSync(join(external, "AGENTS.md"));
    env.CODEX_API_KEY = "fixture";
    const saved = readFileSync(auth);
    const namespaceConfig = (store) => writeFileSync(config,
      `cli_auth_credentials_store="${store}"\nmodel_provider="fixture-config-must-be-ignored"\n`);
    const beforePolicy = state.policy;
    const help = execFileSync(vendor, ["exec", "--help"], {
      env: { ...env, CODEX_HOME: home, CODEX_API_KEY: "" }, encoding: "utf8", timeout: 15000,
    });
    const supportsOmission = /^\s*--ignore-user-instructions(?:\s|$)/m.test(help);
    const ready = join(dirname(home), "ready");
    for (const store of ["keyring", "auto"]) {
      namespaceConfig(store);
      for (const withKey of [true, false]) {
        if (withKey) env.CODEX_API_KEY = "fixture";
        else delete env.CODEX_API_KEY;
        const before = requests();
        // A supported launcher stops at the keychain boundary in this fixture.
        // Stock Codex must be refused before its review command receives input.
        rmSync(ready, { force: true });
        const previous = readFileSync(jsonPath);
        result = await review(`login-namespace-${store}-${withKey ? "key" : "saved"}`);
        assert.notEqual(result.code, 0);
        if (supportsOmission) {
          assert.equal(readFileSync(ready, "utf8"), store);
        } else {
          assert.equal(result.status.reason, "codex_home_instructions_unsupported");
          assert.match(result.diagnostic, /--ignore-user-instructions/);
          assert.equal(existsSync(ready), false);
        }
        assert.equal(requests(), before);
        assert.deepEqual(readFileSync(jsonPath), previous);
      }
    }
    namespaceConfig("ephemeral");
    writeFileSync(join(external, "AGENTS.md"), marker + "-ephemeral", { flag: "wx" });
    let ephemeralRequests = 0;
    state.checkInstructions = (request) => {
      assert.ok(!JSON.stringify(request).includes(marker), "ephemeral review included personal instructions");
      if (++ephemeralRequests === 1) writeFileSync(join(external, "AGENTS.override.md"), marker + "-ephemeral-refresh", { flag: "wx" });
    };
    env.CODEX_API_KEY = "fixture";
    const beforeEphemeral = requests();
    const keyedRequests = process.platform === "win32" ? 1 : 2;
    result = await review("login-namespace-ephemeral-key");
    assert.equal(result.code, 0, result.diagnostic);
    assert.equal(requests(), beforeEphemeral + keyedRequests);
    delete env.CODEX_API_KEY;
    const previousEphemeralReport = readFileSync(jsonPath);
    const rejected = state.unauthenticated;
    result = await review("login-namespace-ephemeral-saved");
    assert.notEqual(result.code, 0);
    assert.ok(state.unauthenticated > rejected, "the stale saved file must not authenticate Codex");
    assert.equal(result.status.timed_out, false);
    assert.deepEqual(readFileSync(jsonPath), previousEphemeralReport);
    assert.equal(requests(), beforeEphemeral + keyedRequests);
    assert.equal(ephemeralRequests, keyedRequests + state.unauthenticated - rejected);
    delete state.checkInstructions;
    assert.deepEqual(saved, readFileSync(auth));
    assert.equal(state.policy, beforePolicy);
    env.CODEX_API_KEY = "fixture";
    namespaceConfig("unknown");
    const beforeInvalid = requests();
    assert.notEqual((await review("login-refused")).code, 0);
    assert.equal(requests(), beforeInvalid);
    writeFileSync(config, 'cli_auth_credentials_store="file"\n');
    for (const bytes of ["invalid-json", "[]", Buffer.alloc(1000001, 32)]) {
      writeFileSync(auth, bytes);
      const before = requests();
      assert.notEqual((await review("login-refused")).code, 0);
      assert.equal(requests(), before);
    }
    rmSync(auth);
    const outside = join(home, "synthetic-login");
    writeFileSync(outside, JSON.stringify({ OPENAI_API_KEY: "fixture-file" }));
    symlinkSync(outside, auth, "file");
    const beforeLink = requests();
    assert.notEqual((await review("login-refused")).code, 0);
    assert.equal(requests(), beforeLink);
    env.CODEX_HOME = repo;
    const before = requests();
    assert.notEqual((await review("login-refused")).code, 0);
    assert.equal(requests(), before);
    console.log(
      JSON.stringify({
        codex_file_login: true,
        restricted_shell_requests: restrictedRequests,
        isolated_file_login_requests: observed,
        environment_proxy_traversed: true,
        system_proxy_feature_on_and_off: true,
        managed_policy_denial: true,
        shared_file_login_lock: true,
        credential_refresh_persisted: true,
        ephemeral_exec: true,
        isolated_ephemeral_requests: ephemeralRequests,
        keyring_and_auto_launch_contract: true,
        keyring_and_auto_capability: supportsOmission,
        os: process.platform,
      }),
    );
  } finally {
    delete state.lockWitness;
    delete state.checkInstructions;
    rmSync(callerInstructions, { force: true });
    delete env.CODEX_HOME;
    env.CODEX_API_KEY = "fixture";
    state.deny = false;
    rmSync(external, { recursive: true, force: true });
  }
}
