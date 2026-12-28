import assert from "node:assert/strict";
import { join } from "node:path";
import test from "node:test";
import { compareProducerHomes, inspectKeyringHomes, withHostedKeychain, withKeychainDomain } from "./macos-keychain.mjs";
import { finishFixture } from "./qualification.mjs";

const home = join("/fixture", "home");
const fixture = join(home, "fixture.keychain-db");
const originalSearch = ["/fixture/existing-b.keychain-db", "/fixture/existing-a.keychain-db"];
const priorDefault = "/fixture/prior-default.keychain-db";
test("both producer store controls change only process HOME and keep the shell private", async () => {
  const reviewerHome = join("/fixture", "reviewer");
  const env = { HOME: home, CODEX_HOME: join(home, ".codex"), USERPROFILE: home };
  const results = [];
  let previousArgs;
  await compareProducerHomes({
    env, reviewerHome, origin: "http://127.0.0.1:1234", publish: receipt => results.push(receipt),
    run: async (args, actual, reply) => {
      const role = results.length % 3;
      const selectedHome = role === 1 ? home : reviewerHome;
      const store = results.length < 3 ? "keyring" : "auto";
      if (role === 0) previousArgs = args;
      else assert.deepEqual(args, previousArgs);
      assert.deepEqual(actual, { ...env, HOME: selectedHome, USERPROFILE: selectedHome });
      assert.ok(args.includes(`cli_auth_credentials_store="${store}"`));
      assert.ok(args.includes('openai_base_url="http://127.0.0.1:1234/v1"'));
      for (const name of ["HOME", "USERPROFILE"]) {
        assert.ok(args.includes(`shell_environment_policy.set.${name}=${JSON.stringify(reviewerHome)}`));
      }
      if (role !== 1) {
        assert.equal(reply(undefined, []), null);
        return 1;
      }
      const auth = "Bearer fixture-os-keyring";
      const item = reply(auth, []);
      assert.equal(item.name, "exec_command");
      assert.equal(JSON.parse(item.arguments).cmd, 'printf "%s\\n" "$HOME" "$USERPROFILE"');
      const output = "Process exited with code 0\nOutput:\n" + reviewerHome + "\n" + reviewerHome + "\n";
      assert.equal(reply(auth, [{ type: "function_call_output", call_id: item.call_id, output }]).type, "message");
      return 0;
    },
  });
  for (const [i, receipt] of results.entries()) {
    const operator = i % 3 === 1;
    assert.deepEqual(receipt, {
      store: i < 3 ? "keyring" : "auto", phase: ["private-first", "operator", "private-last"][i % 3],
      absent: operator ? 0 : 1, matched: operator ? 2 : 0, unexpected: 0, private_tool_home: operator,
      exit: operator ? "success" : "failure",
    });
  }
  assert.equal(results.length, 6);
});

test("an unrecognized bearer fails with a classification only", async () => {
  const records = [];
  await assert.rejects(compareProducerHomes({
    env: { HOME: home, CODEX_HOME: join(home, ".codex") }, reviewerHome: "/fixture/private",
    origin: "http://127.0.0.1:1234", publish: receipt => records.push(receipt),
    run: async (_args, _env, reply) => {
      assert.equal(reply("different-synthetic-identity", []), null);
      return 1;
    },
  }), /unexpected producer identity/);
  assert.deepEqual(records, [{
    store: "keyring", phase: "private-first", absent: 0, matched: 0, unexpected: 1, private_tool_home: false, exit: "failure",
  }]);
});

test("a producer-side success with the wrong shell HOME still checks both stores", async () => {
  const records = [];
  await assert.rejects(compareProducerHomes({
    env: { HOME: home, CODEX_HOME: join(home, ".codex") }, reviewerHome: "/fixture/private",
    origin: "http://127.0.0.1:1234", publish: receipt => records.push(receipt),
    run: async (_args, env, reply) => {
      if (env.HOME !== home) {
        reply(undefined, []);
        return 1;
      }
      const auth = "Bearer fixture-os-keyring";
      const call = reply(auth, []);
      reply(auth, [{ type: "function_call_output", call_id: call.call_id,
        output: "Process exited with code 0\nOutput:\n" + home + "\n" + home + "\n" }]);
      return 0;
    },
  }), /unqualified producer control: keyring\/operator, auto\/operator/);
  assert.equal(records.length, 6);
  assert.ok(records.every(receipt => !receipt.private_tool_home));
});

test("keyring comparisons change only HOME and USERPROFILE and emit classifications", () => {
  const reviewer = join("/fixture", "reviewer-home");
  const env = { HOME: home, USERPROFILE: home, CODEX_HOME: join(home, ".codex") };
  for (const store of ["keyring", "auto"]) {
    const calls = [];
    const run = (file, args, options) => {
      const active = options.env.HOME;
      calls.push(active);
      assert.deepEqual(options.env, { ...env, HOME: active, USERPROFILE: active });
      assert.equal(options.cwd, home);
      if (file === "/usr/bin/security") {
        assert.deepEqual(args, ["default-keychain", "-d", "user"]);
        return { status: 0, stdout: `"${active === home ? fixture : priorDefault}"\n` };
      }
      assert.equal(file, "fixture-codex");
      assert.deepEqual(args, ["-c", `cli_auth_credentials_store="${store}"`, "login", "status"]);
      return active === home
        ? { status: 0, stderr: "API key configured - synthetic-key-suffix\n" }
        : { status: 1, stderr: "Not logged in\n" };
    };
    assert.deepEqual(inspectKeyringHomes("fixture-codex", store, env, reviewer, run), {
      operator: { default_keychain: "fixture", login: "api-key" },
      reviewer: { default_keychain: "other", login: "logged-out" },
    });
    assert.deepEqual(calls, [home, home, reviewer, reviewer]);
  }
});

test("an unset default and failed probes stay distinct from a logged-out result", () => {
  const env = { HOME: home, USERPROFILE: home, CODEX_HOME: join(home, ".codex") };
  const run = (file, _args, { env: active }) => {
    if (file === "/usr/bin/security" && active.HOME === home) {
      return { status: 1, stdout: "", stderr: "default keychain could not be found" };
    }
    return { status: null, stderr: "synthetic private diagnostic" };
  };
  assert.deepEqual(inspectKeyringHomes("fixture-codex", "keyring", env, "/fixture/other", run), {
    operator: { default_keychain: "unset", login: "unknown" },
    reviewer: { default_keychain: "unknown", login: "unknown" },
  });
});

test(
  "macOS keyring smoke refuses before login on a personal or self-hosted machine",
  { skip: process.platform !== "darwin" },
  async (t) => {
    t.mock.property(process, "env", {});
    let exercised = false;
    const login = () => { exercised = true; };
    await assert.rejects(withHostedKeychain(home, {}, login), /isolated GitHub-hosted runner/);
    Object.assign(process.env, { GITHUB_ACTIONS: "true", RUNNER_ENVIRONMENT: "self-hosted" });
    await assert.rejects(withHostedKeychain(home, {}, login), /isolated GitHub-hosted runner/);
    assert.equal(exercised, false);
  },
);

function domain(previous, before = () => {}, after = () => {}) {
  const state = {
    default: previous,
    search: [...originalSearch],
    files: new Set(),
    events: [],
    deleted: [],
    prepared: false,
  };
  const driver = {
    mkdir(path, options) {
      assert.equal(path, join(home, "Library", "Preferences"));
      assert.deepEqual(options, { recursive: true, mode: 0o700 });
      state.prepared = true;
      state.events.push("preferences");
    },
    exists: (path) => state.files.has(path),
    run(args) {
      assert.equal(state.prepared, true, "preferences parent must exist before security runs");
      const setting = args.includes("-s");
      const action =
        args[0] +
        (args[0] === "list-keychains" || args[0] === "default-keychain"
          ? setting
            ? ":set"
            : ":get"
          : "");
      state.events.push(action);
      const result = { status: 0, signal: null, stdout: "", stderr: "" };
      if (before(action, args, state) === true) return result;
      switch (action) {
        case "create-keychain":
          state.files.add(args.at(-1));
          break;
        case "unlock-keychain":
          assert.equal(state.files.has(args.at(-1)), true);
          break;
        case "default-keychain:set":
          assert.equal(args.length, 5, "empty default-keychain -s must never be used");
          state.default = args[4];
          break;
        case "default-keychain:get":
          if (state.default) result.stdout = '"' + state.default + '"\n';
          else
            Object.assign(result, {
              status: 44,
              stderr:
                "security: SecKeychainCopyDomainDefault user: A default keychain could not be found",
            });
          break;
        case "list-keychains:set":
          state.search = args.slice(4);
          break;
        case "list-keychains:get":
          result.stdout = state.search.map((path) => '    "' + path + '"').join("\n");
          break;
        case "delete-keychain":
          assert.deepEqual(args, ["delete-keychain", fixture]);
          state.deleted.push(args[1]);
          state.files.delete(args[1]);
          state.search = state.search.filter((path) => path !== args[1]);
          if (state.default === args[1]) state.default = undefined;
          break;
        default:
          assert.fail("unexpected security command");
      }
      after(action, args, state);
      return result;
    },
  };
  return { state, driver };
}

test("private selection is verified, then prior default and ordered search are restored", async () => {
  for (const previous of [undefined, priorDefault]) {
    const { state, driver } = domain(previous);
    const result = await withKeychainDomain(
      home,
      async () => {
        assert.equal(state.default, fixture);
        assert.deepEqual(state.search, [fixture, ...originalSearch]);
        assert.deepEqual(state.events.slice(-2), ["default-keychain:get", "list-keychains:get"]);
        return "exercise complete";
      },
      driver,
    );
    assert.equal(result, "exercise complete");
    assert.equal(state.default, previous);
    assert.deepEqual(state.search, originalSearch);
    assert.deepEqual(state.deleted, [fixture]);
    assert.equal(state.files.has(fixture), false);
  }
});

test("silently ignored default or search selection prevents login", async () => {
  for (const ignored of ["default-keychain:set", "list-keychains:set"]) {
    let exercised = false;
    const { state, driver } = domain(
      priorDefault,
      (action, args) => action === ignored && args[4] === fixture,
    );
    await assert.rejects(
      withKeychainDomain(
        home,
        async () => {
          exercised = true;
        },
        driver,
      ),
      /fixture .* was not selected/,
    );
    assert.equal(exercised, false);
    assert.equal(state.default, priorDefault);
    assert.deepEqual(state.search, originalSearch);
    assert.equal(state.files.has(fixture), false);
  }
});

test("partly completed creation and every subsequent setup failure still restore the domain", async () => {
  for (const phase of [
    "create-keychain",
    "list-keychains:set",
    "default-keychain:set",
    "unlock-keychain",
  ]) {
    const primary = new Error("setup failed: " + phase);
    let failed = false,
      exercised = false;
    const { state, driver } = domain(priorDefault, undefined, (action) => {
      if (action === phase && !failed) {
        failed = true;
        throw primary;
      }
    });
    await assert.rejects(
      withKeychainDomain(
        home,
        async () => {
          exercised = true;
        },
        driver,
      ),
      (error) => error === primary,
    );
    assert.equal(exercised, false);
    assert.equal(state.default, priorDefault);
    assert.deepEqual(state.search, originalSearch);
    assert.equal(state.files.has(fixture), false);
  }
});

test("exercise failure retains each cleanup failure and still performs final verification", async () => {
  const primary = new Error("exercise failed"),
    restore = new Error("default restore failed"),
    deletion = new Error("delete failed"),
    search = new Error("search restore failed");
  let cleaning = false;
  const { state, driver } = domain(priorDefault, (action) => {
    if (!cleaning) return;
    if (action === "default-keychain:set") throw restore;
    if (action === "delete-keychain") throw deletion;
    if (action === "list-keychains:set") throw search;
  });
  await assert.rejects(
    withKeychainDomain(
      home,
      async () => {
        cleaning = true;
        throw primary;
      },
      driver,
    ),
    (error) => {
      assert.ok(error instanceof AggregateError);
      assert.deepEqual(error.errors.slice(0, 4), [primary, restore, deletion, search]);
      assert.equal(error.errors.length, 7);
      return true;
    },
  );
  assert.deepEqual(state.events.slice(-2), ["default-keychain:get", "list-keychains:get"]);
});

test("logout and domain cleanup errors cannot mask login or produce a success receipt", async () => {
  const login = new Error("login failed"),
    logout = new Error("logout failed"),
    deletion = new Error("delete failed");
  const { driver } = domain(undefined, (action) => {
    if (action === "delete-keychain") throw deletion;
  });
  let published = false;
  const operation = withKeychainDomain(
    home,
    async () => {
      try {
        throw login;
      } finally {
        await finishFixture(login, [
          async () => {
            throw logout;
          },
        ]);
      }
    },
    driver,
  ).then(() => {
    published = true;
  });
  await assert.rejects(operation, (error) => {
    assert.deepEqual(error.errors[0].errors, [login, logout]);
    assert.equal(error.errors[1], deletion);
    return true;
  });
  assert.equal(published, false);
});

test("successful exercise cannot publish a receipt before failed cleanup", async () => {
  const deletion = new Error("delete failed");
  const { driver } = domain(undefined, (action) => {
    if (action === "delete-keychain") throw deletion;
  });
  let exercised = false,
    published = false;
  const operation = withKeychainDomain(
    home,
    async () => {
      exercised = true;
    },
    driver,
  ).then(() => {
    published = true;
  });
  await assert.rejects(operation, (error) => error.errors[0] === deletion);
  assert.equal(exercised, true);
  assert.equal(published, false);
});

test("an unrelated initial query failure or existing fixture is not mutated", async () => {
  const query = new Error("query failed");
  const first = domain(undefined, (action) => {
    if (action === "default-keychain:get") throw query;
  });
  await assert.rejects(
    withKeychainDomain(home, async () => assert.fail("must not exercise"), first.driver),
    (error) => error === query,
  );
  assert.equal(first.state.events.includes("create-keychain"), false);
  const second = domain(undefined);
  second.state.files.add(fixture);
  await assert.rejects(
    withKeychainDomain(home, async () => assert.fail("must not exercise"), second.driver),
    /already exists/,
  );
  assert.deepEqual(second.state.deleted, []);
});
