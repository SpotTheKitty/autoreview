import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export function qualifyGitlinkLineEndings({ root, git, native, vendor, tagged, env: harnessEnv }) {
  const repo = join(root, "gitlink-line-endings");
  const dep = join(repo, "dep");
  const home = join(root, "gitlink-line-endings-home");
  mkdirSync(dep, { recursive: true });
  mkdirSync(home);
  const global = join(home, ".gitconfig");
  const system = join(home, "system.gitconfig");
  const env = { ...harnessEnv, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: home,
    GIT_CONFIG_GLOBAL: global, GIT_CONFIG_SYSTEM: system, AUTOREVIEW_GIT: git };
  writeFileSync(system, "[core]\n autocrlf = true\n");
  const cmd = (cwd, ...args) => execFileSync(git, ["-c", "user.name=Fixture", "-c",
    "user.email=fixture@example.invalid", "-c", "commit.gpgSign=false", ...args],
    { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
  for (const dir of [repo, dep]) cmd(dir, "init", "--template=", "-b", "main");
  const tracked = join(dep, "tracked.txt");
  writeFileSync(tracked, "base\n");
  cmd(dep, "add", "tracked.txt");
  cmd(dep, "commit", "-qm", "base");
  writeFileSync(join(repo, ".gitmodules"),
    '[submodule "child"]\n path = dep\n url = https://example.invalid/dep.git\n');
  cmd(repo, "add", ".gitmodules", "dep");
  cmd(repo, "commit", "-qm", "base");
  cmd(repo, "config", "submodule.child.ignore", "untracked");
  // Resolve the oracle before selecting the Python-free native fixture PATH.
  const python = execFileSync(process.env.PYTHON || (process.platform === "win32" ? "python" : "python3"),
    ["-I", "-c", "import sys; sys.stdout.buffer.write(sys.executable.encode('utf-8'))"], { encoding: "utf8" });
  const entries = [["v0.12.0", python, ["-I", "-B", tagged]], ["native", native, []]];
  const dry = (exe, prefix, mode) => {
    const result = spawnSync(exe, [...prefix, "--engine", "codex", "--codex-bin", vendor, "--mode", mode,
      ...(mode === "local" ? ["--base", "HEAD"] : []), "--dry-run"], { cwd: repo, env, encoding: "utf8" });
    if (result.error) throw result.error;
    const diagnostic = result.stdout + result.stderr;
    if (result.status === 1 && /no review target/i.test(diagnostic)) return "clean";
    if (result.status === 1 && /uncommitted submodule contents/i.test(diagnostic)) return "child-dirty";
    assert.equal(result.status, 0, diagnostic);
    return "bundle";
  };
  const results = [];
  // Git rewrites working bytes on checkout. An explicit parent command-line
  // scalar overrides the child only when the tagged launcher actually emits it.
  for (const [parent, child] of [["false", "true"], ["true", null], ["true", "false"]]) {
    cmd(repo, "config", "core.autocrlf", parent);
    if (child === null) cmd(dep, "config", "--unset", "core.autocrlf");
    else cmd(dep, "config", "core.autocrlf", child);
    rmSync(tracked);
    cmd(dep, "reset", "--hard", "HEAD");
    const working = readFileSync(tracked).toString("hex");
    const index = cmd(dep, "show", ":tracked.txt").toString("hex");
    assert.equal(working, child === "false" ? "626173650a" : "626173650d0a");
    assert.equal(index, "626173650a");
    const scope = cmd(dep, "config", "--show-scope", "--get", "core.autocrlf").toString().trim();
    assert.equal(scope, (child === null ? "system\ttrue" : "local\t" + child));
    const policies = child === null ? ["absent", "empty-file", "empty-override", "empty-xdg"] : ["absent", "empty-file"];
    for (const policy of policies) {
      env.GIT_CONFIG_GLOBAL = global;
      env.XDG_CONFIG_HOME = home;
      if (policy === "absent") rmSync(global, { force: true });
      else if (policy === "empty-file") writeFileSync(global, "");
      else {
        writeFileSync(global, "[core]\n autocrlf = true\n");
        if (policy === "empty-override") env.GIT_CONFIG_GLOBAL = "";
        else {
          delete env.GIT_CONFIG_GLOBAL;
          env.XDG_CONFIG_HOME = "";
        }
      }
      const configured = policy === "empty-file" || policy === "empty-xdg";
      const untracked = join(dep, "untracked.txt");
      writeFileSync(untracked, "untracked\n");
      const expectedDirty = working !== index && (configured ? parent !== "true" : child !== "true");
      const auto = expectedDirty ? "child-dirty" : "clean";
      for (const [entry, exe, prefix] of entries) {
        assert.equal(dry(exe, prefix, "auto"), auto, JSON.stringify({entry, parent, child, policy}));
        assert.equal(dry(exe, prefix, "local"), "child-dirty");
      }
      rmSync(untracked);
      // Give the explicit local capture a valid parent diff even when the child is clean.
      writeFileSync(join(repo, "proof.txt"), "evidence\n");
      for (const [entry, exe, prefix] of entries) {
        assert.equal(dry(exe, prefix, "local"), expectedDirty ? "child-dirty" : "bundle",
          JSON.stringify({entry, parent, child, policy}));
      }
      rmSync(join(repo, "proof.txt"));
      results.push({parent, child, policy, scope, working, index, auto,
        tracked_only_local: expectedDirty ? "child-dirty" : "bundle"});
    }
  }
  console.log(JSON.stringify({gitlink_line_endings: results, launchers: entries.map(([label]) => label)}));
}
